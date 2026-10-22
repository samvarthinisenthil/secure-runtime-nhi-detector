"""Central engine combining AI risk, anomaly detection, privilege creep,
runtime risk and SLSA into one transparent, weighted final score.

Component scores are kept visible on the returned dict so the UI can show
*why* an NHI received its final risk rating.
"""
from db_models import PermissionUsage, RuntimeEvent, db as _unused  # noqa: F401
from extensions import db
from db_models import RiskHistory, AnomalyHistory
from datetime import datetime

from modules.ml_engine import risk_engine, anomaly_engine
from modules.ml_engine.features import extract_features
from modules.privilege_creep import creep_engine
from modules.slsa import slsa_engine

# Weighted contribution of each component toward the final 0-100 score
WEIGHTS = {
    "ai_risk": 0.30,
    "anomaly": 0.20,
    "creep": 0.25,
    "runtime": 0.15,
    "slsa": 0.10,
}

_RISK_ORDER = {"Low": 25, "Medium": 50, "High": 75, "Critical": 95, "Unknown": 40}


def _runtime_risk_for(nhi_name):
    events = RuntimeEvent.query.filter_by(nhi_name=nhi_name).all()
    if not events:
        return "Low", 10.0
    critical = sum(1 for e in events if e.severity == "critical")
    warning = sum(1 for e in events if e.severity == "warning")
    score = min(100, critical * 20 + warning * 8 + len(events) * 1.5)
    if score >= 70:
        level = "Critical"
    elif score >= 45:
        level = "High"
    elif score >= 20:
        level = "Medium"
    else:
        level = "Low"
    return level, score


def evaluate(config, nhi):
    """Runs the full pipeline for one NHIIdentity and returns the combined result.
    Does not commit nhi changes to the caller's session by itself for nhi fields —
    caller (scheduler/route) is expected to persist nhi.* updates.
    """
    permissions = list(nhi.permissions)
    runtime_events = RuntimeEvent.query.filter_by(nhi_name=nhi.name).all()

    # --- AI Risk ---
    features = extract_features(nhi, permissions, runtime_events)
    if config.ML_ENABLED and risk_engine.is_available(config):
        risk_result = risk_engine.predict(config, features)
    else:
        risk_result = {"risk_level": "Unknown", "risk_score": 40.0, "confidence": 0.0}

    # --- Anomaly ---
    if config.ML_ENABLED and anomaly_engine.is_available(config):
        anomaly_result = anomaly_engine.predict(config, features)
    else:
        anomaly_result = {"status": "Unknown", "score": 0.0}

    # --- Privilege creep ---
    creep_result = creep_engine.calculate_creep(permissions)

    # --- Runtime risk ---
    runtime_level, runtime_score = _runtime_risk_for(nhi.name)

    # --- SLSA (only meaningful for CI/CD-sourced identities, but always computed) ---
    slsa_record = slsa_engine.verify_for_nhi(nhi)
    slsa_score = 20 if slsa_record.verification_status == "Verified" else 70

    # --- Weighted combination ---
    final_score = (
        risk_result["risk_score"] * WEIGHTS["ai_risk"]
        + anomaly_result["score"] * WEIGHTS["anomaly"]
        + creep_result["creep_score"] * WEIGHTS["creep"]
        + runtime_score * WEIGHTS["runtime"]
        + slsa_score * WEIGHTS["slsa"]
    )
    final_score = round(min(final_score, 100), 2)

    if final_score >= 70:
        final_risk = "Critical"
    elif final_score >= 50:
        final_risk = "High"
    elif final_score >= 25:
        final_risk = "Medium"
    else:
        final_risk = "Low"

    result = {
        "ai_risk": risk_result["risk_level"],
        "ai_confidence": round(risk_result.get("confidence", 0.0), 3),
        "anomaly_status": anomaly_result["status"],
        "anomaly_score": anomaly_result["score"],
        "creep_score": creep_result["creep_score"],
        "creep_severity": creep_result["severity"],
        "unused_permissions": creep_result["unused_permissions"],
        "usage_ratio": creep_result["usage_ratio"],
        "runtime_risk": runtime_level,
        "runtime_score": runtime_score,
        "slsa_status": slsa_record.verification_status,
        "final_risk": final_risk,
        "final_score": final_score,
        "recommendations": creep_result["recommendations"],
    }

    # Persist history
    db.session.add(
        RiskHistory(
            nhi_id=nhi.id,
            risk_level=risk_result["risk_level"],
            risk_score=risk_result["risk_score"],
            confidence=risk_result.get("confidence", 0.0),
        )
    )
    db.session.add(
        AnomalyHistory(nhi_id=nhi.id, status=anomaly_result["status"], score=anomaly_result["score"])
    )

    # Persist onto the NHI row itself
    nhi.ai_risk = result["ai_risk"]
    nhi.ai_confidence = result["ai_confidence"]
    nhi.anomaly_status = result["anomaly_status"]
    nhi.anomaly_score = result["anomaly_score"]
    nhi.creep_score = result["creep_score"]
    nhi.unused_permissions = result["unused_permissions"]
    nhi.usage_ratio = result["usage_ratio"]
    nhi.runtime_risk = result["runtime_risk"]
    nhi.slsa_status = result["slsa_status"]
    nhi.final_risk = result["final_risk"]
    nhi.final_score = result["final_score"]

    db.session.commit()
    return result
