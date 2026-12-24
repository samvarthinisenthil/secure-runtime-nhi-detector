"""Generates alerts from combined security engine output, deduplicated so the
same condition doesn't spam repeated alerts."""
import hashlib
from datetime import datetime

from extensions import db
from db_models import Alert


def _dedup_key(nhi_id, alert_type):
    return hashlib.sha256(f"{nhi_id}:{alert_type}".encode()).hexdigest()


def _raise_alert(nhi, alert_type, severity, description, reason):
    key = _dedup_key(nhi.id, alert_type)
    existing = Alert.query.filter_by(dedup_key=key, status="Open").first()
    if existing:
        # Refresh the current evidence and wording as well as the timestamp.
        existing.timestamp = datetime.utcnow()
        existing.severity = severity
        existing.description = description
        existing.reason = reason
        return existing

    alert = Alert(
        nhi_id=nhi.id,
        nhi_name=nhi.name,
        alert_type=alert_type,
        severity=severity,
        description=description,
        reason=reason,
        status="Open",
        dedup_key=key,
    )
    db.session.add(alert)
    return alert


def evaluate_and_alert(nhi, security_result):
    """security_result: dict from security_engine.evaluate()."""
    created = []

    if security_result["final_risk"] in ("Critical", "High"):
        created.append(
            _raise_alert(
                nhi,
                "high_risk_identity",
                security_result["final_risk"],
                f"{nhi.name} classified as {security_result['final_risk']} risk",
                f"Combined score {security_result['final_score']} from AI risk, anomaly, creep and runtime signals",
            )
        )

    if security_result["anomaly_status"] == "Anomaly":
        created.append(
            _raise_alert(
                nhi,
                "anomalous_behavior",
                "High",
                f"Anomalous behavior detected for {nhi.name}",
                f"Anomaly score {security_result['anomaly_score']}",
            )
        )

    if security_result["creep_score"] >= 45:
        created.append(
            _raise_alert(
                nhi,
                "privilege_creep",
                security_result.get("creep_severity", "Medium"),
                f"Privilege creep detected for {nhi.name}",
                f"Creep score {security_result['creep_score']}, {security_result['unused_permissions']} unused permissions",
            )
        )

    if security_result["unused_permissions"] >= 10:
        created.append(
            _raise_alert(
                nhi,
                "excessive_permissions",
                "Medium",
                f"{nhi.name} has {security_result['unused_permissions']} unused permissions",
                "Consider least-privilege reduction",
            )
        )

    if nhi.status in ("inactive", "missing", "stale"):
        created.append(
            _raise_alert(
                nhi,
                "inactive_identity",
                "Low",
                f"{nhi.name} is {nhi.status}",
                "Identity no longer observed by discovery collectors",
            )
        )

    if security_result.get("slsa_status") == "Unverified":
        created.append(
            _raise_alert(
                nhi,
                "slsa_verification_failed",
                "Medium",
                f"Provenance evidence unavailable for {nhi.name}",
                "No trusted artifact attestation was verified; review build provenance",
            )
        )

    db.session.commit()
    return [a for a in created if a is not None]
