import csv
import io
from datetime import datetime, timedelta

from flask import Blueprint, jsonify, request, Response, current_app, send_file
from flask_login import login_required

from extensions import db
from db_models import (
    NHIIdentity, PermissionUsage, RuntimeEvent, RiskHistory, AnomalyHistory,
    SLSARecord, Alert, CollectorStatus,
)
from modules import pipeline

api_bp = Blueprint("api", __name__, url_prefix="/api")


# ---------------------------------------------------------------- dashboard
@api_bp.route("/dashboard")
@login_required
def dashboard_summary():
    nhis = NHIIdentity.query.all()
    total = len(nhis)
    active = sum(1 for n in nhis if n.status == "active")
    high = sum(1 for n in nhis if n.final_risk == "High")
    critical = sum(1 for n in nhis if n.final_risk == "Critical")
    anomalies = sum(1 for n in nhis if n.anomaly_status == "Anomaly")
    creep = sum(1 for n in nhis if n.creep_score and n.creep_score >= 45)
    open_alerts = Alert.query.filter_by(status="Open").count()

    risk_dist = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for n in nhis:
        if n.final_risk in risk_dist:
            risk_dist[n.final_risk] += 1

    type_dist = {}
    for n in nhis:
        type_dist[n.nhi_type] = type_dist.get(n.nhi_type, 0) + 1

    source_dist = {}
    for n in nhis:
        source_dist[n.source] = source_dist.get(n.source, 0) + 1

    recent_events = (
        RuntimeEvent.query.order_by(RuntimeEvent.timestamp.desc()).limit(10).all()
    )
    top_risk = (
        NHIIdentity.query.order_by(NHIIdentity.final_score.desc()).limit(8).all()
    )

    demo_mode = CollectorStatus.query.filter_by(name="demo").first() is not None

    return jsonify(
        {
            "overview": {
                "total_nhis": total,
                "active_nhis": active,
                "high_risk": high,
                "critical_risk": critical,
                "anomalies": anomalies,
                "privilege_creep": creep,
                "open_alerts": open_alerts,
            },
            "risk_distribution": risk_dist,
            "type_distribution": type_dist,
            "source_distribution": source_dist,
            "recent_events": [
                {
                    "timestamp": e.timestamp.isoformat(),
                    "nhi": e.nhi_name,
                    "event": e.event_type,
                    "severity": e.severity,
                }
                for e in recent_events
            ],
            "top_risk_nhis": [n.to_dict() for n in top_risk],
            "demo_mode": demo_mode,
        }
    )


# ---------------------------------------------------------------- NHIs
@api_bp.route("/nhis")
@login_required
def list_nhis():
    nhis = NHIIdentity.query.order_by(NHIIdentity.final_score.desc()).all()
    return jsonify([n.to_dict() for n in nhis])


@api_bp.route("/nhis/<int:nhi_id>")
@login_required
def get_nhi(nhi_id):
    nhi = NHIIdentity.query.get_or_404(nhi_id)
    data = nhi.to_dict()
    data["permissions"] = [
        {
            "name": p.permission_name,
            "source": p.permission_source,
            "usage_count": p.usage_count,
            "last_used": p.last_used.isoformat() if p.last_used else None,
            "sensitivity": p.sensitivity,
        }
        for p in nhi.permissions
    ]
    data["risk_history"] = [
        {"timestamp": r.timestamp.isoformat(), "risk_level": r.risk_level, "score": r.risk_score}
        for r in RiskHistory.query.filter_by(nhi_id=nhi.id).order_by(RiskHistory.timestamp.desc()).limit(20)
    ]
    data["anomaly_history"] = [
        {"timestamp": a.timestamp.isoformat(), "status": a.status, "score": a.score}
        for a in AnomalyHistory.query.filter_by(nhi_id=nhi.id).order_by(AnomalyHistory.timestamp.desc()).limit(20)
    ]
    data["runtime_events"] = [
        {
            "timestamp": e.timestamp.isoformat(),
            "event_type": e.event_type,
            "process": e.process,
            "resource": e.resource,
            "severity": e.severity,
        }
        for e in RuntimeEvent.query.filter_by(nhi_name=nhi.name).order_by(RuntimeEvent.timestamp.desc()).limit(20)
    ]
    slsa = SLSARecord.query.filter_by(nhi_id=nhi.id).first()
    data["slsa"] = (
        {
            "repository": slsa.repository,
            "commit_sha": slsa.commit_sha,
            "artifact_sha256": slsa.artifact_sha256,
            "slsa_level": slsa.slsa_level,
            "verification_status": slsa.verification_status,
            "risk_level": slsa.risk_level,
        }
        if slsa
        else None
    )
    data["alerts"] = [
        {"id": a.id, "type": a.alert_type, "severity": a.severity, "status": a.status}
        for a in Alert.query.filter_by(nhi_id=nhi.id).order_by(Alert.timestamp.desc()).limit(10)
    ]
    return jsonify(data)


# ---------------------------------------------------------------- risk / anomaly / creep
@api_bp.route("/risk")
@login_required
def risk_view():
    return jsonify(
        [
            {"nhi": n.name, "ai_risk": n.ai_risk, "confidence": n.ai_confidence, "final_risk": n.final_risk}
            for n in NHIIdentity.query.all()
        ]
    )


@api_bp.route("/anomalies")
@login_required
def anomalies_view():
    return jsonify(
        [
            {"nhi": n.name, "status": n.anomaly_status, "score": n.anomaly_score}
            for n in NHIIdentity.query.filter(NHIIdentity.anomaly_status != "Unknown").all()
        ]
    )


@api_bp.route("/privilege-creep")
@login_required
def privilege_creep_view():
    severity_filter = request.args.get("severity")
    nhis = NHIIdentity.query.all()
    rows = []
    for n in nhis:
        if n.creep_score >= 70:
            sev = "Critical"
        elif n.creep_score >= 45:
            sev = "High"
        elif n.creep_score >= 20:
            sev = "Medium"
        else:
            sev = "Low"
        if severity_filter and sev != severity_filter:
            continue
        rows.append(
            {
                "nhi": n.name,
                "total_permissions": n.permissions_count,
                "unused_permissions": n.unused_permissions,
                "usage_ratio": n.usage_ratio,
                "creep_score": n.creep_score,
                "severity": sev,
            }
        )
    return jsonify(rows)


# ---------------------------------------------------------------- runtime / slsa / alerts
@api_bp.route("/runtime-events")
@login_required
def runtime_events_view():
    events = RuntimeEvent.query.order_by(RuntimeEvent.timestamp.desc()).limit(100).all()
    live = CollectorStatus.query.filter_by(name="runtime").first()
    mode = "LIVE" if (live and live.status == "Running" and live.last_message and "DEMO" not in live.last_message) else "DEMO"
    return jsonify(
        {
            "mode": mode,
            "events": [
                {
                    "timestamp": e.timestamp.isoformat(),
                    "nhi_name": e.nhi_name,
                    "event_type": e.event_type,
                    "process": e.process,
                    "resource": e.resource,
                    "action": e.action,
                    "severity": e.severity,
                }
                for e in events
            ],
        }
    )


@api_bp.route("/slsa")
@login_required
def slsa_view():
    records = SLSARecord.query.all()
    return jsonify(
        [
            {
                "nhi_id": r.nhi_id,
                "repository": r.repository,
                "commit_sha": r.commit_sha,
                "artifact_sha256": r.artifact_sha256,
                "slsa_level": r.slsa_level,
                "verification_status": r.verification_status,
                "risk_level": r.risk_level,
                "last_verification": r.last_verification.isoformat() if r.last_verification else None,
            }
            for r in records
        ]
    )


@api_bp.route("/alerts")
@login_required
def alerts_view():
    query = Alert.query
    if request.args.get("severity"):
        query = query.filter_by(severity=request.args["severity"])
    if request.args.get("status"):
        query = query.filter_by(status=request.args["status"])
    if request.args.get("alert_type"):
        query = query.filter_by(alert_type=request.args["alert_type"])
    alerts = query.order_by(Alert.timestamp.desc()).limit(200).all()
    return jsonify(
        [
            {
                "id": a.id,
                "nhi": a.nhi_name,
                "type": a.alert_type,
                "severity": a.severity,
                "description": a.description,
                "reason": a.reason,
                "timestamp": a.timestamp.isoformat(),
                "status": a.status,
            }
            for a in alerts
        ]
    )


@api_bp.route("/alerts/<int:alert_id>/acknowledge", methods=["POST"])
@login_required
def acknowledge_alert(alert_id):
    alert = Alert.query.get_or_404(alert_id)
    alert.status = "Acknowledged"
    db.session.commit()
    return jsonify({"ok": True})


@api_bp.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
@login_required
def resolve_alert(alert_id):
    alert = Alert.query.get_or_404(alert_id)
    alert.status = "Resolved"
    db.session.commit()
    return jsonify({"ok": True})


# ---------------------------------------------------------------- collector status
@api_bp.route("/collector-status")
@login_required
def collector_status_view():
    rows = CollectorStatus.query.all()
    return jsonify(
        [
            {
                "name": r.name,
                "status": r.status,
                "last_run": r.last_run.isoformat() if r.last_run else None,
                "message": r.last_message,
                "items_collected": r.items_collected,
            }
            for r in rows
        ]
    )


# ---------------------------------------------------------------- manual pipeline trigger
@api_bp.route("/run-pipeline", methods=["POST"])
@login_required
def run_pipeline_now():
    result = pipeline.run_full_pipeline(current_app.config["APP_CONFIG"])
    return jsonify(result)


# ---------------------------------------------------------------- reports (CSV)
@api_bp.route("/reports/csv")
@login_required
def report_csv():
    nhis = NHIIdentity.query.all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["Name", "Type", "Source", "Status", "AI Risk", "Anomaly", "Creep Score",
         "Unused Permissions", "Runtime Risk", "SLSA Status", "Final Risk", "Final Score"]
    )
    for n in nhis:
        writer.writerow(
            [n.name, n.nhi_type, n.source, n.status, n.ai_risk, n.anomaly_status,
             n.creep_score, n.unused_permissions, n.runtime_risk, n.slsa_status,
             n.final_risk, n.final_score]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=nhi_security_report.csv"},
    )


@api_bp.route("/reports/pdf")
@login_required
def report_pdf():
    from modules.reports import generate_pdf_report

    buf = generate_pdf_report()
    return send_file(
        buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="nhi_security_report.pdf",
    )
