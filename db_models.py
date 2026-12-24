import json
from datetime import datetime
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

from extensions import db


class User(db.Model, UserMixin):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default="analyst")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class NHIIdentity(db.Model):
    __tablename__ = "nhi_identities"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    nhi_type = db.Column(db.String(60), nullable=False)
    source = db.Column(db.String(40), nullable=False)  # aws, kubernetes, cicd, runtime, demo
    status = db.Column(db.String(20), default="active")  # active, inactive, missing, stale
    permissions_count = db.Column(db.Integer, default=0)
    metadata_json = db.Column(db.Text, default="{}")

    ai_risk = db.Column(db.String(20), default="Unknown")
    ai_confidence = db.Column(db.Float, default=0.0)
    anomaly_status = db.Column(db.String(20), default="Unknown")
    anomaly_score = db.Column(db.Float, default=0.0)
    creep_score = db.Column(db.Float, default=0.0)
    unused_permissions = db.Column(db.Integer, default=0)
    usage_ratio = db.Column(db.Float, default=0.0)
    runtime_risk = db.Column(db.String(20), default="Unknown")
    slsa_status = db.Column(db.String(20), default="Unknown")
    final_risk = db.Column(db.String(20), default="Unknown")
    final_score = db.Column(db.Float, default=0.0)

    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    permissions = db.relationship("PermissionUsage", backref="nhi", cascade="all, delete-orphan")

    def metadata_dict(self):
        try:
            return json.loads(self.metadata_json or "{}")
        except Exception:
            return {}

    def set_metadata(self, d):
        self.metadata_json = json.dumps(d or {})

    def to_dict(self):
        from modules.slsa.slsa_engine import get_status_for_nhi

        return {
            "id": self.id,
            "name": self.name,
            "nhi_type": self.nhi_type,
            "source": self.source,
            "status": self.status,
            "permissions_count": self.permissions_count,
            "ai_risk": self.ai_risk,
            "ai_confidence": self.ai_confidence,
            "anomaly_status": self.anomaly_status,
            "anomaly_score": self.anomaly_score,
            "creep_score": self.creep_score,
            "unused_permissions": self.unused_permissions,
            "usage_ratio": self.usage_ratio,
            "runtime_risk": self.runtime_risk,
            "slsa_status": get_status_for_nhi(self),
            "final_risk": self.final_risk,
            "final_score": self.final_score,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class PermissionUsage(db.Model):
    __tablename__ = "permission_usage"
    id = db.Column(db.Integer, primary_key=True)
    nhi_id = db.Column(db.Integer, db.ForeignKey("nhi_identities.id"), nullable=False)
    permission_name = db.Column(db.String(150), nullable=False)
    permission_source = db.Column(db.String(40), default="unknown")
    usage_count = db.Column(db.Integer, default=0)
    last_used = db.Column(db.DateTime, nullable=True)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    sensitivity = db.Column(db.String(20), default="normal")  # normal, sensitive, critical


class RuntimeEvent(db.Model):
    __tablename__ = "runtime_events"
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    nhi_name = db.Column(db.String(200))
    event_type = db.Column(db.String(60))
    process = db.Column(db.String(150))
    resource = db.Column(db.String(200))
    action = db.Column(db.String(60))
    source = db.Column(db.String(40), default="demo")
    severity = db.Column(db.String(20), default="info")


class RiskHistory(db.Model):
    __tablename__ = "risk_history"
    id = db.Column(db.Integer, primary_key=True)
    nhi_id = db.Column(db.Integer, db.ForeignKey("nhi_identities.id"), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    risk_level = db.Column(db.String(20))
    risk_score = db.Column(db.Float)
    confidence = db.Column(db.Float)


class AnomalyHistory(db.Model):
    __tablename__ = "anomaly_history"
    id = db.Column(db.Integer, primary_key=True)
    nhi_id = db.Column(db.Integer, db.ForeignKey("nhi_identities.id"), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20))
    score = db.Column(db.Float)


class SLSARecord(db.Model):
    __tablename__ = "slsa_records"
    id = db.Column(db.Integer, primary_key=True)
    nhi_id = db.Column(db.Integer, db.ForeignKey("nhi_identities.id"), nullable=True)
    repository = db.Column(db.String(200))
    commit_sha = db.Column(db.String(80))
    artifact_sha256 = db.Column(db.String(80))
    slsa_level = db.Column(db.Integer, default=0)
    verification_status = db.Column(db.String(20), default="Unverified")
    risk_level = db.Column(db.String(20), default="Unknown")
    last_verification = db.Column(db.DateTime, default=datetime.utcnow)


class Alert(db.Model):
    __tablename__ = "alerts"
    id = db.Column(db.Integer, primary_key=True)
    nhi_id = db.Column(db.Integer, db.ForeignKey("nhi_identities.id"), nullable=True)
    nhi_name = db.Column(db.String(200))
    alert_type = db.Column(db.String(60))
    severity = db.Column(db.String(20))  # Low, Medium, High, Critical
    description = db.Column(db.String(300))
    reason = db.Column(db.String(300))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default="Open")  # Open, Acknowledged, Resolved
    dedup_key = db.Column(db.String(250), unique=True, nullable=True)


class CollectorStatus(db.Model):
    __tablename__ = "collector_status"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(60), unique=True)
    status = db.Column(db.String(20), default="Unavailable")  # Connected, Running, Unavailable, Error
    last_run = db.Column(db.DateTime, nullable=True)
    last_message = db.Column(db.String(300), default="")
    items_collected = db.Column(db.Integer, default=0)
