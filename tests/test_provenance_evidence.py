"""Trust boundary regression tests using synthetic identities, no live credentials."""
from types import SimpleNamespace
import pytest

from extensions import db
from db_models import Alert, NHIIdentity, SLSARecord
from modules import security_engine
from modules.alert_engine import alert_engine
from modules.slsa import slsa_engine


def _identity(name, source, metadata=None):
    nhi = NHIIdentity(name=name, source=source, nhi_type="CI/CD Token" if source == "cicd" else "IAM Role")
    nhi.set_metadata(metadata or {})
    db.session.add(nhi)
    db.session.commit()
    return nhi


@pytest.mark.parametrize("source,metadata,expected", [
    ("cicd", {"repository": "example/fixture", "verification_status": "Verified", "slsa_level": 4}, "Unverified"),
    ("cicd", {"demo": True}, "Simulated"),
    ("cicd", {"demo": "true"}, "Unverified"),
    ("aws", {"repository": "example/fixture"}, "NotApplicable"),
    ("kubernetes", {"demo": True}, "NotApplicable"),
])
def test_assessment_is_deterministic_and_never_fabricates_evidence(app, source, metadata, expected):
    with app.app_context():
        nhi = _identity("fixture", source, metadata)
        first = slsa_engine.verify_for_nhi(nhi)
        initial = first.id
        second = slsa_engine.verify_for_nhi(nhi)
        assert second.id == initial
        assert second.verification_status == expected
        assert second.slsa_level == 0
        assert not second.artifact_sha256 and not second.commit_sha
        assert SLSARecord.query.filter_by(nhi_id=nhi.id).count() == 1


def test_missing_evidence_score_and_alert_are_only_for_real_cicd(app):
    with app.app_context():
        config = SimpleNamespace(ML_ENABLED=False)
        real = _identity("live-fixture", "cicd", {"repository": "example/fixture"})
        demo = _identity("demo-fixture", "cicd", {"demo": True})
        aws = _identity("aws-fixture", "aws")
        for nhi, expected, score in ((real, "Unverified", 20.5), (demo, "Simulated", 15.0), (aws, "NotApplicable", 15.0)):
            result = security_engine.evaluate(config, nhi)
            assert result["slsa_status"] == expected
            assert result["final_score"] == score
            alert_engine.evaluate_and_alert(nhi, result)
        alerts = Alert.query.filter_by(alert_type="slsa_verification_failed").all()
        assert [a.nhi_name for a in alerts] == ["live-fixture"]
        assert "No trusted artifact" in alerts[0].reason
        alert_engine.evaluate_and_alert(real, security_engine.evaluate(config, real))
        assert Alert.query.filter_by(alert_type="slsa_verification_failed").count() == 1


@pytest.mark.parametrize("legacy_status", ["Verified", "Unverified"])
def test_legacy_claim_is_hidden_from_api_and_cleared_on_reassessment(app, legacy_status):
    with app.app_context():
        nhi = _identity("legacy", "cicd", {"repository": "example/fixture"})
        nhi.slsa_status = legacy_status
        db.session.add(SLSARecord(nhi_id=nhi.id, repository="fake", commit_sha="x", artifact_sha256="y", slsa_level=4, verification_status=legacy_status, risk_level="Low"))
        db.session.commit()
        with app.test_client() as client:
            client.post("/login", data={"username": "admin", "password": "admin123"})
            rows = client.get("/api/slsa").get_json()
            row = next(r for r in rows if r["nhi_id"] == nhi.id)
            assert row["verification_status"] == "Unverified"
            assert row["artifact_sha256"] == "" and row["slsa_level"] == 0
            assert row["last_verification"] is None
            assert row["evidence_reason"]
            detail = client.get(f"/api/nhis/{nhi.id}").get_json()
            assert detail["slsa_status"] == "Unverified"
            assert detail["slsa"] == row
            csv = client.get("/api/reports/csv").get_data(as_text=True)
            assert "Verified" not in csv and "Unverified" in csv
        record = slsa_engine.verify_for_nhi(nhi)
        assert record.verification_status == "Unverified"
        assert record.slsa_level == 0 and not record.artifact_sha256
        assert slsa_engine.assessment_view(nhi, record)["last_verification"]
