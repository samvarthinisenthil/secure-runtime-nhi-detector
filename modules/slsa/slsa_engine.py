"""Assess whether meaningful provenance evidence is available for an identity.

Identity discovery metadata is not signed build provenance. This scaffold has
no attestation verifier, so it must never invent artifact hashes, levels or a
successful verification. Demo records are explicitly simulated.
"""
from datetime import datetime

from extensions import db
from db_models import SLSARecord


def evidence_status(nhi):
    """Return a stable status and reason without granting trust to metadata."""
    if nhi.source != "cicd":
        return "NotApplicable", "This identity was not discovered as a CI/CD identity."
    metadata = nhi.metadata_dict()
    if isinstance(metadata, dict) and metadata.get("demo") is True:
        return "Simulated", "Synthetic CI/CD identity; no real attestation was checked."
    return "Unverified", "No trusted artifact attestation verifier is configured."


def verify_for_nhi(nhi):
    """Persist evidence availability; the name is retained for API compatibility."""
    record = SLSARecord.query.filter_by(nhi_id=nhi.id).first()
    if not record:
        record = SLSARecord(nhi_id=nhi.id)
        db.session.add(record)

    status, _reason = evidence_status(nhi)
    metadata = nhi.metadata_dict()
    repository = metadata.get("repository") if isinstance(metadata, dict) else None
    # Repository is inventory metadata only; never evidence of a trusted build.
    record.repository = repository[:200] if status == "Unverified" and isinstance(repository, str) else ""
    # Clear fabricated fields from older demo assessments, including prior records.
    record.commit_sha = ""
    record.artifact_sha256 = ""
    record.slsa_level = 0
    record.verification_status = status
    record.risk_level = "Medium" if status == "Unverified" else "Unknown"
    record.last_verification = datetime.utcnow()
    db.session.commit()
    return record


def get_status_for_nhi(nhi):
    """Report current evidence status rather than a stale stored trust claim."""
    return evidence_status(nhi)[0]


def assessment_view(nhi, record):
    """Serialize evidence without resurfacing misleading records from older versions."""
    status, reason = evidence_status(nhi)
    metadata = nhi.metadata_dict()
    repository = metadata.get("repository") if isinstance(metadata, dict) else None
    assessed = (
        record and record.verification_status == status and record.slsa_level == 0
        and not record.commit_sha and not record.artifact_sha256 and record.last_verification
    )
    return {
        "nhi_id": nhi.id,
        "repository": repository[:200] if status == "Unverified" and isinstance(repository, str) else "",
        "commit_sha": "",
        "artifact_sha256": "",
        "slsa_level": 0,
        "verification_status": status,
        "risk_level": "Medium" if status == "Unverified" else "Unknown",
        "evidence_reason": reason,
        "last_verification": assessed.isoformat() if assessed else None,
    }
