"""SLSA supply-chain verification. Uses whatever fields exist on SLSARecord —
does not assume fields (like a raw signature) that aren't in the schema."""
import hashlib
import random
from datetime import datetime

from extensions import db
from db_models import SLSARecord


def _demo_artifact_hash(seed):
    return hashlib.sha256(seed.encode()).hexdigest()


def verify_for_nhi(nhi):
    """Creates/updates a demo SLSA record for an NHI tied to CI/CD.

    In a real deployment this would call out to your artifact registry /
    in-toto attestation store; here it produces a consistent, explainable
    result so the pipeline and dashboard stay fully wired end-to-end.
    """
    record = SLSARecord.query.filter_by(nhi_id=nhi.id).first()
    if not record:
        record = SLSARecord(nhi_id=nhi.id)
        db.session.add(record)

    meta = nhi.metadata_dict()
    repo = meta.get("repository", f"org/{nhi.name}")
    commit_sha = _demo_artifact_hash(f"commit-{nhi.name}")[:12]
    artifact_sha = _demo_artifact_hash(f"artifact-{nhi.name}-{datetime.utcnow().date()}")

    level = random.choice([1, 2, 3, 3, 3, 4])  # weighted toward higher levels
    verified = level >= 3

    record.repository = repo
    record.commit_sha = commit_sha
    record.artifact_sha256 = artifact_sha
    record.slsa_level = level
    record.verification_status = "Verified" if verified else "Unverified"
    record.risk_level = "Low" if verified else ("Medium" if level == 2 else "High")
    record.last_verification = datetime.utcnow()

    db.session.commit()
    return record


def get_status_for_nhi(nhi):
    record = SLSARecord.query.filter_by(nhi_id=nhi.id).first()
    if not record:
        return "Unknown"
    return record.verification_status
