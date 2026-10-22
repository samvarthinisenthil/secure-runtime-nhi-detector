"""Common NHI structure shared by every collector."""
from datetime import datetime

NHI_TYPES = [
    "Service Account",
    "API Key",
    "Access Token",
    "IAM Role",
    "Kubernetes Service Account",
    "CI/CD Token",
    "Machine Account",
]


def make_nhi(name, nhi_type, source, status="active", permissions=None, last_seen=None, metadata=None):
    permissions = permissions or []
    return {
        "name": name,
        "nhi_type": nhi_type,
        "source": source,
        "status": status,
        "permissions_count": len(permissions),
        "permissions": permissions,
        "last_seen": last_seen or datetime.utcnow().isoformat(),
        "metadata": metadata or {},
    }
