"""Turns an NHIIdentity + its permission usage into a numeric feature vector.

Feature order MUST match train_models.py exactly.
FEATURE_NAMES is the single source of truth for both training and inference.
"""
from datetime import datetime

FEATURE_NAMES = [
    "permissions_count",
    "unused_permissions",
    "usage_ratio",
    "days_since_last_seen",
    "sensitive_permission_count",
    "runtime_event_count",
    "critical_runtime_events",
]

_SENSITIVE_KEYWORDS = ("secret", "kms", "iam", "delete", "assume", "root", "admin")


def extract_features(nhi, permissions, runtime_events):
    total = len(permissions)
    used = sum(1 for p in permissions if p.usage_count and p.usage_count > 0)
    unused = total - used
    usage_ratio = (used / total) if total else 0.0

    days_since_last_seen = 0
    if nhi.last_seen:
        days_since_last_seen = max(0, (datetime.utcnow() - nhi.last_seen).days)

    sensitive_count = sum(
        1 for p in permissions if any(k in p.permission_name.lower() for k in _SENSITIVE_KEYWORDS)
    )

    runtime_count = len(runtime_events)
    critical_events = sum(1 for e in runtime_events if e.severity == "critical")

    return [
        total,
        unused,
        usage_ratio,
        days_since_last_seen,
        sensitive_count,
        runtime_count,
        critical_events,
    ]
