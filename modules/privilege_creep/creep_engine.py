"""Calculates privilege creep for an NHI from its permission usage records."""
from datetime import datetime

_SENSITIVE_KEYWORDS = ("secret", "kms", "iam", "delete", "assume", "root", "admin")


def calculate_creep(permissions):
    """permissions: list[PermissionUsage]. Returns a dict of creep metrics."""
    total = len(permissions)
    if total == 0:
        return {
            "total_permissions": 0,
            "used_permissions": 0,
            "unused_permissions": 0,
            "usage_ratio": 0.0,
            "creep_score": 0.0,
            "severity": "Low",
            "recommendations": ["No permissions recorded yet"],
        }

    used = [p for p in permissions if p.usage_count and p.usage_count > 0]
    unused = total - len(used)
    usage_ratio = (len(used) / total) if total else 0.0

    # Base creep score from unused ratio
    unused_ratio = 1 - usage_ratio
    score = unused_ratio * 60

    # Age factor: permissions unused for a long time increase score
    now = datetime.utcnow()
    stale_count = 0
    for p in permissions:
        reference = p.last_used or p.first_seen
        if reference and (now - reference).days > 30 and (p.usage_count or 0) == 0:
            stale_count += 1
    if total:
        score += (stale_count / total) * 25

    # Sensitivity factor
    sensitive_unused = sum(
        1
        for p in permissions
        if (p.usage_count or 0) == 0 and any(k in p.permission_name.lower() for k in _SENSITIVE_KEYWORDS)
    )
    score += min(sensitive_unused * 5, 15)

    score = round(min(score, 100), 2)

    if score < 20:
        severity = "Low"
    elif score < 45:
        severity = "Medium"
    elif score < 70:
        severity = "High"
    else:
        severity = "Critical"

    recommendations = []
    if unused > 0:
        recommendations.append(f"Review {unused} unused permission(s) for least-privilege reduction")
    if stale_count > 0:
        recommendations.append(f"{stale_count} permission(s) have not been used for 30+ days")
    if sensitive_unused > 0:
        recommendations.append(f"{sensitive_unused} unused sensitive permission(s) increase risk exposure")
    if not recommendations:
        recommendations.append("Permission usage looks healthy — no action needed")

    return {
        "total_permissions": total,
        "used_permissions": len(used),
        "unused_permissions": unused,
        "usage_ratio": round(usage_ratio, 4),
        "creep_score": score,
        "severity": severity,
        "recommendations": recommendations,
    }
