from datetime import datetime, timedelta
from types import SimpleNamespace

from modules.privilege_creep import creep_engine


def _perm(name, usage_count=0, last_used=None, first_seen=None):
    return SimpleNamespace(
        permission_name=name,
        usage_count=usage_count,
        last_used=last_used,
        first_seen=first_seen or (datetime.utcnow() - timedelta(days=60)),
    )


def test_no_permissions_gives_zero_score():
    result = creep_engine.calculate_creep([])
    assert result["creep_score"] == 0
    assert result["severity"] == "Low"


def test_all_used_permissions_low_score():
    perms = [_perm(f"perm{i}", usage_count=10, last_used=datetime.utcnow()) for i in range(5)]
    result = creep_engine.calculate_creep(perms)
    assert result["usage_ratio"] == 1.0
    assert result["severity"] in ("Low", "Medium")


def test_all_unused_stale_sensitive_high_score():
    perms = [_perm("iam:delete", usage_count=0), _perm("secretsmanager:read", usage_count=0)]
    result = creep_engine.calculate_creep(perms)
    assert result["unused_permissions"] == 2
    assert result["creep_score"] > 40
    assert result["severity"] in ("High", "Critical")


def test_recommendations_present():
    perms = [_perm("s3:read", usage_count=0)]
    result = creep_engine.calculate_creep(perms)
    assert len(result["recommendations"]) >= 1
