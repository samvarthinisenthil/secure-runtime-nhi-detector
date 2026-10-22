"""Generates realistic sample NHI + permission + runtime data for DEMO MODE.

Used whenever real collectors (AWS/Kubernetes/CI-CD/runtime) are disabled or
unavailable, so the full pipeline and dashboard can be demonstrated end to end.
"""
import random
from datetime import datetime, timedelta

from .common import make_nhi

_NAMES = [
    ("deploy-bot-prod", "Service Account", "cicd"),
    ("github-actions-bot", "CI/CD Token", "cicd"),
    ("s3-backup-role", "IAM Role", "aws"),
    ("lambda-exec-role", "IAM Role", "aws"),
    ("payment-api-key", "API Key", "aws"),
    ("k8s-ingress-sa", "Kubernetes Service Account", "kubernetes"),
    ("k8s-monitoring-sa", "Kubernetes Service Account", "kubernetes"),
    ("legacy-batch-token", "Access Token", "cicd"),
    ("terraform-ci-bot", "Machine Account", "cicd"),
    ("analytics-service-account", "Service Account", "aws"),
]

_PERMISSION_POOL = [
    "repo:read", "repo:write", "artifact:read", "deploy:write", "s3:GetObject",
    "s3:PutObject", "s3:DeleteObject", "ec2:DescribeInstances", "iam:PassRole",
    "secretsmanager:GetSecretValue", "lambda:InvokeFunction", "logs:PutLogEvents",
    "kms:Decrypt", "rds:DescribeDBInstances", "sts:AssumeRole",
]


def generate_demo_nhis(count=None):
    entries = _NAMES if count is None else random.sample(_NAMES, min(count, len(_NAMES)))
    results = []
    for name, nhi_type, source in entries:
        perm_count = random.randint(4, 14)
        perms = random.sample(_PERMISSION_POOL, perm_count)
        last_seen = (datetime.utcnow() - timedelta(hours=random.randint(0, 200))).isoformat()
        results.append(
            make_nhi(
                name=name,
                nhi_type=nhi_type,
                source=source,
                status="active",
                permissions=perms,
                last_seen=last_seen,
                metadata={"demo": True},
            )
        )
    return results


def generate_demo_runtime_events(nhi_names, count=15):
    event_types = ["process_exec", "file_access", "network_connect", "privilege_change", "container_activity"]
    actions = ["read", "write", "execute", "connect", "elevate"]
    severities = ["info", "warning", "critical"]
    events = []
    for _ in range(count):
        events.append(
            {
                "timestamp": (datetime.utcnow() - timedelta(minutes=random.randint(0, 600))).isoformat(),
                "nhi_name": random.choice(nhi_names) if nhi_names else "unknown-nhi",
                "event_type": random.choice(event_types),
                "process": random.choice(["python3", "curl", "bash", "kubectl", "terraform"]),
                "resource": random.choice(["/etc/passwd", "s3://bucket/data", "api.internal/deploy", "db.internal"]),
                "action": random.choice(actions),
                "source": "demo",
                "severity": random.choices(severities, weights=[0.7, 0.22, 0.08])[0],
            }
        )
    return events
