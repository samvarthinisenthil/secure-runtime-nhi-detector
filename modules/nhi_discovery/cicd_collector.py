"""GitHub Actions style CI/CD NHI discovery collector.

Only metadata/fingerprints are ever stored — never raw tokens or secrets.
"""
import hashlib
import logging

logger = logging.getLogger("collectors.cicd")


def _fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12]


def collect(config):
    if not config.CICD_ENABLED:
        return [], "CI/CD collector disabled (CICD_ENABLED=false)"

    if not config.GITHUB_TOKEN or not config.GITHUB_ORG:
        return [], "CI/CD collector missing GITHUB_TOKEN/GITHUB_ORG"

    from .common import make_nhi

    try:
        import requests
    except ImportError:
        return [], "requests not installed"

    results = []
    try:
        headers = {"Authorization": f"Bearer {config.GITHUB_TOKEN}"}
        resp = requests.get(
            f"https://api.github.com/orgs/{config.GITHUB_ORG}/repos",
            headers=headers,
            timeout=10,
        )
        resp.raise_for_status()
        repos = resp.json()

        for repo in repos:
            name = f"github-actions-bot@{repo['name']}"
            results.append(
                make_nhi(
                    name=name,
                    nhi_type="CI/CD Token",
                    source="cicd",
                    status="active",
                    permissions=["repo:read", "repo:write", "actions:write"],
                    metadata={
                        "repository": repo["full_name"],
                        "token_fingerprint": _fingerprint(config.GITHUB_TOKEN),
                    },
                )
            )

        return results, f"CI/CD collector completed: {len(results)} identities"

    except Exception as exc:  # noqa: BLE001
        logger.warning("CI/CD collector failed: %s", exc)
        return [], f"CI/CD collector error: {exc}"
