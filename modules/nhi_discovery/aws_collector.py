"""Read-only AWS IAM NHI discovery collector.

Never uses root credentials. Relies on the standard boto3 credential chain
(AWS CLI config, environment variables, IAM role, or a named profile via
AWS_PROFILE). Read-only IAM APIs only. Any failure is caught and reported
through the collector status instead of crashing the app.
"""
import logging

logger = logging.getLogger("collectors.aws")


def collect(config):
    """Returns (nhi_list, status_message). Never raises."""
    if not config.AWS_ENABLED:
        return [], "AWS collector disabled (AWS_ENABLED=false)"

    try:
        import boto3
    except ImportError:
        return [], "boto3 not installed"

    from .common import make_nhi

    results = []
    try:
        session_kwargs = {"region_name": config.AWS_REGION}
        if config.AWS_PROFILE:
            session_kwargs["profile_name"] = config.AWS_PROFILE
        session = boto3.Session(**session_kwargs)
        iam = session.client("iam")

        # IAM users
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page.get("Users", []):
                attached = iam.list_attached_user_policies(UserName=user["UserName"]).get(
                    "AttachedPolicies", []
                )
                inline = iam.list_user_policies(UserName=user["UserName"]).get("PolicyNames", [])
                perms = [p["PolicyName"] for p in attached] + list(inline)
                results.append(
                    make_nhi(
                        name=user["UserName"],
                        nhi_type="Service Account",
                        source="aws",
                        status="active",
                        permissions=perms,
                        last_seen=user.get("PasswordLastUsed", user["CreateDate"]).isoformat()
                        if user.get("PasswordLastUsed") or user.get("CreateDate")
                        else None,
                        metadata={"arn": user["Arn"], "created": user["CreateDate"].isoformat()},
                    )
                )

        # IAM roles
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page.get("Roles", []):
                attached = iam.list_attached_role_policies(RoleName=role["RoleName"]).get(
                    "AttachedPolicies", []
                )
                inline = iam.list_role_policies(RoleName=role["RoleName"]).get("PolicyNames", [])
                perms = [p["PolicyName"] for p in attached] + list(inline)
                results.append(
                    make_nhi(
                        name=role["RoleName"],
                        nhi_type="IAM Role",
                        source="aws",
                        status="active",
                        permissions=perms,
                        last_seen=role["CreateDate"].isoformat(),
                        metadata={"arn": role["Arn"], "created": role["CreateDate"].isoformat()},
                    )
                )

        return results, f"AWS collector completed: {len(results)} identities"

    except Exception as exc:  # noqa: BLE001
        logger.warning("AWS collector failed: %s", exc)
        return [], f"AWS collector error: {exc}"
