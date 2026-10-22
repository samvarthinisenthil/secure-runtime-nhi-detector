"""Kubernetes ServiceAccount / RBAC NHI discovery collector."""
import logging

logger = logging.getLogger("collectors.kubernetes")


def collect(config):
    if not config.KUBERNETES_ENABLED:
        return [], "Kubernetes collector disabled (KUBERNETES_ENABLED=false)"

    try:
        from kubernetes import client, config as kconfig
    except ImportError:
        return [], "kubernetes python client not installed"

    from .common import make_nhi

    results = []
    try:
        if config.KUBECONFIG:
            kconfig.load_kube_config(config_file=config.KUBECONFIG)
        else:
            kconfig.load_kube_config()

        v1 = client.CoreV1Api()
        rbac = client.RbacAuthorizationV1Api()

        # Pre-index role bindings per service account for permission counts
        bindings_by_sa = {}
        for rb in rbac.list_role_binding_for_all_namespaces().items:
            for subj in rb.subjects or []:
                if subj.kind == "ServiceAccount":
                    key = f"{subj.namespace}/{subj.name}"
                    bindings_by_sa.setdefault(key, []).append(rb.role_ref.name)

        for sa in v1.list_service_account_for_all_namespaces().items:
            key = f"{sa.metadata.namespace}/{sa.metadata.name}"
            perms = bindings_by_sa.get(key, [])
            results.append(
                make_nhi(
                    name=sa.metadata.name,
                    nhi_type="Kubernetes Service Account",
                    source="kubernetes",
                    status="active",
                    permissions=perms,
                    last_seen=sa.metadata.creation_timestamp.isoformat()
                    if sa.metadata.creation_timestamp
                    else None,
                    metadata={"namespace": sa.metadata.namespace},
                )
            )

        return results, f"Kubernetes collector completed: {len(results)} identities"

    except Exception as exc:  # noqa: BLE001
        logger.warning("Kubernetes collector failed: %s", exc)
        return [], f"Kubernetes collector error: {exc}"
