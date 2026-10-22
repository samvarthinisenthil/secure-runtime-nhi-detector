"""Runs every collector independently, normalizes results, and syncs the DB.

A failure in any single collector never stops the others or crashes the app.
"""
import logging
from datetime import datetime

from extensions import db
from db_models import NHIIdentity, PermissionUsage, CollectorStatus, RuntimeEvent
from . import aws_collector, kubernetes_collector, cicd_collector, demo_generator

logger = logging.getLogger("collectors.manager")


def _update_collector_status(name, status, message, items=0):
    row = CollectorStatus.query.filter_by(name=name).first()
    if not row:
        row = CollectorStatus(name=name)
        db.session.add(row)
    row.status = status
    row.last_message = message
    row.items_collected = items
    row.last_run = datetime.utcnow()
    db.session.commit()


def _sync_nhi(entry):
    """Insert or update a single normalized NHI dict into the database."""
    nhi = NHIIdentity.query.filter_by(name=entry["name"], source=entry["source"]).first()
    if not nhi:
        nhi = NHIIdentity(name=entry["name"], source=entry["source"])
        db.session.add(nhi)

    nhi.nhi_type = entry["nhi_type"]
    nhi.status = entry.get("status", "active")
    nhi.permissions_count = entry.get("permissions_count", 0)
    nhi.set_metadata(entry.get("metadata", {}))
    nhi.last_seen = datetime.utcnow()
    db.session.flush()  # ensure nhi.id is available

    # Sync permissions (insert new ones, keep existing usage stats)
    existing_perms = {p.permission_name for p in nhi.permissions}
    for perm_name in entry.get("permissions", []):
        if perm_name not in existing_perms:
            db.session.add(
                PermissionUsage(nhi_id=nhi.id, permission_name=perm_name, permission_source=entry["source"])
            )
    return nhi


def run_all_collectors(config):
    """Runs AWS, Kubernetes, and CI/CD collectors; syncs results to DB.

    Returns a summary dict. Never raises.
    """
    summary = {}
    all_entries = []

    for collector_name, module in (
        ("aws", aws_collector),
        ("kubernetes", kubernetes_collector),
        ("cicd", cicd_collector),
    ):
        try:
            entries, message = module.collect(config)
        except Exception as exc:  # noqa: BLE001
            entries, message = [], f"Unhandled collector error: {exc}"
            logger.error("Collector %s crashed: %s", collector_name, exc)

        status = "Connected" if entries else ("Error" if "error" in message.lower() else "Unavailable")
        _update_collector_status(collector_name, status, message, len(entries))
        summary[collector_name] = {"status": status, "message": message, "count": len(entries)}
        all_entries.extend(entries)

    # DEMO MODE fallback: if nothing real was discovered, seed demo identities
    # so the whole platform remains demonstrable.
    demo_mode = len(all_entries) == 0
    if demo_mode:
        demo_entries = demo_generator.generate_demo_nhis()
        all_entries.extend(demo_entries)
        _update_collector_status(
            "demo", "Running", f"DEMO MODE: generated {len(demo_entries)} sample identities", len(demo_entries)
        )
        summary["demo"] = {"status": "Running", "count": len(demo_entries)}

    synced = []
    for entry in all_entries:
        nhi = _sync_nhi(entry)
        synced.append(nhi)

    db.session.commit()

    summary["total_synced"] = len(synced)
    summary["demo_mode"] = demo_mode
    return summary, synced


def run_runtime_collection(config):
    """Runs runtime/eBPF collection (or demo fallback) and stores events."""
    from . import runtime_collector

    known_names = [n.name for n in NHIIdentity.query.all()]
    events, message, live = runtime_collector.collect(config, known_names)

    for ev in events:
        db.session.add(
            RuntimeEvent(
                timestamp=datetime.fromisoformat(ev["timestamp"]),
                nhi_name=ev["nhi_name"],
                event_type=ev["event_type"],
                process=ev["process"],
                resource=ev["resource"],
                action=ev["action"],
                source=ev["source"],
                severity=ev["severity"],
            )
        )
    db.session.commit()

    status = "Running" if live else "Unavailable"
    _update_collector_status("runtime", status if live else "Running", message, len(events))
    return {"count": len(events), "message": message, "live": live}
