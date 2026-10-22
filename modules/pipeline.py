"""Orchestrates the full DISCOVER -> COLLECT -> ANALYZE -> DETECT -> SCORE ->
ALERT pipeline. Called by the scheduler and by manual "run now" API triggers.
"""
import logging

from extensions import db
from db_models import NHIIdentity
from modules.nhi_discovery import collector_manager
from modules import security_engine
from modules.alert_engine import alert_engine

logger = logging.getLogger("pipeline")


def run_discovery(config):
    summary, _synced = collector_manager.run_all_collectors(config)
    logger.info("Discovery complete: %s", summary)
    return summary


def run_runtime(config):
    return collector_manager.run_runtime_collection(config)


def run_analysis_and_alerts(config):
    """Runs the security engine + alert engine for every known NHI."""
    nhis = NHIIdentity.query.all()
    results = []
    total_alerts = 0
    for nhi in nhis:
        try:
            result = security_engine.evaluate(config, nhi)
            alerts = alert_engine.evaluate_and_alert(nhi, result)
            total_alerts += len(alerts)
            results.append({"nhi": nhi.name, "final_risk": result["final_risk"]})
        except Exception as exc:  # noqa: BLE001
            logger.error("Analysis failed for %s: %s", nhi.name, exc)
            db.session.rollback()
    return {"analyzed": len(results), "alerts_generated": total_alerts, "details": results}


def run_full_pipeline(config):
    """DISCOVER -> COLLECT -> ANALYZE -> SCORE -> ALERT, in one call."""
    discovery = run_discovery(config)
    runtime = run_runtime(config)
    analysis = run_analysis_and_alerts(config)
    return {"discovery": discovery, "runtime": runtime, "analysis": analysis}
