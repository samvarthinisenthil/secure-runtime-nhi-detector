"""Non-blocking background scheduler for periodic discovery/analysis.

Guards against duplicate scheduler instances when Flask's reloader spawns a
second process in development mode.
"""
import logging
from apscheduler.schedulers.background import BackgroundScheduler

logger = logging.getLogger("scheduler")

_scheduler = None


def init_scheduler(app, config):
    global _scheduler
    if _scheduler is not None:
        return _scheduler

    # Avoid double-start under the Flask reloader (WERKZEUG_RUN_MAIN is only
    # set in the reloaded child process).
    import os

    if app.debug and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        return None

    from modules import pipeline

    scheduler = BackgroundScheduler(daemon=True)

    def _job_discovery():
        with app.app_context():
            try:
                pipeline.run_discovery(config)
            except Exception as exc:  # noqa: BLE001
                logger.error("Scheduled discovery failed: %s", exc)

    def _job_runtime():
        with app.app_context():
            try:
                pipeline.run_runtime(config)
            except Exception as exc:  # noqa: BLE001
                logger.error("Scheduled runtime collection failed: %s", exc)

    def _job_analysis():
        with app.app_context():
            try:
                pipeline.run_analysis_and_alerts(config)
            except Exception as exc:  # noqa: BLE001
                logger.error("Scheduled analysis failed: %s", exc)

    scheduler.add_job(_job_discovery, "interval", seconds=config.NHI_SCAN_INTERVAL, id="nhi_discovery",
                       next_run_time=None)
    scheduler.add_job(_job_runtime, "interval", seconds=config.PERMISSION_SCAN_INTERVAL, id="runtime_collection")
    scheduler.add_job(_job_analysis, "interval", seconds=config.RISK_SCAN_INTERVAL, id="risk_analysis")

    scheduler.start()
    _scheduler = scheduler
    logger.info("Background scheduler started")
    return scheduler
