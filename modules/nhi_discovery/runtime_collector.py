"""Runtime monitoring collector (eBPF/Tetragon), with a safe demo fallback.

Does not require eBPF/Tetragon to be installed. If unavailable, generates
demo runtime events so the pipeline can still be demonstrated end to end.
"""
import logging

logger = logging.getLogger("collectors.runtime")


def collect(config, known_nhi_names):
    if config.RUNTIME_MONITORING_ENABLED and config.TETRAGON_ENABLED:
        try:
            # Real integration point: read Tetragon/eBPF JSON event stream here.
            # Left as an integration stub since it requires a live eBPF/Tetragon
            # deployment which is environment-specific.
            raise NotImplementedError("Tetragon integration not configured")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Runtime collector (live) failed, falling back to demo: %s", exc)

    from .demo_generator import generate_demo_runtime_events

    events = generate_demo_runtime_events(known_nhi_names, count=15)
    return events, "DEMO MODE: generated synthetic runtime events", False
