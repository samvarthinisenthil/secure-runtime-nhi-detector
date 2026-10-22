"""Simulates the full pipeline described in the automation spec:

New NHI discovered -> Permissions discovered -> Runtime activity generated ->
Risk calculated -> Anomaly calculated -> Privilege creep calculated ->
Final risk generated -> Alert generated -> Dashboard API updated
"""
from db_models import NHIIdentity, Alert
from modules import pipeline


def test_full_pipeline_end_to_end(app, app_config):
    with app.app_context():
        # 1. Discovery (falls back to DEMO MODE since no external services enabled)
        discovery_summary = pipeline.run_discovery(app_config)
        assert discovery_summary.get("demo_mode") is True
        assert NHIIdentity.query.count() > 0

        # 2. Runtime activity generation
        runtime_summary = pipeline.run_runtime(app_config)
        assert runtime_summary["count"] > 0

        # 3. Analysis: risk + anomaly + privilege creep + alerts
        analysis_summary = pipeline.run_analysis_and_alerts(app_config)
        assert analysis_summary["analyzed"] == NHIIdentity.query.count()

        # 4. Every analyzed NHI should now have a final risk assigned
        for nhi in NHIIdentity.query.all():
            assert nhi.final_risk in ("Low", "Medium", "High", "Critical")
            assert 0 <= nhi.final_score <= 100

        # 5. Dashboard API reflects the results
        with app.test_client() as client:
            client.post("/login", data={"username": "admin", "password": "admin123"})
            resp = client.get("/api/dashboard")
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["overview"]["total_nhis"] == NHIIdentity.query.count()

            nhis_resp = client.get("/api/nhis")
            assert nhis_resp.status_code == 200
            assert len(nhis_resp.get_json()) > 0
