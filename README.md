# NHI Sentinel — Secure Runtime & NHI Privilege Creep Detector

Automated Flask-based platform for discovering Non-Human Identities (NHIs),
scoring their risk with ML, detecting privilege creep, assessing the availability
of SLSA supply-chain evidence, correlating runtime activity, and raising alerts — all
wired end-to-end with a live dashboard.

## Quick Start (Kali Linux / any Linux)

```bash
cd nhi-detector
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# edit .env if you want to enable real AWS/Kubernetes/CI-CD integrations

# Train the ML models (RandomForest risk classifier + IsolationForest anomaly model)
python -m modules.ml_engine.train_models

# Start the app
python app.py
```

Open **http://localhost:5000** and log in with the seeded default account:

```
username: admin
password: admin123
```

**Change this password immediately** — go to your database or add a
change-password route before any real deployment.

## What runs automatically

On startup, a background scheduler (APScheduler) runs:

| Job | Default interval | Purpose |
|---|---|---|
| NHI discovery | 900s (`NHI_SCAN_INTERVAL`) | Runs AWS/Kubernetes/CI-CD collectors, falls back to DEMO MODE if none are enabled |
| Runtime/permission sync | 900s (`PERMISSION_SCAN_INTERVAL`) | Collects runtime events (eBPF/Tetragon integration point, demo fallback) |
| Risk analysis | 900s (`RISK_SCAN_INTERVAL`) | Runs ML risk + anomaly models, privilege creep, SLSA, combined scoring, and alert generation for every NHI |

You can also trigger the whole pipeline manually from the dashboard's
**Run Now** button, or `POST /api/run-pipeline`.

## Enabling real integrations

All external integrations are **off by default** and the app runs safely in
DEMO MODE without them. To enable:

**AWS IAM** — set in `.env`:
```
AWS_ENABLED=true
AWS_PROFILE=your-profile   # or leave blank to use env vars / instance role
AWS_REGION=us-east-1
```
Requires read-only IAM permissions (`iam:ListUsers`, `iam:ListRoles`,
`iam:ListAttachedUserPolicies`, etc.) via AWS CLI config, environment
variables, an IAM role, or a named profile. Never uses root credentials.

**Kubernetes** — set in `.env`:
```
KUBERNETES_ENABLED=true
KUBECONFIG=/path/to/kubeconfig   # optional, defaults to ~/.kube/config
```

**CI/CD (GitHub)** — set in `.env`:
```
CICD_ENABLED=true
GITHUB_TOKEN=ghp_xxx
GITHUB_ORG=your-org
```
Only metadata and a token fingerprint (SHA-256, first 12 chars) are ever
stored — never the raw token.

**Runtime monitoring (eBPF/Tetragon)** — `RUNTIME_MONITORING_ENABLED=true`
and `TETRAGON_ENABLED=true` in `.env`. The integration point is
`modules/nhi_discovery/runtime_collector.py` — wire in your Tetragon/eBPF
event stream there. Until you do, the app safely generates demo runtime
events so the correlation and dashboard pipeline stays demonstrable.

Any collector that fails or is disabled never crashes the app — it's
reported through `/api/collector-status` and the dashboard, and every other
collector keeps running independently.

## Project layout

```
app.py                      Flask app factory + entrypoint
config.py                   All configuration (env-driven)
db_models.py                SQLAlchemy models
extensions.py                db / login manager
scheduler.py                Background job scheduler

modules/
  nhi_discovery/            AWS / Kubernetes / CI-CD / runtime collectors,
                             collector_manager.py (orchestration + DB sync),
                             demo_generator.py (DEMO MODE data)
  ml_engine/                 train_models.py, risk_engine.py, anomaly_engine.py,
                             features.py
  privilege_creep/          creep_engine.py
  slsa/                      slsa_engine.py
  alert_engine/              alert_engine.py (deduplicated alerts)
  security_engine.py         Combined weighted risk scoring
  pipeline.py                 Orchestrates discover -> analyze -> alert
  reports.py                  PDF report generation

blueprints_auth.py, blueprints_dashboard.py, blueprints_nhi.py,
blueprints_pages.py, blueprints_api.py   Flask routes (REST API is in
                                          blueprints_api.py)

templates/, static/          Dark cybersecurity-themed dashboard UI
tests/                       Unit + end-to-end pipeline tests
```

## REST API

```
GET  /api/dashboard
GET  /api/nhis
GET  /api/nhis/<id>
GET  /api/risk
GET  /api/anomalies
GET  /api/privilege-creep?severity=Critical|High|Medium|Low
GET  /api/runtime-events
GET  /api/slsa
GET  /api/alerts?severity=&status=&alert_type=
POST /api/alerts/<id>/acknowledge
POST /api/alerts/<id>/resolve
GET  /api/collector-status
POST /api/run-pipeline
GET  /api/reports/csv
GET  /api/reports/pdf
```

## Running tests

```bash
pip install pytest
pytest tests/ -v
```

`tests/test_end_to_end.py` simulates the full pipeline: discovery (DEMO
MODE) → permission sync → runtime activity → ML risk prediction → anomaly
detection → privilege creep scoring → combined final risk → alert
generation → dashboard API reflecting the results.

## Provenance evidence trust gate

The CI/CD collector discovers repository and token metadata, not trusted build
attestations. The SLSA view therefore distinguishes:

| State | Meaning | Risk treatment |
|---|---|---|
| `Unverified` | A real CI/CD identity lacks a configured trusted attestation verifier | Conservative 70/100 provenance component and a review alert |
| `Simulated` | Synthetic CI/CD demonstration identity | No provenance score or verification alert |
| `NotApplicable` | Identity not discovered through CI/CD | No provenance score or verification alert |

When the provenance signal is omitted, the other four component weights are
normalized to sum to 1. A missing attestation is not evidence of a compromised
artifact; it means trust has not been established. No SLSA level, commit digest,
artifact hash or successful verification is fabricated. Re-run the analysis
pipeline after upgrading an existing database to refresh old assessments and
combined risk scores; manually review any historical alerts created by older code.
A real cryptographic attestation verifier and trusted artifact source are future
integrations. This lab does not claim a SLSA level or signed provenance.

## Retraining the ML models

The Random Forest risk classifier and Isolation Forest anomaly detector are
trained on synthetic-but-realistic data in
`modules/ml_engine/train_models.py`. Swap in your own labeled dataset there
when you have real historical risk/anomaly data, then re-run:

```bash
python -m modules.ml_engine.train_models
```

Models are loaded once at first use and cached in memory — they are **not**
retrained on every request or dashboard refresh.

## Security notes

- Passwords are hashed with Werkzeug's PBKDF2 (`generate_password_hash`).
- No AWS/GitHub credentials are ever logged or shown in the UI — only
  fingerprints/ARNs/metadata.
- All external collector calls are read-only.
- The app degrades gracefully if AWS, Kubernetes, CI/CD, or the ML models
  are unavailable — it never crashes, it reports status instead.

## Known limitations (current scaffold)

- Runtime/eBPF integration is a stub (`runtime_collector.py`) — wire in your
  actual Tetragon/Falco event stream for LIVE MODE.
- ML models are trained on synthetic data; accuracy numbers reflect that,
  not real-world NHI behavior. Retrain on real data before relying on the
  risk scores for decisions.
- Demo-mode permission usage counts are not simulated (all start at 0),
  so demo privilege-creep/anomaly scores will skew high — this is expected
  and only affects the illustrative demo data path.
- No CSRF tokens are wired into the HTML forms yet (Flask-WTF is included
  in requirements for this purpose) — add before any internet-facing
  deployment.
