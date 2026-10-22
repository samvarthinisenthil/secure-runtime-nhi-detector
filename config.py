import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _bool(name, default="false"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


class Config:
    BASE_DIR = BASE_DIR
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-insecure-key-change-me")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'nhi_detector.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    AWS_ENABLED = _bool("AWS_ENABLED")
    AWS_PROFILE = os.environ.get("AWS_PROFILE", "")
    AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")

    KUBERNETES_ENABLED = _bool("KUBERNETES_ENABLED")
    KUBECONFIG = os.environ.get("KUBECONFIG", "")

    CICD_ENABLED = _bool("CICD_ENABLED")
    GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
    GITHUB_ORG = os.environ.get("GITHUB_ORG", "")

    RUNTIME_MONITORING_ENABLED = _bool("RUNTIME_MONITORING_ENABLED")
    TETRAGON_ENABLED = _bool("TETRAGON_ENABLED")

    ML_ENABLED = _bool("ML_ENABLED", "true")

    NHI_SCAN_INTERVAL = int(os.environ.get("NHI_SCAN_INTERVAL", 900))
    PERMISSION_SCAN_INTERVAL = int(os.environ.get("PERMISSION_SCAN_INTERVAL", 900))
    RISK_SCAN_INTERVAL = int(os.environ.get("RISK_SCAN_INTERVAL", 900))
    ALERT_SCAN_INTERVAL = int(os.environ.get("ALERT_SCAN_INTERVAL", 60))

    MODELS_DIR = os.path.join(BASE_DIR, "models")
