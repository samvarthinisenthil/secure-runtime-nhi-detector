"""Reusable anomaly-detection service using the trained Isolation Forest."""
import os
import logging
import joblib

logger = logging.getLogger("ml.anomaly_engine")

_MODEL_CACHE = {"bundle": None, "loaded": False}


def _model_path(config):
    return os.path.join(config.MODELS_DIR, "anomaly_model.pkl")


def _load(config):
    if _MODEL_CACHE["loaded"]:
        return _MODEL_CACHE["bundle"]
    path = _model_path(config)
    if not os.path.exists(path):
        logger.warning("Anomaly model not found at %s", path)
        _MODEL_CACHE["bundle"] = None
    else:
        _MODEL_CACHE["bundle"] = joblib.load(path)
    _MODEL_CACHE["loaded"] = True
    return _MODEL_CACHE["bundle"]


def is_available(config):
    return _load(config) is not None


def predict(config, feature_vector):
    """Returns dict: status (Normal/Anomaly), score (higher = more anomalous)."""
    bundle = _load(config)
    if bundle is None:
        return {"status": "Unknown", "score": 0.0, "error": "model_missing"}

    model = bundle["model"]
    try:
        raw_pred = model.predict([feature_vector])[0]  # 1 = normal, -1 = anomaly
        raw_score = model.decision_function([feature_vector])[0]  # higher = more normal
        anomaly_score = float(max(0.0, -raw_score) * 100)  # flip + scale for display
        status = "Anomaly" if raw_pred == -1 else "Normal"
        return {"status": status, "score": round(anomaly_score, 2)}
    except Exception as exc:  # noqa: BLE001
        logger.error("Anomaly prediction failed: %s", exc)
        return {"status": "Unknown", "score": 0.0, "error": str(exc)}
