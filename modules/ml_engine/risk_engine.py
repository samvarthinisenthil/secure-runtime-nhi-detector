"""Reusable risk-prediction service. Loads the trained model once (module-level
cache) rather than on every request."""
import os
import logging
import joblib

logger = logging.getLogger("ml.risk_engine")

_MODEL_CACHE = {"bundle": None, "loaded": False}


def _model_path(config):
    return os.path.join(config.MODELS_DIR, "risk_model.pkl")


def _load(config):
    if _MODEL_CACHE["loaded"]:
        return _MODEL_CACHE["bundle"]
    path = _model_path(config)
    if not os.path.exists(path):
        logger.warning("Risk model not found at %s", path)
        _MODEL_CACHE["bundle"] = None
    else:
        _MODEL_CACHE["bundle"] = joblib.load(path)
    _MODEL_CACHE["loaded"] = True
    return _MODEL_CACHE["bundle"]


def is_available(config):
    return _load(config) is not None


def predict(config, feature_vector):
    """Returns dict: risk_level, risk_score (0-100), confidence (0-1)."""
    bundle = _load(config)
    if bundle is None:
        return {"risk_level": "Unknown", "risk_score": 0.0, "confidence": 0.0, "error": "model_missing"}

    model = bundle["model"]
    try:
        proba = model.predict_proba([feature_vector])[0]
        classes = list(model.classes_)
        best_idx = proba.argmax()
        risk_level = classes[best_idx]
        confidence = float(proba[best_idx])
        order = {"Low": 25, "Medium": 50, "High": 75, "Critical": 95}
        risk_score = float(order.get(risk_level, 50))
        return {"risk_level": risk_level, "risk_score": risk_score, "confidence": confidence}
    except Exception as exc:  # noqa: BLE001
        logger.error("Risk prediction failed: %s", exc)
        return {"risk_level": "Unknown", "risk_score": 0.0, "confidence": 0.0, "error": str(exc)}
