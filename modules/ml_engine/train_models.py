"""Trains the Risk Classification (RandomForest) and Anomaly Detection
(IsolationForest) models on synthetic-but-realistic data, and saves them to
models/risk_model.pkl and models/anomaly_model.pkl.

Run once (or whenever you want to retrain):
    python -m modules.ml_engine.train_models
"""
import os
import random
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

from .features import FEATURE_NAMES

random.seed(42)
np.random.seed(42)

MODELS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "models")


def _label_risk(f):
    perms, unused, ratio, days, sensitive, runtime_ct, critical = f
    score = (
        (unused / max(perms, 1)) * 35
        + sensitive * 8
        + min(days, 90) / 90 * 20
        + critical * 12
        + (1 - ratio) * 15
    )
    if score < 20:
        return "Low"
    if score < 40:
        return "Medium"
    if score < 65:
        return "High"
    return "Critical"


def _generate_dataset(n=4000):
    X, y = [], []
    for _ in range(n):
        perms = random.randint(1, 80)
        used = random.randint(0, perms)
        unused = perms - used
        ratio = used / perms if perms else 0
        days = random.randint(0, 200)
        sensitive = random.randint(0, min(perms, 15))
        runtime_ct = random.randint(0, 50)
        critical = random.randint(0, min(runtime_ct, 5))
        feats = [perms, unused, ratio, days, sensitive, runtime_ct, critical]
        X.append(feats)
        y.append(_label_risk(feats))
    return np.array(X, dtype=float), np.array(y)


def train_risk_model():
    X, y = _generate_dataset()
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    clf = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42)
    clf.fit(X_train, y_train)
    acc = accuracy_score(y_test, clf.predict(X_test))
    print(f"Risk model test accuracy: {acc * 100:.2f}%")
    return clf, acc


def train_anomaly_model():
    X, _ = _generate_dataset(n=3000)
    model = IsolationForest(n_estimators=200, contamination=0.08, random_state=42)
    model.fit(X)
    return model


def main():
    os.makedirs(MODELS_DIR, exist_ok=True)
    risk_model, acc = train_risk_model()
    anomaly_model = train_anomaly_model()

    joblib.dump({"model": risk_model, "features": FEATURE_NAMES, "accuracy": acc},
                os.path.join(MODELS_DIR, "risk_model.pkl"))
    joblib.dump({"model": anomaly_model, "features": FEATURE_NAMES},
                os.path.join(MODELS_DIR, "anomaly_model.pkl"))
    print(f"Models saved to {MODELS_DIR}")


if __name__ == "__main__":
    main()
