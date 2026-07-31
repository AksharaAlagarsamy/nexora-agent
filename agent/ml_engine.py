"""
agent/ml_engine.py
-------------------
Phase 2 — ML Anomaly Detection Engine.

Uses scikit-learn IsolationForest to detect anomalous file transfer
events based on behavioral features. The model is trained on
accumulated behavioral_features data and persisted with joblib.

Model lifecycle:
    1. First run: not enough data → returns neutral score 0.5
    2. After MIN_TRAIN_SAMPLES events: auto-trains and saves model
    3. Each inference: loads model from disk, scores new event
    4. Retrain triggered when new data exceeds RETRAIN_THRESHOLD

Model features (must match feature_extractor.py):
    hour_of_day, day_of_week, is_weekend, is_after_hours,
    file_size_kb, rule_risk_score, files_last_60s, files_last_300s,
    session_file_count, is_sensitive
"""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path
from typing import Optional

import numpy as np

from agent.logger import get_logger

logger = get_logger(__name__)

MIN_TRAIN_SAMPLES  = 20       # minimum rows before training
RETRAIN_THRESHOLD  = 50       # retrain every N new rows
MODEL_FEATURES = [
    "hour_of_day", "day_of_week", "is_weekend", "is_after_hours",
    "file_size_kb", "rule_risk_score", "files_last_60s",
    "files_last_300s", "session_file_count", "is_sensitive",
]


class MLEngine:
    """
    Isolation Forest anomaly detection engine.
    Thread-safe singleton per process.
    """

    def __init__(self, db_path: str, model_dir: str = "models") -> None:
        self.db_path   = db_path
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.model_path = self.model_dir / "isolation_forest.pkl"
        self._model     = None
        self._lock      = threading.Lock()
        self._new_rows  = 0

        # Load existing model if available
        self._load_model()

    def _load_model(self) -> bool:
        if not self.model_path.exists():
            return False
        try:
            import joblib
            with self._lock:
                self._model = joblib.load(str(self.model_path))
            logger.info("ML model loaded from %s", self.model_path)
            return True
        except Exception:
            logger.warning("Failed to load ML model — will retrain")
            return False

    def _get_training_data(self) -> Optional[np.ndarray]:
        """Fetch all behavioral features from DB as numpy array."""
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            rows = conn.execute(f"""
                SELECT {', '.join(MODEL_FEATURES)}
                FROM behavioral_features
                ORDER BY id DESC
                LIMIT 2000
            """).fetchall()
            conn.close()
            if len(rows) < MIN_TRAIN_SAMPLES:
                return None
            return np.array(rows, dtype=float)
        except Exception:
            logger.exception("Failed to fetch training data")
            return None

    def train(self) -> bool:
        """Train the Isolation Forest on all available behavioral features."""
        X = self._get_training_data()
        if X is None:
            logger.info(
                "Not enough data to train ML model (need %d samples)",
                MIN_TRAIN_SAMPLES,
            )
            return False

        try:
            from sklearn.ensemble import IsolationForest
            from sklearn.preprocessing import StandardScaler
            import joblib

            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)

            model = IsolationForest(
                n_estimators=100,
                contamination=0.1,   # expect ~10% anomalies
                random_state=42,
                n_jobs=-1,
            )
            model.fit(X_scaled)

            # Save model + scaler together as a tuple
            with self._lock:
                self._model = (model, scaler)
                joblib.dump(self._model, str(self.model_path))

            logger.info(
                "ML model trained on %d samples and saved to %s",
                len(X), self.model_path,
            )
            self._new_rows = 0
            return True

        except Exception:
            logger.exception("ML model training failed")
            return False

    def score(self, features: dict) -> float:
        """
        Score one event. Returns anomaly score 0.0 (normal) to 1.0 (anomaly).
        Returns 0.5 (neutral) if model not ready yet.
        """
        self._new_rows += 1

        # Auto-retrain when enough new data accumulated
        if self._new_rows >= RETRAIN_THRESHOLD or self._model is None:
            threading.Thread(target=self.train, daemon=True, name="ml-trainer").start()

        # Not enough data or model not ready
        row_count = self._count_rows()
        if row_count < MIN_TRAIN_SAMPLES or self._model is None:
            logger.debug(
                "ML model not ready (%d/%d samples) — using neutral score",
                row_count, MIN_TRAIN_SAMPLES,
            )
            return 0.5

        try:
            model, scaler = self._model
            x = np.array([[features.get(f, 0) for f in MODEL_FEATURES]], dtype=float)
            x_scaled = scaler.transform(x)

            # IsolationForest score_samples returns negative values:
            # more negative = more anomalous
            raw_score = model.score_samples(x_scaled)[0]

            # Convert to 0–1 where 1 = most anomalous
            # Typical range is roughly -0.7 (anomaly) to 0.1 (normal)
            normalized = max(0.0, min(1.0, (-raw_score - 0.1) / 0.6))
            return round(float(normalized), 4)

        except Exception:
            logger.exception("ML scoring failed")
            return 0.5

    def _count_rows(self) -> int:
        try:
            conn = sqlite3.connect(self.db_path, timeout=5)
            count = conn.execute(
                "SELECT COUNT(*) FROM behavioral_features"
            ).fetchone()[0]
            conn.close()
            return count
        except Exception:
            return 0

    def get_model_status(self) -> dict:
        row_count = self._count_rows()
        return {
            "model_trained":   self._model is not None,
            "model_path":      str(self.model_path),
            "training_samples": row_count,
            "ready":           self._model is not None and row_count >= MIN_TRAIN_SAMPLES,
            "min_samples":     MIN_TRAIN_SAMPLES,
        }


_engine: Optional[MLEngine] = None


def get_ml_engine(db_path: str = None, model_dir: str = "models") -> MLEngine:
    """Process-wide ML engine singleton."""
    global _engine
    if _engine is None:
        if db_path is None:
            try:
                from config.settings import settings
                db_path = settings.db_path
            except Exception:
                db_path = "database/usb_dlp.db"
        _engine = MLEngine(db_path=db_path, model_dir=model_dir)
    return _engine
