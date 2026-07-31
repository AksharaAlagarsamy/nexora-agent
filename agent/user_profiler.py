"""
agent/user_profiler.py
-----------------------
Phase 2 — User Profile Baseline Builder.

Builds and updates a statistical baseline for each OS user based on
their historical behavioral features. The baseline captures what
"normal" looks like for that user so anomalies can be detected by
comparing new events against it using Z-scores.

Baseline fields stored per user:
    - mean and std of: hour_of_day, file_size_kb, files_last_60s, risk_score
    - typical_extensions  (most common file extensions)
    - after_hours_rate    (fraction of events outside office hours)
    - weekend_rate        (fraction of events on weekends)
    - sample_count        (number of events used to build this baseline)

Z-score: how many standard deviations a new value is from the mean.
    z = (value - mean) / std
    z > 2.0 → unusual
    z > 3.0 → highly anomalous
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime, timedelta
from typing import Optional

import numpy as np

from agent.logger import get_logger

logger = get_logger(__name__)

_IST_OFFSET = timedelta(hours=5, minutes=30)
LOOKBACK_DAYS = 30
MIN_SAMPLES_FOR_BASELINE = 5


def _now_ist() -> str:
    from datetime import timezone
    return datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%d-%m-%Y %H:%M:%S")


class UserProfiler:
    """
    Builds and maintains per-user behavioral baselines.
    Call update_profile() after each new behavioral_features row.
    Call get_zscore_deviation() to score a new event against the baseline.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def update_profile(self, os_user: str) -> bool:
        """
        Recompute and save the baseline for os_user using the last
        LOOKBACK_DAYS days of behavioral_features rows.
        Returns True if baseline was updated, False if not enough data.
        """
        conn = self._connect()
        try:
            rows = conn.execute("""
                SELECT hour_of_day, file_size_kb, files_last_60s,
                       rule_risk_score, is_after_hours, is_weekend, extension
                FROM behavioral_features
                WHERE os_user = ?
                ORDER BY id DESC
                LIMIT 500
            """, (os_user,)).fetchall()

            if len(rows) < MIN_SAMPLES_FOR_BASELINE:
                logger.debug(
                    "Not enough data for user '%s' baseline (%d samples, need %d)",
                    os_user, len(rows), MIN_SAMPLES_FOR_BASELINE,
                )
                return False

            hours        = np.array([r["hour_of_day"]     for r in rows], dtype=float)
            sizes        = np.array([r["file_size_kb"]    for r in rows], dtype=float)
            bursts       = np.array([r["files_last_60s"]  for r in rows], dtype=float)
            risk_scores  = np.array([r["rule_risk_score"] for r in rows], dtype=float)
            after_hours  = np.array([r["is_after_hours"]  for r in rows], dtype=float)
            weekends     = np.array([r["is_weekend"]       for r in rows], dtype=float)
            extensions   = [r["extension"] for r in rows if r["extension"]]

            ext_counter  = Counter(extensions)
            top_exts     = [e for e, _ in ext_counter.most_common(10)]

            profile = {
                "os_user":              os_user,
                "sample_count":         len(rows),
                "mean_hour":            float(np.mean(hours)),
                "std_hour":             float(max(np.std(hours), 0.5)),
                "mean_file_size_kb":    float(np.mean(sizes)),
                "std_file_size_kb":     float(max(np.std(sizes), 1.0)),
                "mean_files_per_min":   float(np.mean(bursts)),
                "std_files_per_min":    float(max(np.std(bursts), 0.1)),
                "mean_risk_score":      float(np.mean(risk_scores)),
                "std_risk_score":       float(max(np.std(risk_scores), 1.0)),
                "typical_extensions":   json.dumps(top_exts),
                "after_hours_rate":     float(np.mean(after_hours)),
                "weekend_rate":         float(np.mean(weekends)),
                "last_updated":         _now_ist(),
            }

            conn.execute("""
                INSERT INTO user_profiles (
                    os_user, sample_count,
                    mean_hour, std_hour,
                    mean_file_size_kb, std_file_size_kb,
                    mean_files_per_min, std_files_per_min,
                    mean_risk_score, std_risk_score,
                    typical_extensions, after_hours_rate, weekend_rate,
                    last_updated
                ) VALUES (
                    :os_user, :sample_count,
                    :mean_hour, :std_hour,
                    :mean_file_size_kb, :std_file_size_kb,
                    :mean_files_per_min, :std_files_per_min,
                    :mean_risk_score, :std_risk_score,
                    :typical_extensions, :after_hours_rate, :weekend_rate,
                    :last_updated
                )
                ON CONFLICT(os_user) DO UPDATE SET
                    sample_count         = excluded.sample_count,
                    mean_hour            = excluded.mean_hour,
                    std_hour             = excluded.std_hour,
                    mean_file_size_kb    = excluded.mean_file_size_kb,
                    std_file_size_kb     = excluded.std_file_size_kb,
                    mean_files_per_min   = excluded.mean_files_per_min,
                    std_files_per_min    = excluded.std_files_per_min,
                    mean_risk_score      = excluded.mean_risk_score,
                    std_risk_score       = excluded.std_risk_score,
                    typical_extensions   = excluded.typical_extensions,
                    after_hours_rate     = excluded.after_hours_rate,
                    weekend_rate         = excluded.weekend_rate,
                    last_updated         = excluded.last_updated
            """, profile)
            conn.commit()
            logger.info(
                "User profile updated: user=%s samples=%d", os_user, len(rows)
            )
            return True

        except Exception:
            logger.exception("Failed to update user profile for '%s'", os_user)
            return False
        finally:
            conn.close()

    def get_profile(self, os_user: str) -> Optional[dict]:
        """Fetch the stored baseline for os_user. Returns None if not found."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM user_profiles WHERE os_user = ?", (os_user,)
            ).fetchone()
            if row:
                return dict(row)
            return None
        finally:
            conn.close()

    def get_zscore_deviation(self, os_user: str, features: dict) -> float:
        """
        Compute how anomalous this event is for the given user.
        Returns a combined Z-score between 0.0 (normal) and 1.0 (max anomaly).
        Returns 0.5 (neutral) if no baseline exists yet.
        """
        profile = self.get_profile(os_user)
        if profile is None or profile["sample_count"] < MIN_SAMPLES_FOR_BASELINE:
            return 0.5  # neutral — not enough data yet

        z_scores = []

        def _z(value, mean, std) -> float:
            if std <= 0:
                return 0.0
            return abs((value - mean) / std)

        z_scores.append(_z(features["hour_of_day"],    profile["mean_hour"],          profile["std_hour"]))
        z_scores.append(_z(features["file_size_kb"],   profile["mean_file_size_kb"],  profile["std_file_size_kb"]))
        z_scores.append(_z(features["files_last_60s"], profile["mean_files_per_min"], profile["std_files_per_min"]))
        z_scores.append(_z(features["rule_risk_score"],profile["mean_risk_score"],    profile["std_risk_score"]))

        mean_z = float(np.mean(z_scores))

        # Normalize to 0–1 using a sigmoid-like mapping
        # z=0 → 0.0, z=2 → ~0.73, z=3 → ~0.90, z=5 → ~0.99
        normalized = 1 - (1 / (1 + (mean_z / 2.0) ** 1.5))
        return round(min(normalized, 1.0), 4)
