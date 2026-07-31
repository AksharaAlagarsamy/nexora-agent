"""
agent/feature_extractor.py
---------------------------
Phase 2 — Behavioral Feature Extractor.

Extracts numerical behavioral features from every file event and
stores them in the behavioral_features table. These features feed
directly into the ML anomaly detection pipeline.

Features extracted per event:
    - hour_of_day       (0–23)
    - day_of_week       (0=Mon … 6=Sun)
    - is_weekend        (0/1)
    - is_after_hours    (0/1, based on office hours in settings)
    - file_size_bytes   raw
    - file_size_kb      float
    - extension         lowercase string
    - rule_risk_score   from Phase 1 risk engine
    - files_last_60s    burst count over last 60 seconds
    - files_last_300s   count over last 5 minutes
    - session_file_count total files since USB inserted
    - is_sensitive      1 if rule_risk_score > 30
    - decision          ALLOW or BLOCK from Phase 1
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from agent.logger import get_logger

logger = get_logger(__name__)

_IST_OFFSET = timedelta(hours=5, minutes=30)


def _now_ist() -> datetime:
    from datetime import timezone
    return datetime.now(timezone(timedelta(hours=5, minutes=30))).replace(tzinfo=None)


def _get_office_hours():
    try:
        from config.settings import settings
        return settings.office_hours_start, settings.office_hours_end
    except Exception:
        return 9, 18


def _get_office_days():
    try:
        from config.settings import settings
        return settings.office_days
    except Exception:
        return [0, 1, 2, 3, 4]


class FeatureExtractor:
    """
    Extracts behavioral features per file event.
    Maintains in-memory sliding windows for burst detection.
    One instance per USB session (mount path).
    """

    def __init__(self) -> None:
        self._event_times: deque = deque()  # timestamps of all events this session
        self._session_count: int = 0

    def extract(
        self,
        file_path: str,
        file_size_bytes: int,
        rule_risk_score: int,
        decision: str,
        file_event_id: Optional[int],
        risk_log_id: Optional[int],
        os_user: str,
    ) -> dict:
        """
        Extract all behavioral features for one file event.
        Returns a dict ready to insert into behavioral_features table.
        """
        now = _now_ist()
        ext = Path(file_path).suffix.lstrip(".").lower()

        office_start, office_end = _get_office_hours()
        office_days = _get_office_days()

        is_weekend = 1 if now.weekday() >= 5 else 0
        is_after_hours = 0
        if now.weekday() not in office_days:
            is_after_hours = 1
        elif not (office_start <= now.hour < office_end):
            is_after_hours = 1

        ts = now.timestamp()
        self._event_times.append(ts)
        self._session_count += 1

        # Remove events older than 5 minutes
        cutoff_5m = ts - 300
        while self._event_times and self._event_times[0] < cutoff_5m:
            self._event_times.popleft()

        files_last_60s  = sum(1 for t in self._event_times if t >= ts - 60)
        files_last_300s = len(self._event_times)

        timestamp_str = now.strftime("%d-%m-%Y %H:%M:%S")

        return {
            "file_event_id":      file_event_id,
            "risk_log_id":        risk_log_id,
            "os_user":            os_user,
            "hour_of_day":        now.hour,
            "day_of_week":        now.weekday(),
            "is_weekend":         is_weekend,
            "is_after_hours":     is_after_hours,
            "file_size_bytes":    file_size_bytes,
            "file_size_kb":       round(file_size_bytes / 1024, 2),
            "extension":          ext,
            "rule_risk_score":    rule_risk_score,
            "files_last_60s":     files_last_60s,
            "files_last_300s":    files_last_300s,
            "session_file_count": self._session_count,
            "is_sensitive":       1 if rule_risk_score > 30 else 0,
            "decision":           decision,
            "timestamp":          timestamp_str,
        }

    def reset_session(self) -> None:
        """Call when USB is removed to reset session counters."""
        self._event_times.clear()
        self._session_count = 0


def insert_behavioral_features(db_path: str, features: dict) -> int:
    """Insert one behavioral feature row into the DB. Returns new row id."""
    conn = sqlite3.connect(db_path, timeout=10)
    try:
        cursor = conn.execute("""
            INSERT INTO behavioral_features (
                file_event_id, risk_log_id, os_user,
                hour_of_day, day_of_week, is_weekend, is_after_hours,
                file_size_bytes, file_size_kb, extension, rule_risk_score,
                files_last_60s, files_last_300s, session_file_count,
                is_sensitive, decision, timestamp
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            features["file_event_id"],
            features["risk_log_id"],
            features["os_user"],
            features["hour_of_day"],
            features["day_of_week"],
            features["is_weekend"],
            features["is_after_hours"],
            features["file_size_bytes"],
            features["file_size_kb"],
            features["extension"],
            features["rule_risk_score"],
            features["files_last_60s"],
            features["files_last_300s"],
            features["session_file_count"],
            features["is_sensitive"],
            features["decision"],
            features["timestamp"],
        ))
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()
