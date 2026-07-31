"""
agent/dynamic_risk_engine.py
-----------------------------
Phase 2 — Dynamic Risk Scoring Engine.

Combines Phase 1 rule-based score with Phase 2 ML anomaly score
to produce a final dynamic risk score with a richer explanation.

Formula:
    dynamic_score = (rule_score * RULE_WEIGHT) + (anomaly_score * ML_WEIGHT)
    dynamic_score = min(100, dynamic_score)

Where:
    RULE_WEIGHT  = 0.6  → rule score contributes up to 60 points
    ML_WEIGHT    = 40   → anomaly score (0–1) contributes up to 40 points

Examples:
    Clean file (rule=10) + normal behavior (anomaly=0.1)  → 10*0.6 + 0.1*40 = 10  (ALLOW)
    Clean file (rule=10) + anomalous behavior (anomaly=0.9) → 6 + 36 = 42  (border)
    Sensitive file (rule=80) + normal behavior (anomaly=0.1) → 48 + 4 = 52  (BLOCK)
    Sensitive file (rule=80) + anomalous behavior (anomaly=0.9) → 48 + 36 = 84  (BLOCK)
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta
from typing import Optional

from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)

RULE_WEIGHT  = 0.6   # Phase 1 rule score weight
ML_WEIGHT    = 40    # ML anomaly score weight (0-1 → 0-40 points)
BLOCK_THRESHOLD = 50 # dynamic score threshold for BLOCK decision


class DynamicRiskResult:
    def __init__(
        self,
        rule_score: int,
        if_score: float,
        zscore_deviation: float,
        combined_anomaly: float,
        dynamic_score: int,
        dynamic_decision: str,
        explanation: str,
    ) -> None:
        self.rule_score        = rule_score
        self.if_score          = if_score          # isolation forest 0–1
        self.zscore_deviation  = zscore_deviation  # z-score 0–1
        self.combined_anomaly  = combined_anomaly  # combined 0–1
        self.dynamic_score     = dynamic_score     # final 0–100
        self.dynamic_decision  = dynamic_decision  # ALLOW or BLOCK
        self.explanation       = explanation

    def to_dict(self) -> dict:
        return {
            "rule_score":       self.rule_score,
            "if_score":         self.if_score,
            "zscore_deviation": self.zscore_deviation,
            "combined_anomaly": self.combined_anomaly,
            "dynamic_score":    self.dynamic_score,
            "decision":         self.dynamic_decision,
            "explanation":      self.explanation,
        }


class DynamicRiskEngine:
    """
    Combines Phase 1 rule score + Phase 2 ML anomaly score
    into a single dynamic risk score with explanation.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def score(
        self,
        rule_score: int,
        features: dict,
        os_user: str,
        file_name: str,
        file_event_id: Optional[int] = None,
        behavioral_feature_id: Optional[int] = None,
    ) -> DynamicRiskResult:
        """
        Compute dynamic risk score and persist to ml_scores table.
        """
        from agent.ml_engine import get_ml_engine
        from agent.user_profiler import UserProfiler

        # 1. Get ML anomaly score
        ml_engine = get_ml_engine(db_path=self.db_path)
        if_score  = ml_engine.score(features)

        # 2. Get Z-score deviation from user baseline
        profiler        = UserProfiler(db_path=self.db_path)
        zscore_dev      = profiler.get_zscore_deviation(os_user, features)

        # 3. Combined anomaly score (weighted average)
        combined_anomaly = round((if_score * 0.5) + (zscore_dev * 0.5), 4)

        # 4. Dynamic final score
        dynamic_score = int(min(100, (rule_score * RULE_WEIGHT) + (combined_anomaly * ML_WEIGHT)))

        # 5. Decision
        dynamic_decision = "BLOCK" if dynamic_score >= BLOCK_THRESHOLD else "ALLOW"

        # 6. Build explanation
        explanation = self._explain(
            rule_score, if_score, zscore_dev,
            combined_anomaly, dynamic_score, dynamic_decision, features,
        )

        # 7. Persist to ml_scores
        self._save(
            file_event_id=file_event_id,
            behavioral_feature_id=behavioral_feature_id,
            os_user=os_user,
            if_score=if_score,
            zscore_dev=zscore_dev,
            combined_anomaly=combined_anomaly,
            rule_score=rule_score,
            dynamic_score=dynamic_score,
            dynamic_decision=dynamic_decision,
            explanation=explanation,
        )

        # 8. Log to structured log (ships to server)
        log_event(
            module="DynamicRiskEngine",
            event_type="DYNAMIC_SCORE",
            details=(
                f"File={file_name} User={os_user} "
                f"RuleScore={rule_score} IFScore={if_score:.3f} "
                f"ZScore={zscore_dev:.3f} "
                f"DynamicScore={dynamic_score} Decision={dynamic_decision}"
            ),
        )

        return DynamicRiskResult(
            rule_score=rule_score,
            if_score=if_score,
            zscore_deviation=zscore_dev,
            combined_anomaly=combined_anomaly,
            dynamic_score=dynamic_score,
            dynamic_decision=dynamic_decision,
            explanation=explanation,
        )

    @staticmethod
    def _explain(
        rule_score, if_score, zscore_dev, combined, dynamic_score,
        decision, features,
    ) -> str:
        parts = [f"Rule score: {rule_score}/100"]

        if if_score >= 0.7:
            parts.append(f"ML: HIGH anomaly ({if_score:.2f})")
        elif if_score >= 0.5:
            parts.append(f"ML: moderate anomaly ({if_score:.2f})")
        elif if_score == 0.5:
            parts.append("ML: model not ready yet (neutral)")
        else:
            parts.append(f"ML: normal behavior ({if_score:.2f})")

        if zscore_dev >= 0.7:
            parts.append(f"User baseline: high deviation ({zscore_dev:.2f})")
        elif zscore_dev == 0.5:
            parts.append("User baseline: not enough data yet")
        else:
            parts.append(f"User baseline: within normal range ({zscore_dev:.2f})")

        if features.get("is_after_hours"):
            parts.append("After-hours activity detected")
        if features.get("is_weekend"):
            parts.append("Weekend activity detected")
        if features.get("files_last_60s", 0) >= 5:
            parts.append(f"Burst: {features['files_last_60s']} files in 60s")

        parts.append(f"Dynamic score: {dynamic_score}/100 → {decision}")
        return " | ".join(parts)

    def _save(
        self, file_event_id, behavioral_feature_id, os_user,
        if_score, zscore_dev, combined_anomaly, rule_score,
        dynamic_score, dynamic_decision, explanation,
    ) -> None:
        from datetime import timezone
        ts = datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%d-%m-%Y %H:%M:%S")
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            conn.execute("""
                INSERT INTO ml_scores (
                    file_event_id, behavioral_feature_id, os_user,
                    isolation_forest_score, zscore_deviation,
                    combined_anomaly_score, rule_risk_score,
                    dynamic_risk_score, dynamic_decision,
                    explanation, timestamp
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                file_event_id, behavioral_feature_id, os_user,
                if_score, zscore_dev, combined_anomaly, rule_score,
                dynamic_score, dynamic_decision, explanation, ts,
            ))
            conn.commit()
            conn.close()
        except Exception:
            logger.exception("Failed to save ml_scores row")
