"""
agent/alert_manager.py — Alert Engine.
Ships every alert to the Nexora Server.
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import List, Optional

from database.db import DatabaseManager, utc_now_iso
from agent.risk_engine import RiskAssessment
from agent.policy_engine import PolicyDecision, DECISION_BLOCK
from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)

DETECTOR_PRIORITY  = ["CREDIT_CARD", "AADHAAR", "PAN", "EMAIL", "PHONE"]
DETECTOR_ALERT_TYPE = {
    "PAN": "PAN_DETECTED", "AADHAAR": "AADHAAR_DETECTED",
    "CREDIT_CARD": "CREDIT_CARD_DETECTED",
    "EMAIL": "EMAIL_DETECTED", "PHONE": "PHONE_DETECTED",
}


@dataclass
class Alert:
    id: str
    alert_type: str
    risk_score: int
    severity: str
    os_user: Optional[str]
    file_name: Optional[str]
    file_path: Optional[str]
    message: str
    timestamp: str

    def to_dict(self):
        return {
            "id": self.id, "alert_type": self.alert_type,
            "risk_score": self.risk_score, "severity": self.severity,
            "os_user": self.os_user, "file_name": self.file_name,
            "file_path": self.file_path, "message": self.message,
            "status": "OPEN", "timestamp": self.timestamp,
        }


class AlertManager:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def raise_alerts(self, assessment, decision, file_name, file_path, os_user, risk_log_id=None):
        if not decision.should_alert and decision.decision != DECISION_BLOCK:
            return []
        alerts = []
        ts = utc_now_iso()

        if decision.decision == DECISION_BLOCK:
            msg = (f"Transfer of '{file_name}' was BLOCKED. "
                   f"Risk score {assessment.risk_score} ({assessment.sensitivity}). "
                   f"Matched: {', '.join(assessment.matched_rules) or 'N/A'}.")
            alerts.append(self._create(
                "TRANSFER_BLOCKED", assessment, os_user, file_name, file_path, msg, ts, risk_log_id))

        det = self._pick_detector(assessment.match_counts)
        if det:
            cnt  = assessment.match_counts.get(det, 0)
            msg  = (f"{det} pattern detected {cnt} time(s) in '{file_name}'. "
                    f"Risk score {assessment.risk_score} ({assessment.sensitivity}).")
            alerts.append(self._create(
                DETECTOR_ALERT_TYPE[det], assessment, os_user, file_name, file_path, msg, ts, risk_log_id))

        if not alerts:
            msg = (f"Suspicious transfer: '{file_name}'. "
                   f"Risk score {assessment.risk_score} ({assessment.sensitivity}).")
            alerts.append(self._create(
                "SUSPICIOUS_TRANSFER", assessment, os_user, file_name, file_path, msg, ts, risk_log_id))

        for alert in alerts:
            self._notify(alert)
        return alerts

    def _create(self, alert_type, assessment, os_user, file_name, file_path, message, timestamp, risk_log_id):
        alert_id = self.db.insert_alert(
            alert_type=alert_type, risk_score=assessment.risk_score,
            severity=assessment.sensitivity, os_user=os_user,
            file_name=file_name, file_path=file_path, message=message,
            risk_log_id=risk_log_id, timestamp=timestamp,
        )
        return Alert(
            id=alert_id, alert_type=alert_type, risk_score=assessment.risk_score,
            severity=assessment.sensitivity, os_user=os_user,
            file_name=file_name, file_path=file_path, message=message, timestamp=timestamp,
        )

    def _notify(self, alert: Alert) -> None:
        details = (
            f"AlertType={alert.alert_type} RiskScore={alert.risk_score} "
            f"Severity={alert.severity} File={alert.file_name} "
            f"User={alert.os_user}"
        )
        log_event(module="AlertManager", event_type=alert.alert_type, details=details)

        # Ship to server
        try:
            from agent.event_shipper import ship_alert
            from agent.identity import get_host_identity
            identity = get_host_identity()
            d = alert.to_dict()
            d["hostname"]    = identity.hostname
            d["ip_address"]  = identity.ip
            d["mac_address"] = identity.mac
            ship_alert(d)
        except Exception:
            pass

    @staticmethod
    def _pick_detector(match_counts):
        for d in DETECTOR_PRIORITY:
            if match_counts.get(d, 0) > 0:
                return d
        return None
