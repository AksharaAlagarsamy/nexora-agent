"""
agent/main.py
--------------
Nexora DLP Agent — Full implementation.
Monitors: USB, File, Behavioral, ML, Bluetooth, Network, Upload.
Ships all events to Nexora Server.
No popup notifications on agent side — server handles all notifications.
"""

from __future__ import annotations

import signal
import sys
import threading
from typing import Dict, Optional

from config.settings import settings
from database.db import DatabaseManager, utc_now_iso
from agent.usb_monitor import create_usb_monitor, USBMonitor
from agent.file_monitor import FileMonitor
from agent.scanner import SensitiveDataScanner
from agent.risk_engine import RiskEngine
from agent.policy_engine import PolicyEngine, DECISION_BLOCK
from agent.alert_manager import AlertManager
from agent.blocker import block_file
from agent.notifier import send_push_notification
from agent.behavior_monitor import BehaviorMonitor

# ── Behavioral + ML ───────────────────────────────────────────────────
from agent.feature_extractor import FeatureExtractor, insert_behavioral_features
from agent.user_profiler import UserProfiler
from agent.ml_engine import get_ml_engine
from agent.dynamic_risk_engine import DynamicRiskEngine

# ── New monitors ──────────────────────────────────────────────────────
from agent.bluetooth_monitor import BluetoothMonitor
from agent.network_monitor import NetworkMonitor
from agent.upload_monitor import UploadMonitor
from agent.domain_monitor import DomainMonitor

from agent.logger import get_logger

logger = get_logger(__name__)

SCANNABLE_ACTIONS    = {"CREATE", "COPY", "MODIFY"}
PROFILE_UPDATE_EVERY = 10


class USBDLPAgent:
    def __init__(self) -> None:
        logger.info(
            "Initializing %s v%s (%s)",
            settings.app_name, settings.app_version, settings.app_env,
        )

        # ── Core ──────────────────────────────────────────────────────
        self.db               = DatabaseManager()
        self.scanner          = SensitiveDataScanner()
        self.policy_engine    = PolicyEngine()
        self.alert_manager    = AlertManager(self.db)
        self.behavior_monitor = BehaviorMonitor()

        # ── Behavioral + ML ───────────────────────────────────────────
        self.user_profiler  = UserProfiler(db_path=settings.db_path)
        self.dynamic_engine = DynamicRiskEngine(db_path=settings.db_path)
        self.ml_engine      = get_ml_engine(db_path=settings.db_path)
        self._user_event_counts: Dict[str, int] = {}

        # ── New threat monitors ───────────────────────────────────────
        self.bt_monitor     = BluetoothMonitor()
        self.net_monitor    = NetworkMonitor()
        self.upload_monitor = UploadMonitor()
        self.domain_monitor = DomainMonitor()

        # ── USB + File monitors ───────────────────────────────────────
        self._risk_engines:       Dict[str, RiskEngine]       = {}
        self._file_monitors:      Dict[str, FileMonitor]      = {}
        self._feature_extractors: Dict[str, FeatureExtractor] = {}
        self._lock = threading.Lock()

        self.usb_monitor: USBMonitor = create_usb_monitor(
            self.db, on_event=self._on_usb_event
        )
        self._shutdown_event = threading.Event()

    # ── Lifecycle ─────────────────────────────────────────────────────

    def start(self) -> None:
        # USB monitoring
        self.usb_monitor.start()

        # New threat monitors
        self.bt_monitor.start()
        self.net_monitor.start()
        self.upload_monitor.start()
        self.domain_monitor.start()

        # ML model initial training in background
        threading.Thread(
            target=self.ml_engine.train,
            daemon=True, name="ml-initial-train",
        ).start()

        logger.info(
            "Nexora DLP Agent running — "
            "USB + Bluetooth + Network + Upload monitoring active. "
            "Ctrl+C to stop."
        )
        self._install_signal_handlers()
        try:
            while not self._shutdown_event.is_set():
                self._shutdown_event.wait(timeout=1)
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        logger.info("Shutting down Nexora DLP Agent...")

        # Stop new monitors
        self.bt_monitor.stop()
        self.net_monitor.stop()
        self.upload_monitor.stop()
        self.domain_monitor.stop()

        # Stop USB + file monitors
        self.usb_monitor.stop()
        with self._lock:
            for monitor in self._file_monitors.values():
                monitor.stop()
            for extractor in self._feature_extractors.values():
                extractor.reset_session()
            self._file_monitors.clear()
            self._risk_engines.clear()
            self._feature_extractors.clear()

        logger.info("Shutdown complete.")

    def _install_signal_handlers(self) -> None:
        def _handler(signum, frame):
            logger.info("Signal %s — shutting down...", signum)
            self._shutdown_event.set()
        try:
            signal.signal(signal.SIGINT,  _handler)
            signal.signal(signal.SIGTERM, _handler)
        except (ValueError, AttributeError):
            pass

    # ── USB event callbacks ───────────────────────────────────────────

    def _on_usb_event(self, event_type: str, device_info: dict) -> None:
        mount_path = device_info.get("mount_path")

        if event_type == "INSERTED":
            logger.info(
                "USB inserted: %s at %s",
                device_info.get("device_name"), mount_path,
            )
            self.behavior_monitor.check_usb_inserted(
                device_name=device_info.get("device_name", "Unknown"),
                mount_path=mount_path or "N/A",
            )

            # Ship to server
            try:
                from agent.event_shipper import ship_usb_event
                from agent.identity import get_host_identity
                import getpass
                identity = get_host_identity()
                ship_usb_event({
                    "event_type":    event_type,
                    "device_name":   device_info.get("device_name"),
                    "device_type":   device_info.get("device_type","UNKNOWN"),
                    "serial_number": device_info.get("serial_number"),
                    "mount_path":    mount_path,
                    "vendor_id":     device_info.get("vendor_id"),
                    "hostname":      identity.hostname,
                    "ip_address":    identity.ip,
                    "mac_address":   identity.mac,
                    "os_user":       getpass.getuser(),
                    "platform":      "windows",
                    "timestamp":     utc_now_iso(),
                })
            except Exception:
                pass

            if not mount_path:
                logger.warning("No mount path — file monitoring skipped.")
                return
            self._start_file_monitor(mount_path)

        elif event_type == "REMOVED":
            logger.info("USB removed: %s", device_info.get("device_name"))

            # Ship to server
            try:
                from agent.event_shipper import ship_usb_event
                from agent.identity import get_host_identity
                import getpass
                identity = get_host_identity()
                ship_usb_event({
                    "event_type":    event_type,
                    "device_name":   device_info.get("device_name"),
                    "serial_number": device_info.get("serial_number"),
                    "mount_path":    mount_path,
                    "hostname":      identity.hostname,
                    "ip_address":    identity.ip,
                    "mac_address":   identity.mac,
                    "os_user":       getpass.getuser(),
                    "platform":      "windows",
                    "timestamp":     utc_now_iso(),
                })
            except Exception:
                pass

            if mount_path:
                self._stop_file_monitor(mount_path)

    def _start_file_monitor(self, mount_path: str) -> None:
        with self._lock:
            if mount_path in self._file_monitors:
                return
            usb_row      = self.db.get_latest_usb_event_for_mount(mount_path)
            usb_event_id = usb_row["id"] if usb_row else None

            self._risk_engines[mount_path]       = RiskEngine()
            self._feature_extractors[mount_path] = FeatureExtractor()

            monitor = FileMonitor(
                db=self.db,
                mount_path=mount_path,
                usb_event_id=usb_event_id,
                on_activity=self._make_activity_callback(mount_path),
            )
            monitor.start()
            self._file_monitors[mount_path] = monitor

    def _stop_file_monitor(self, mount_path: str) -> None:
        with self._lock:
            monitor   = self._file_monitors.pop(mount_path, None)
            engine    = self._risk_engines.pop(mount_path, None)
            extractor = self._feature_extractors.pop(mount_path, None)
            if monitor:   monitor.stop()
            if engine:    engine.reset_session()
            if extractor: extractor.reset_session()

    # ── File activity pipeline ────────────────────────────────────────

    def _make_activity_callback(self, mount_path: str):
        def _callback(action, file_path, file_size_bytes, file_event_id):
            self._process_file_activity(
                mount_path, action, file_path, file_size_bytes, file_event_id
            )
        return _callback

    def _process_file_activity(
        self,
        mount_path: str,
        action: str,
        file_path: str,
        file_size_bytes: int,
        file_event_id: Optional[int],
    ) -> None:
        if action not in SCANNABLE_ACTIONS:
            return
        try:
            import getpass
            os_user   = getpass.getuser()
            file_name = self._basename(file_path)

            # ── Behavior check ────────────────────────────────────────
            self.behavior_monitor.check_file_activity(
                file_name=file_name,
                file_path=file_path,
                file_size_bytes=file_size_bytes,
            )

            # ── Ship file event to server ─────────────────────────────
            try:
                from agent.event_shipper import ship_file_event
                from agent.identity import get_host_identity
                identity = get_host_identity()
                ship_file_event({
                    "action":          action,
                    "file_name":       file_name,
                    "extension":       self._ext(file_path),
                    "file_size_bytes": file_size_bytes,
                    "file_path":       file_path,
                    "os_user":         os_user,
                    "hostname":        identity.hostname,
                    "ip_address":      identity.ip,
                    "mac_address":     identity.mac,
                    "timestamp":       utc_now_iso(),
                })
            except Exception:
                pass

            # ── Content scan ──────────────────────────────────────────
            scan_result = self.scanner.scan_file(file_path)

            # ── Phase 1 risk score ────────────────────────────────────
            with self._lock:
                risk_engine = self._risk_engines.get(mount_path) or RiskEngine()
            p1_assessment = risk_engine.score(scan_result, file_size_bytes)
            p1_decision   = self.policy_engine.evaluate(p1_assessment)

            # ── Persist Phase 1 risk log ──────────────────────────────
            risk_log_id = self.db.insert_risk_log(
                file_event_id=file_event_id,
                file_name=file_name,
                file_path=file_path,
                sensitivity=p1_assessment.sensitivity,
                risk_score=p1_assessment.risk_score,
                matched_rules=p1_assessment.matched_rules,
                match_counts=p1_assessment.match_counts,
                decision=p1_decision.decision,
                os_user=os_user,
            )

            # ── Ship risk log to server ───────────────────────────────
            try:
                from agent.event_shipper import ship_risk_log
                from agent.identity import get_host_identity
                identity = get_host_identity()
                ship_risk_log({
                    "file_name":     file_name,
                    "file_path":     file_path,
                    "sensitivity":   p1_assessment.sensitivity,
                    "risk_score":    p1_assessment.risk_score,
                    "matched_rules": str(p1_assessment.matched_rules),
                    "match_counts":  str(p1_assessment.match_counts),
                    "decision":      p1_decision.decision,
                    "os_user":       os_user,
                    "hostname":      identity.hostname,
                    "ip_address":    identity.ip,
                    "mac_address":   identity.mac,
                    "timestamp":     utc_now_iso(),
                })
            except Exception:
                pass

            # ── Alerts ────────────────────────────────────────────────
            self.alert_manager.raise_alerts(
                assessment=p1_assessment,
                decision=p1_decision,
                file_name=file_name,
                file_path=file_path,
                os_user=os_user,
                risk_log_id=risk_log_id,
            )

            # ── Phase 2: Feature extraction ───────────────────────────
            with self._lock:
                extractor = self._feature_extractors.get(mount_path) or FeatureExtractor()

            features = extractor.extract(
                file_path=file_path,
                file_size_bytes=file_size_bytes,
                rule_risk_score=p1_assessment.risk_score,
                decision=p1_decision.decision,
                file_event_id=file_event_id,
                risk_log_id=risk_log_id,
                os_user=os_user,
            )

            bf_id = insert_behavioral_features(settings.db_path, features)

            # ── Update user profile every N events ────────────────────
            self._user_event_counts[os_user] = (
                self._user_event_counts.get(os_user, 0) + 1
            )
            if self._user_event_counts[os_user] % PROFILE_UPDATE_EVERY == 0:
                threading.Thread(
                    target=self.user_profiler.update_profile,
                    args=(os_user,), daemon=True,
                ).start()

            # ── Dynamic risk scoring (ML) ─────────────────────────────
            dynamic_result = self.dynamic_engine.score(
                rule_score=p1_assessment.risk_score,
                features=features,
                os_user=os_user,
                file_name=file_name,
                file_event_id=file_event_id,
                behavioral_feature_id=bf_id,
            )

            # ── Final decision: most restrictive ──────────────────────
            final_block = (
                p1_decision.decision == DECISION_BLOCK
                or dynamic_result.dynamic_decision == "BLOCK"
            )

            # ── Block + notify if needed ──────────────────────────────
            if final_block:
                blocked = block_file(
                    file_path=file_path,
                    reason=(
                        f"P1={p1_assessment.risk_score} "
                        f"P2={dynamic_result.dynamic_score}"
                    ),
                )
                # No popup on agent — server handles notification
                send_push_notification(
                    file_name=file_name,
                    file_path=file_path,
                    risk_score=dynamic_result.dynamic_score,
                    severity=p1_assessment.sensitivity,
                    matched_rules=p1_assessment.matched_rules,
                    os_user=os_user,
                    blocked=blocked,
                )
                logger.warning(
                    "BLOCKED: %s | P1=%d P2=%d",
                    file_name,
                    p1_assessment.risk_score,
                    dynamic_result.dynamic_score,
                )
            else:
                logger.info(
                    "ALLOWED: %s | P1=%d P2=%d",
                    file_name,
                    p1_assessment.risk_score,
                    dynamic_result.dynamic_score,
                )

        except Exception:
            logger.exception("Error processing file activity for %s", file_path)

    @staticmethod
    def _basename(file_path: str) -> str:
        import os
        return os.path.basename(file_path)

    @staticmethod
    def _ext(file_path: str) -> str:
        from pathlib import Path
        return Path(file_path).suffix.lstrip(".").lower()


def main() -> None:
    agent = USBDLPAgent()
    agent.start()


if __name__ == "__main__":
    sys.exit(main() or 0)