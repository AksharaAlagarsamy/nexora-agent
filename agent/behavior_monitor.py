"""
agent/behavior_monitor.py
--------------------------
User Behavior Analytics (UBA) Engine.

Detects suspicious behavior patterns:
    1. AFTER_HOURS  - USB activity outside office hours
    2. WEEKEND      - USB activity on Saturday/Sunday
    3. BURST_COPY   - Too many files copied in a short window
    4. LARGE_FILE_AFTER_HOURS - Large file outside office hours

Email alerting is on server side only.
Agent logs and ships events via structured_logger.
"""

from __future__ import annotations

import getpass
import socket
from collections import deque
from datetime import datetime
from typing import Optional

from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)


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


def is_within_office_hours(now: Optional[datetime] = None) -> bool:
    now = now or datetime.now()
    start, end = _get_office_hours()
    office_days = _get_office_days()
    if now.weekday() not in office_days:
        return False
    return start <= now.hour < end


def is_weekend(now: Optional[datetime] = None) -> bool:
    now = now or datetime.now()
    return now.weekday() >= 5


class BehaviorMonitor:
    BURST_THRESHOLD      = 5
    BURST_WINDOW_SECONDS = 30
    LARGE_FILE_THRESHOLD = 1 * 1024 * 1024  # 1 MB

    def __init__(self) -> None:
        self._copy_times: deque = deque()
        self._hostname = socket.gethostname()
        self._user     = getpass.getuser()

    def check_usb_inserted(self, device_name: str, mount_path: str) -> None:
        now = datetime.now()
        if not is_within_office_hours(now):
            reason = "WEEKEND" if is_weekend(now) else "AFTER_HOURS"
            details = (
                f"Device={device_name} Mount={mount_path} "
                f"Time={now.strftime('%d-%m-%Y %H:%M:%S')} "
                f"Day={now.strftime('%A')} "
                f"User={self._user} Host={self._hostname}"
            )
            self._raise_behavior_alert(
                event_type=f"USB_INSERTED_{reason}",
                details=details,
                title=f"USB Inserted {reason}: {device_name}",
                message=(
                    f"User     : {self._user}\n"
                    f"Host     : {self._hostname}\n"
                    f"Device   : {device_name}\n"
                    f"Mount    : {mount_path}\n"
                    f"Time     : {now.strftime('%d-%m-%Y %H:%M:%S')}\n"
                    f"Day      : {now.strftime('%A')}\n"
                    f"Alert    : USB inserted outside office hours"
                ),
            )

    def check_file_activity(
        self, file_name: str, file_path: str, file_size_bytes: int
    ) -> None:
        now           = datetime.now()
        outside_hours = not is_within_office_hours(now)
        weekend       = is_weekend(now)

        # After-hours / weekend file activity
        if outside_hours:
            reason = "WEEKEND" if weekend else "AFTER_HOURS"
            self._raise_behavior_alert(
                event_type=f"FILE_COPY_{reason}",
                details=(
                    f"File={file_name} Size={file_size_bytes} bytes "
                    f"Time={now.strftime('%d-%m-%Y %H:%M:%S')} "
                    f"Day={now.strftime('%A')} "
                    f"User={self._user} Host={self._hostname}"
                ),
                title=f"File Copy {reason}: {file_name}",
                message=(
                    f"User     : {self._user}\n"
                    f"Host     : {self._hostname}\n"
                    f"File     : {file_name}\n"
                    f"Size     : {file_size_bytes} bytes\n"
                    f"Time     : {now.strftime('%d-%m-%Y %H:%M:%S')}\n"
                    f"Day      : {now.strftime('%A')}\n"
                    f"Alert    : File copied to USB outside office hours"
                ),
            )

            # Large file outside hours
            if file_size_bytes >= self.LARGE_FILE_THRESHOLD:
                self._raise_behavior_alert(
                    event_type="LARGE_FILE_AFTER_HOURS",
                    details=(
                        f"File={file_name} "
                        f"Size={file_size_bytes} bytes "
                        f"User={self._user} Host={self._hostname}"
                    ),
                    title=f"Large File After Hours: {file_name}",
                    message=(
                        f"User     : {self._user}\n"
                        f"Host     : {self._hostname}\n"
                        f"File     : {file_name}\n"
                        f"Size     : {file_size_bytes / (1024*1024):.2f} MB\n"
                        f"Time     : {now.strftime('%d-%m-%Y %H:%M:%S')}\n"
                        f"Alert    : Large file copied outside office hours"
                    ),
                )

        # Burst copy detection
        self._copy_times.append(now.timestamp())
        cutoff = now.timestamp() - self.BURST_WINDOW_SECONDS
        while self._copy_times and self._copy_times[0] < cutoff:
            self._copy_times.popleft()

        if len(self._copy_times) >= self.BURST_THRESHOLD:
            self._raise_behavior_alert(
                event_type="BURST_FILE_COPY",
                details=(
                    f"FileCount={len(self._copy_times)} "
                    f"WithinSeconds={self.BURST_WINDOW_SECONDS} "
                    f"LastFile={file_name} "
                    f"User={self._user} Host={self._hostname}"
                ),
                title=f"Burst Copy: {len(self._copy_times)} files in {self.BURST_WINDOW_SECONDS}s",
                message=(
                    f"User     : {self._user}\n"
                    f"Host     : {self._hostname}\n"
                    f"Files    : {len(self._copy_times)} files in {self.BURST_WINDOW_SECONDS}s\n"
                    f"Last File: {file_name}\n"
                    f"Time     : {now.strftime('%d-%m-%Y %H:%M:%S')}\n"
                    f"Alert    : Rapid bulk copy to USB (possible exfiltration)"
                ),
            )
            self._copy_times.clear()

    def _raise_behavior_alert(
        self,
        event_type: str,
        details: str,
        title: str,
        message: str,
    ) -> None:
        # 1. Structured pipe-format log + ship to server
        log_event(
            module="BehaviorMonitor",
            event_type=event_type,
            details=details,
        )

        # 2. Ship to server via event_shipper
        try:
            from agent.event_shipper import ship_alert
            from agent.identity import get_host_identity
            identity = get_host_identity()
            ship_alert({
                "alert_type":  event_type,
                "severity":    "HIGH" if "AFTER_HOURS" in event_type or "BURST" in event_type else "MEDIUM",
                "os_user":     self._user,
                "hostname":    self._hostname,
                "ip_address":  identity.ip,
                "mac_address": identity.mac,
                "file_name":   "",
                "message":     message,
            })
        except Exception:
            pass

        # 3. Windows push notification (no email — server handles that)
        try:
            from agent.notifier import send_behavior_notification
            send_behavior_notification(
                event_type=event_type,
                title=title,
                message=message,
                os_user=self._user,
            )
        except Exception:
            logger.debug("Push notification failed (non-fatal)")
