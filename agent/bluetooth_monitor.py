"""
agent/bluetooth_monitor.py
---------------------------
Detects Bluetooth file transfers on Windows.
Monitors Windows Event Log for OBEX/BT file transfer events
and watches for Bluetooth file transfer processes.
"""

from __future__ import annotations
import subprocess, threading, time, os, getpass
from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)


class BluetoothMonitor:
    CHECK_INTERVAL = 10

    def __init__(self):
        self._running  = False
        self._thread   = None
        self._seen_ids = set()

    def start(self):
        self._running = True
        self._thread  = threading.Thread(
            target=self._loop, daemon=True, name="bt-monitor")
        self._thread.start()
        logger.info("BluetoothMonitor started")

    def stop(self):
        self._running = False

    def _loop(self):
        while self._running:
            try:
                self._check_bt_events()
                self._check_bt_processes()
            except Exception as e:
                logger.debug("BT monitor: %s", e)
            time.sleep(self.CHECK_INTERVAL)

    def _check_bt_events(self):
        """Check Windows Event Log for Bluetooth file transfer events."""
        ps = """
$logs = @(
    'Microsoft-Windows-Bluetooth-Policy/Operational',
    'Microsoft-Windows-Bthport/Operational'
)
foreach ($log in $logs) {
    try {
        Get-WinEvent -LogName $log -MaxEvents 20 -ErrorAction SilentlyContinue |
        Where-Object { $_.TimeCreated -gt (Get-Date).AddSeconds(-15) } |
        Select-Object Id, TimeCreated, Message |
        ConvertTo-Json -Compress
    } catch {}
}
"""
        try:
            r = subprocess.run(
                ["powershell","-NoProfile","-WindowStyle","Hidden","-Command",ps],
                capture_output=True, text=True, timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW)
            if r.stdout and len(r.stdout.strip()) > 5:
                import json
                try:
                    events = json.loads(r.stdout.strip())
                    if isinstance(events, dict):
                        events = [events]
                    for ev in events:
                        eid = ev.get("Id",0)
                        msg = str(ev.get("Message",""))
                        # BT file transfer event IDs
                        if eid in (8,9,10,11) or any(
                            x in msg.lower() for x in
                            ["file","transfer","obex","send","receive","share"]):
                            self._raise_alert("BT_FILE_TRANSFER", msg[:200])
                except Exception:
                    pass
        except Exception as e:
            logger.debug("BT event check: %s", e)

    def _check_bt_processes(self):
        """Watch for Bluetooth file transfer processes."""
        bt_processes = [
            "fsquirt.exe",        # Windows BT file transfer wizard
            "bthprops.cpl",       # BT properties
            "bluetoothfiletransfer",
        ]
        try:
            r = subprocess.run(
                ["powershell","-NoProfile","-WindowStyle","Hidden","-Command",
                 "Get-Process | Select-Object Name,Id | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW)
            if r.stdout:
                import json
                procs = json.loads(r.stdout.strip())
                if isinstance(procs, dict):
                    procs = [procs]
                for p in procs:
                    name = (p.get("Name","") or "").lower()
                    pid  = p.get("Id",0)
                    if any(bt in name for bt in bt_processes):
                        key = f"{name}-{pid}"
                        if key not in self._seen_ids:
                            self._seen_ids.add(key)
                            self._raise_alert(
                                "BT_TRANSFER_PROCESS",
                                f"Bluetooth file transfer process detected: {name} (PID:{pid})"
                            )
        except Exception as e:
            logger.debug("BT process check: %s", e)

    def _raise_alert(self, event_type, details):
        log_event(module="BluetoothMonitor", event_type=event_type, details=details)
        try:
            from agent.event_shipper import ship_alert
            from agent.identity import get_host_identity
            from database.db import utc_now_iso
            import uuid
            identity = get_host_identity()
            ship_alert({
                "id":          str(uuid.uuid4()),
                "alert_type":  event_type,
                "risk_score":  80,
                "severity":    "HIGH",
                "os_user":     getpass.getuser(),
                "file_name":   "Bluetooth Transfer",
                "file_path":   "Bluetooth",
                "message":     f"Bluetooth file transfer detected.\n{details}",
                "status":      "OPEN",
                "hostname":    identity.hostname,
                "ip_address":  identity.ip,
                "mac_address": identity.mac,
                "timestamp":   utc_now_iso(),
            })
            logger.warning("BT ALERT: %s", event_type)
        except Exception as e:
            logger.debug("BT ship alert: %s", e)