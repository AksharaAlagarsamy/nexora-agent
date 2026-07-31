"""
agent/upload_monitor.py
------------------------
Detects email attachments and cloud uploads:
- Outlook email with attachments
- Chrome/Edge file uploads (to Drive, Dropbox, WeTransfer etc.)
- WhatsApp Web file sharing
- Telegram Web uploads
"""

from __future__ import annotations
import getpass, psutil, subprocess, threading, time
from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)

SUSPICIOUS_UPLOAD_SITES = [
    "drive.google.com", "dropbox.com", "wetransfer.com",
    "onedrive.live.com", "box.com", "mega.nz",
    "web.whatsapp.com", "web.telegram.org",
    "send.firefox.com", "filemail.com",
]

EMAIL_PROCESSES = ["outlook.exe", "thunderbird.exe", "foxmail.exe"]


class UploadMonitor:
    CHECK_INTERVAL = 20

    def __init__(self):
        self._running    = False
        self._thread     = None
        self._seen       = set()
        self._prev_procs = set()

    def start(self):
        self._running = True
        self._thread  = threading.Thread(
            target=self._loop, daemon=True, name="upload-monitor")
        self._thread.start()
        logger.info("UploadMonitor started")

    def stop(self):
        self._running = False

    def _loop(self):
        while self._running:
            try:
                self._check_email_clients()
                self._check_browser_uploads()
                self._check_cloud_sync()
            except Exception as e:
                logger.debug("Upload monitor: %s", e)
            time.sleep(self.CHECK_INTERVAL)

    def _check_email_clients(self):
        """Detect when Outlook sends an email (possible attachment)."""
        try:
            running = {p.name().lower() for p in psutil.process_iter(["name"])}
            for ep in EMAIL_PROCESSES:
                if ep in running and ep not in self._prev_procs:
                    self._prev_procs.add(ep)
                    self._raise_alert(
                        "EMAIL_CLIENT_ACTIVE",
                        f"Email client active: {ep}. "
                        f"Monitor for sensitive data attachments.",
                        "MEDIUM", 50,
                    )
            # Check Outlook connections
            conns = psutil.net_connections(kind="tcp")
            for c in conns:
                if c.raddr and c.raddr.port in (25, 465, 587, 993, 995):
                    key = f"email-{c.raddr.ip}-{c.raddr.port}"
                    if key not in self._seen and c.status == "ESTABLISHED":
                        self._seen.add(key)
                        proto = {25:"SMTP",465:"SMTPS",587:"SMTP-TLS",
                                 993:"IMAP",995:"POP3"}.get(c.raddr.port,"Email")
                        self._raise_alert(
                            f"EMAIL_TRANSFER_{proto}",
                            f"{proto} connection to {c.raddr.ip} — email may contain attachments.",
                            "MEDIUM", 55,
                        )
        except Exception as e:
            logger.debug("Email check: %s", e)

    def _check_browser_uploads(self):
        """Detect uploads to cloud storage sites via browser DNS."""
        try:
            r = subprocess.run(
                ["powershell","-NoProfile","-WindowStyle","Hidden","-Command",
                 "Get-NetTCPConnection -State Established | "
                 "Where-Object {$_.RemotePort -eq 443} | "
                 "Select-Object RemoteAddress | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW)

            # Check DNS cache for suspicious sites
            dns_r = subprocess.run(
                ["powershell","-NoProfile","-WindowStyle","Hidden","-Command",
                 "Get-DnsClientCache | Select-Object Name | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW)

            if dns_r.stdout:
                import json
                try:
                    entries = json.loads(dns_r.stdout.strip())
                    if isinstance(entries, dict):
                        entries = [entries]
                    for e in entries:
                        name = (e.get("Name","") or "").lower()
                        for site in SUSPICIOUS_UPLOAD_SITES:
                            if site in name:
                                key = f"upload-{site}"
                                if key not in self._seen:
                                    self._seen.add(key)
                                    sev   = "HIGH" if any(
                                        s in site for s in
                                        ["whatsapp","telegram","wetransfer"]
                                    ) else "MEDIUM"
                                    self._raise_alert(
                                        "CLOUD_UPLOAD_DETECTED",
                                        f"Access to {site} detected — possible file upload.",
                                        sev, 70 if sev == "HIGH" else 55,
                                    )
                except Exception:
                    pass
        except Exception as e:
            logger.debug("Browser upload check: %s", e)

    def _check_cloud_sync(self):
        """Detect cloud sync clients (OneDrive, Dropbox, Google Drive)."""
        sync_procs = {
            "onedrive.exe":   "OneDrive",
            "dropbox.exe":    "Dropbox",
            "googledrivefs.exe": "Google Drive",
            "box.exe":        "Box",
        }
        try:
            for proc in psutil.process_iter(["name","cpu_percent"]):
                name = (proc.info["name"] or "").lower()
                if name in sync_procs:
                    label = sync_procs[name]
                    cpu   = proc.info.get("cpu_percent",0)
                    if cpu and cpu > 5:  # Active sync
                        key = f"sync-{name}-active"
                        if key not in self._seen:
                            self._seen.add(key)
                            self._raise_alert(
                                "CLOUD_SYNC_ACTIVE",
                                f"{label} sync is actively syncing files "
                                f"(CPU: {cpu}%). Sensitive files may be uploaded.",
                                "MEDIUM", 55,
                            )
        except Exception as e:
            logger.debug("Sync check: %s", e)

    def _raise_alert(self, event_type, details, severity="MEDIUM", score=55):
        log_event(module="UploadMonitor", event_type=event_type, details=details)
        try:
            from agent.event_shipper import ship_alert
            from agent.identity import get_host_identity
            from database.db import utc_now_iso
            import uuid
            identity = get_host_identity()
            ship_alert({
                "id":          str(uuid.uuid4()),
                "alert_type":  event_type,
                "risk_score":  score,
                "severity":    severity,
                "os_user":     getpass.getuser(),
                "file_name":   "Upload/Email",
                "file_path":   "Network",
                "message":     details,
                "status":      "OPEN",
                "hostname":    identity.hostname,
                "ip_address":  identity.ip,
                "mac_address": identity.mac,
                "timestamp":   utc_now_iso(),
            })
            logger.warning("UPLOAD ALERT: %s", event_type)
        except Exception as e:
            logger.debug("Upload ship: %s", e)