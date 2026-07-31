"""
agent/network_monitor.py
-------------------------
Detects network file transfers:
- SMB/network share file copies (\\server\share)
- Large outbound transfers
- FTP transfers
- SCP/SFTP transfers
"""

from __future__ import annotations
import getpass, subprocess, threading, time, psutil
from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)

SUSPICIOUS_PORTS = {
    21:   "FTP",
    22:   "SFTP/SCP",
    445:  "SMB",
    139:  "NetBIOS",
    2049: "NFS",
    873:  "rsync",
    3389: "RDP file transfer",
}

LARGE_TRANSFER_BYTES = 10 * 1024 * 1024  # 10 MB threshold


class NetworkMonitor:
    CHECK_INTERVAL = 15

    def __init__(self):
        self._running     = False
        self._thread      = None
        self._seen_conns  = set()
        self._net_prev    = {}

    def start(self):
        self._running = True
        self._thread  = threading.Thread(
            target=self._loop, daemon=True, name="net-monitor")
        self._thread.start()
        logger.info("NetworkMonitor started")

    def stop(self):
        self._running = False

    def _loop(self):
        while self._running:
            try:
                self._check_smb_connections()
                self._check_suspicious_ports()
                self._check_large_transfers()
                self._check_network_shares()
            except Exception as e:
                logger.debug("Net monitor: %s", e)
            time.sleep(self.CHECK_INTERVAL)

    def _check_smb_connections(self):
        """Detect SMB network share connections."""
        try:
            conns = psutil.net_connections(kind="tcp")
            for conn in conns:
                if conn.raddr and conn.raddr.port == 445:
                    if conn.status == "ESTABLISHED":
                        key = f"smb-{conn.raddr.ip}"
                        if key not in self._seen_conns:
                            self._seen_conns.add(key)
                            self._raise_alert(
                                "SMB_CONNECTION",
                                f"SMB connection to {conn.raddr.ip}:445 detected. "
                                f"Files may be transferred to a network share.",
                                "MEDIUM",
                                score=60,
                            )
        except Exception as e:
            logger.debug("SMB check: %s", e)

    def _check_suspicious_ports(self):
        """Detect FTP, SFTP, rsync connections."""
        try:
            conns = psutil.net_connections(kind="tcp")
            for conn in conns:
                if not conn.raddr:
                    continue
                port = conn.raddr.port
                if port in SUSPICIOUS_PORTS and conn.status == "ESTABLISHED":
                    proto = SUSPICIOUS_PORTS[port]
                    key   = f"{proto}-{conn.raddr.ip}-{port}"
                    if key not in self._seen_conns:
                        self._seen_conns.add(key)
                        self._raise_alert(
                            f"NETWORK_{proto.replace('/','_').replace(' ','_').upper()}",
                            f"{proto} connection to {conn.raddr.ip}:{port} — "
                            f"possible file transfer.",
                            "HIGH" if port in (21,22) else "MEDIUM",
                            score=75 if port in (21,22) else 55,
                        )
        except Exception as e:
            logger.debug("Port check: %s", e)

    def _check_large_transfers(self):
        """Detect large outbound network transfers."""
        try:
            stats = psutil.net_io_counters(pernic=True)
            for nic, stat in stats.items():
                prev = self._net_prev.get(nic)
                if prev:
                    sent_diff = stat.bytes_sent - prev.bytes_sent
                    if sent_diff > LARGE_TRANSFER_BYTES:
                        mb = round(sent_diff / (1024*1024), 1)
                        self._raise_alert(
                            "LARGE_NETWORK_TRANSFER",
                            f"Large outbound transfer: {mb} MB sent on {nic}. "
                            f"Possible data exfiltration.",
                            "HIGH", score=70,
                        )
                self._net_prev[nic] = stat
        except Exception as e:
            logger.debug("Large transfer check: %s", e)

    def _check_network_shares(self):
        """Check for mapped network drives with file activity."""
        try:
            r = subprocess.run(
                ["net","use"],
                capture_output=True, text=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW)
            if r.stdout and "\\\\" in r.stdout:
                for line in r.stdout.splitlines():
                    if "OK" in line and "\\\\" in line:
                        parts = line.split()
                        for p in parts:
                            if p.startswith("\\\\"):
                                key = f"share-{p}"
                                if key not in self._seen_conns:
                                    self._seen_conns.add(key)
                                    self._raise_alert(
                                        "NETWORK_SHARE_MAPPED",
                                        f"Network share mapped: {p}. "
                                        f"Files may be copied to this share.",
                                        "MEDIUM", score=55,
                                    )
        except Exception as e:
            logger.debug("Net share check: %s", e)

    def _raise_alert(self, event_type, details, severity="MEDIUM", score=60):
        log_event(module="NetworkMonitor", event_type=event_type, details=details)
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
                "file_name":   "Network Transfer",
                "file_path":   "Network",
                "message":     details,
                "status":      "OPEN",
                "hostname":    identity.hostname,
                "ip_address":  identity.ip,
                "mac_address": identity.mac,
                "timestamp":   utc_now_iso(),
            })
            logger.warning("NET ALERT: %s", event_type)
        except Exception as e:
            logger.debug("Net ship: %s", e)