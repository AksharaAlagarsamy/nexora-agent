"""
agent/domain_monitor.py
------------------------
Agent-side domain monitor — Technitium edition.

Fetches blocked domain list from the Nexora server every 60s and syncs
it into Technitium DNS Server's Blocked Zone (replacing the old hosts-
file approach). Also polls DNS cache every 30s to raise alerts when a
blocked domain was accessed, same as before.

Why this replaces the hosts-file version:
    - Wildcard support: one entry ("*.instagram.com") blocks every
      subdomain, instead of hand-listing "www.instagram.com",
      "i.instagram.com", etc.
    - Centralized: one Technitium instance can serve the whole fleet;
      no per-machine file writes or admin-privilege requirement on
      every endpoint just to edit hosts.
    - No risk of corrupting a system file (hosts) on a crash mid-write.

NOTE: endpoints still need their system DNS pointed at Technitium and
DoH disabled in their browsers for this to actually take effect — that
part is handled separately by dns_lockdown_poc.py, not this file.
"""

from __future__ import annotations
import getpass
import json
import subprocess
import threading
import time
import urllib.request
import os
from agent.logger import get_logger
from agent.structured_logger import log_event
from agent.technitium_client import TechnitiumClient

logger = get_logger(__name__)


class DomainMonitor:
    CHECK_INTERVAL  = 30   # Check DNS cache every 30s
    FETCH_INTERVAL  = 60   # Fetch block list from server every 60s

    def __init__(self):
        self._running       = False
        self._thread        = None
        self._fetch_thread  = None
        self._blocked       = set()   # raw domains as fetched from server (no wildcard prefix)
        self._alerted       = set()   # don't alert same domain twice in session
        self._alerted_lock  = threading.Lock()

        server_url = os.getenv("NEXORA_SERVER_URL", "http://10.0.0.22:5050")
        secret     = os.getenv("NEXORA_SERVER_SECRET", "nexora-dlp-secret")
        self._api_url = f"{server_url}/api/domains/blocked"
        self._secret  = secret

        self._technitium = TechnitiumClient()

    def start(self):
        self._running = True
        self._fetch_blocked_list()  # Initial fetch + sync
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="domain-monitor")
        self._thread.start()
        self._fetch_thread = threading.Thread(
            target=self._fetch_loop, daemon=True, name="domain-fetch")
        self._fetch_thread.start()
        logger.info("DomainMonitor started (Technitium mode) — watching %d blocked domains",
                    len(self._blocked))

    def stop(self):
        self._running = False
        # Note: intentionally does NOT clear Technitium's blocked zone on
        # agent stop — enforcement should remain centrally controlled by
        # server policy, not tied to whether one agent process is alive.
        # (This is a deliberate behavior change from the old hosts-file
        # version, which removed entries on stop().)

    # ── Fetch blocked list from server, sync into Technitium ──────────

    def _fetch_loop(self):
        while self._running:
            time.sleep(self.FETCH_INTERVAL)
            self._fetch_blocked_list()

    def _fetch_blocked_list(self):
        try:
            req = urllib.request.Request(
                self._api_url,
                headers={"X-Nexora-Token": self._secret}
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
                domains = set(d.lower().strip() for d in data.get("domains", []) if d.strip())
                if domains != self._blocked:
                    self._blocked = domains
                    self._sync_technitium()
                    logger.info("Domain blocklist updated: %d domains", len(self._blocked))
        except Exception as e:
            logger.debug("Domain fetch error: %s", e)

    def _sync_technitium(self):
        """
        Push the current blocklist into Technitium, expanding each
        domain into a base + wildcard pair so subdomains are covered
        automatically (e.g. "instagram.com" -> {"instagram.com",
        "*.instagram.com"}).
        """
        desired = set()
        for domain in self._blocked:
            desired.add(domain)
            desired.add(f"*.{domain}")

        self._technitium.sync(desired)

    # ── DNS Cache monitor (unchanged from original) ────────────────────

    def _loop(self):
        while self._running:
            try:
                self._check_dns_cache()
            except Exception as e:
                logger.debug("Domain monitor error: %s", e)
            time.sleep(self.CHECK_INTERVAL)

    def _check_dns_cache(self):
        """Check Windows DNS cache for blocked domain access (alerting only —
        actual blocking now happens at Technitium, this just tells the
        server someone attempted to reach a blocked domain)."""
        if not self._blocked:
            return
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden",
                 "-Command",
                 "Get-DnsClientCache | Select-Object Name | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            if not r.stdout or len(r.stdout.strip()) < 3:
                return

            entries = json.loads(r.stdout.strip())
            if isinstance(entries, dict):
                entries = [entries]

            for e in entries:
                name = (e.get("Name", "") or "").lower().rstrip(".")
                for blocked in self._blocked:
                    # Proper suffix match, not substring — fixes the
                    # false-positive issue from the old version where
                    # "ai" would match "mail.aiweb.com".
                    if name == blocked or name.endswith("." + blocked):
                        with self._alerted_lock:
                            if name in self._alerted:
                                continue
                            self._alerted.add(name)
                        self._raise_alert(name, blocked)
                        break
        except Exception as e:
            logger.debug("DNS cache check: %s", e)

    def _raise_alert(self, accessed: str, blocked_domain: str):
        log_event(
            module="DomainMonitor",
            event_type="DOMAIN_BLOCKED",
            details=f"Blocked domain accessed: {accessed} (matches {blocked_domain})"
        )
        try:
            from agent.event_shipper import ship_alert
            from agent.identity import get_host_identity
            from database.db import utc_now_iso
            import uuid
            identity = get_host_identity()
            ship_alert({
                "id":          str(uuid.uuid4()),
                "alert_type":  "DOMAIN_BLOCKED",
                "risk_score":  85,
                "severity":    "HIGH",
                "os_user":     getpass.getuser(),
                "file_name":   accessed,
                "file_path":   f"https://{accessed}",
                "message":     (
                    f"Blocked domain accessed: {accessed}\n"
                    f"Matched rule: {blocked_domain}\n"
                    f"User: {getpass.getuser()}\n"
                    f"Domain is blocked by Nexora DLP policy (enforced via Technitium)."
                ),
                "status":      "OPEN",
                "hostname":    identity.hostname,
                "ip_address":  identity.ip,
                "mac_address": identity.mac,
                "timestamp":   utc_now_iso(),
            })
            logger.warning("DOMAIN BLOCKED: %s", accessed)
        except Exception as e:
            logger.debug("Domain alert ship: %s", e)