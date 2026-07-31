"""
agent/event_shipper.py
Ships all agent events to the Nexora Server via HTTP POST.
"""

from __future__ import annotations
import json
import os
import queue
import threading
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Optional
from agent.logger import get_logger

logger = get_logger(__name__)
_shipper = None


class EventShipper:
    def __init__(self):
        from dotenv import load_dotenv
        env_file = Path(__file__).resolve().parent.parent / ".env"
        load_dotenv(dotenv_path=env_file, override=True)
        raw_url = os.getenv("NEXORA_SERVER_URL", "").strip()
        if raw_url and not raw_url.startswith("http"):
            raw_url = "http://" + raw_url
        if raw_url and ":5050" not in raw_url and ":80" not in raw_url:
            raw_url = raw_url + ":5050"
        self.server_url = raw_url.rstrip("/")
        self.secret = os.getenv("NEXORA_SERVER_SECRET", "nexora-dlp-secret")
        self.enabled = bool(self.server_url)
        self._queue = queue.Queue(maxsize=2000)
        if self.enabled:
            t = threading.Thread(target=self._worker, daemon=True, name="event-shipper")
            t.start()
            logger.info("EventShipper -> %s", self.server_url)
        else:
            logger.warning("EventShipper disabled - set NEXORA_SERVER_URL in .env")

    def ship(self, event_type, data):
        if not self.enabled:
            return
        try:
            self._queue.put_nowait({"event_type": event_type, "data": data})
        except queue.Full:
            logger.warning("EventShipper queue full")

    def _worker(self):
        while True:
            try:
                item = self._queue.get(timeout=2)
                self._send(item)
            except queue.Empty:
                continue
            except Exception:
                pass

    def _send(self, item, retries=3):
        payload = json.dumps(item).encode("utf-8")
        url = f"{self.server_url}/api/event"
        headers = {
            "Content-Type": "application/json",
            "X-Nexora-Token": self.secret,
        }
        for attempt in range(1, retries + 1):
            try:
                req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    if resp.status == 200:
                        logger.info("Shipped %s to %s", item.get("event_type"), url)
                        return
            except urllib.error.URLError as e:
                logger.warning("Ship attempt %d failed: %s | URL: %s", attempt, e, url)
                if attempt < retries:
                    time.sleep(attempt)
            except Exception as e:
                logger.warning("Ship error: %s", e)
                break


def get_shipper():
    global _shipper
    if _shipper is None:
        _shipper = EventShipper()
    return _shipper


def ship_usb_event(data):
    get_shipper().ship("usb_event", data)

def ship_file_event(data):
    get_shipper().ship("file_event", data)

def ship_risk_log(data):
    get_shipper().ship("risk_log", data)

def ship_alert(data):
    get_shipper().ship("alert", data)

def ship_log_line(raw_line, module="", event_type="", details="", severity="INFO"):
    from datetime import datetime, timezone, timedelta
    ts = datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%d-%m-%Y %H:%M:%S")
    get_shipper().ship("log_line", {
        "raw_line": raw_line, "module": module,
        "event_type": event_type, "details": details,
        "severity": severity, "timestamp": ts,
    })

def ship_ml_score(data):
    get_shipper().ship("ml_score", data)
