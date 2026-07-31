"""
agent/structured_logger.py — pipe-format event logger + ships to server.
"""
from __future__ import annotations
import os, logging
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

from agent.identity import get_host_identity

_EVENT_LOG_FILE = "usb_dlp_events.log"
_event_logger   = None

def _get_event_logger():
    global _event_logger
    if _event_logger:
        return _event_logger
    try:
        from config.settings import settings
        log_dir = settings.log_dir
        max_bytes = settings.log_max_bytes
        backup_count = settings.log_backup_count
    except Exception:
        log_dir, max_bytes, backup_count = "logs", 5*1024*1024, 5
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    log_path = os.path.join(log_dir, _EVENT_LOG_FILE)
    logger = logging.getLogger("usb_dlp.events")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        h = RotatingFileHandler(log_path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(h)
        c = logging.StreamHandler()
        c.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(c)
    _event_logger = logger
    return logger

def format_event(module, event_type, details):
    identity  = get_host_identity()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    return (f"{timestamp} | {identity.mac} | {identity.hostname} | {identity.ip} | "
            f"{identity.user} | {module} | {event_type} | {details}")

def log_event(module, event_type, details):
    line = format_event(module, event_type, details)
    _get_event_logger().info(line)
    # Ship to server
    try:
        from agent.event_shipper import ship_log_line
        sev = "HIGH" if any(x in event_type for x in [
            "BLOCKED","PAN","AADHAAR","CREDIT_CARD","BURST","AFTER_HOURS"
        ]) else "INFO"
        ship_log_line(
            raw_line=line,
            module=module,
            event_type=event_type,
            details=details,
            severity=sev,
        )
    except Exception:
        pass
    return line
