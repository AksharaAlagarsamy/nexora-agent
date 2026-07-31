"""
agent/blocker.py
-----------------
Active File Blocker.

When the policy engine returns a BLOCK decision, this module immediately
deletes the file from the USB drive, preventing the data from being
exfiltrated. This is the enforcement layer on top of the logging/alerting
layer already in place.

Works by:
    1. Attempting to delete the file (os.remove).
    2. If deletion fails (e.g. file locked), attempts to overwrite the
       file with zeros before deleting, making recovery harder.
    3. Logs the outcome either way — a failed block attempt is itself
       a HIGH severity alert.
"""

from __future__ import annotations

import os

from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)


def block_file(file_path: str, reason: str) -> bool:
    """
    Attempt to delete `file_path` from the USB drive.

    Returns True if the file was successfully removed, False otherwise.
    Either way, a structured log line is written.
    """
    if not os.path.exists(file_path):
        # Already gone (e.g. temp file cleaned up by the OS).
        log_event(
            module="Blocker",
            event_type="FILE_ALREADY_GONE",
            details=f"File={os.path.basename(file_path)} Path={file_path} Reason={reason}",
        )
        return True

    try:
        # Try to overwrite with zeros first (best-effort secure delete).
        try:
            size = os.path.getsize(file_path)
            with open(file_path, "wb") as f:
                f.write(b"\x00" * size)
        except Exception:
            pass  # Overwrite failed — still attempt deletion below.

        os.remove(file_path)

        log_event(
            module="Blocker",
            event_type="FILE_BLOCKED_DELETED",
            details=(
                f"File={os.path.basename(file_path)} "
                f"Path={file_path} "
                f"Reason={reason} "
                f"Action=DELETED"
            ),
        )
        logger.warning("BLOCKED and DELETED: %s | Reason: %s", file_path, reason)
        return True

    except PermissionError:
        log_event(
            module="Blocker",
            event_type="BLOCK_FAILED_PERMISSION",
            details=(
                f"File={os.path.basename(file_path)} "
                f"Path={file_path} "
                f"Reason={reason} "
                f"Error=PermissionError"
            ),
        )
        logger.error("BLOCK FAILED (permission denied): %s", file_path)
        return False

    except Exception as exc:
        log_event(
            module="Blocker",
            event_type="BLOCK_FAILED",
            details=(
                f"File={os.path.basename(file_path)} "
                f"Path={file_path} "
                f"Reason={reason} "
                f"Error={exc}"
            ),
        )
        logger.exception("BLOCK FAILED for %s", file_path)
        return False
