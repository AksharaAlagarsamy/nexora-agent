"""
agent/identity.py
------------------
Resolves and caches local machine identity fields (MAC address, hostname,
local IP address) used to populate the structured event log format:

    <timestamp> | <MAC> | <hostname> | <IP> | <user> | <module> | <event> | <details>

All values are obtained from the Python standard library only (uuid,
socket, getpass) so no extra dependency is required. Resolution happens
once per process and is cached in module-level globals, since a host's
MAC/hostname/IP do not change during the lifetime of the agent process.
"""

from __future__ import annotations

import getpass
import socket
import uuid
from typing import NamedTuple


class HostIdentity(NamedTuple):
    mac: str
    hostname: str
    ip: str
    user: str


_cached: HostIdentity | None = None


def _get_mac() -> str:
    """
    Return the local primary MAC address formatted as AA:BB:CC:DD:EE:FF.

    uuid.getnode() returns a 48-bit integer that is the host's MAC
    address on most platforms (it falls back to a random value only if
    no real MAC could be found, which is rare and acceptable here since
    this is a best-effort identity field for log readability, not a
    security boundary).
    """
    node = uuid.getnode()
    return ":".join(f"{(node >> ele) & 0xFF:02X}" for ele in range(40, -8, -8))


def _get_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "UNKNOWN-HOST"


def _get_local_ip() -> str:
    """
    Best-effort local IP discovery. Opens a UDP "connection" to a public
    address without sending any actual traffic (UDP connect is purely a
    local routing-table lookup) purely to ask the OS which local
    interface/IP would be used to reach the outside world.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
    finally:
        s.close()


def get_host_identity() -> HostIdentity:
    """Return the cached HostIdentity for this process, resolving it on first call."""
    global _cached
    if _cached is None:
        _cached = HostIdentity(
            mac=_get_mac(),
            hostname=_get_hostname(),
            ip=_get_local_ip(),
            user=getpass.getuser(),
        )
    return _cached
