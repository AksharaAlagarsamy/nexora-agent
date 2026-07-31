"""
agent/usb_monitor.py
---------------------
Enhanced USB Monitor — detects storage devices and phones (MTP/ADB).
When a phone/device connects via USB cable, shows THAT device's
info (model, serial, IP via ADB) in the alert — not the PC's info.

Fixes included:
1. Persists known-device state to disk (known_usb_state.json) so an
   agent restart does NOT re-fire INSERTED alerts for devices that
   were already connected before the restart.
2. Debounces detection — a device must be seen on two consecutive
   polls before an INSERTED alert fires, so brief mount/enumeration
   flicker doesn't cause duplicate alerts.
3. Filters out internal PC hardware (hubs, Bluetooth radio, internal
   audio, HID/keyboard-mouse) entirely — these are not security-relevant
   USB "insertions" and are never logged or alerted on.
4. Cooldown — the same device cannot fire another INSERTED/REMOVED
   alert within a short window of its last alert, so rapid mount/unmount
   flapping (common with slower USB drives) only produces ONE alert.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import threading
import time
import uuid
from abc import ABC, abstractmethod
from typing import Callable, Dict, Optional

from config.settings import settings
from database.db import DatabaseManager, utc_now_iso
from agent.logger import get_logger
from agent.structured_logger import log_event

logger = get_logger(__name__)
DeviceEventCallback = Callable[[str, Dict[str, Optional[str]]], None]

# ── Persistent state (fixes false "INSERTED" alerts on agent restart) ─
STATE_FILE = os.path.join(os.path.dirname(__file__), "..", "known_usb_state.json")


def _load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r") as f:
                return json.load(f)
        except Exception:
            logger.debug("Could not load USB state file, starting fresh", exc_info=True)
            return {}
    return {}


def _save_state(state: dict) -> None:
    try:
        with open(STATE_FILE, "w") as f:
            json.dump(state, f)
    except Exception:
        logger.debug("Could not save USB state file", exc_info=True)


# ── Device info resolver ──────────────────────────────────────────────

def get_adb_device_info(serial: str) -> dict:
    """
    Use ADB to get connected phone's actual info:
    model, manufacturer, hostname, WiFi IP.
    Returns dict with phone details.
    """
    info = {
        "phone_model":        "Unknown Android",
        "phone_manufacturer": "",
        "phone_hostname":     serial,
        "phone_ip":           "N/A (USB only)",
        "phone_user":         "device_user",
        "android_version":    "",
    }
    try:
        def _adb(cmd):
            r = subprocess.run(
                ["adb", "-s", serial, "shell"] + cmd,
                capture_output=True, text=True, timeout=4,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            return r.stdout.strip()

        model        = _adb(["getprop", "ro.product.model"])
        manufacturer = _adb(["getprop", "ro.product.manufacturer"])
        android_ver  = _adb(["getprop", "ro.build.version.release"])
        hostname     = _adb(["getprop", "net.hostname"])
        device_name  = _adb(["getprop", "ro.product.name"])

        wifi_ip = ""
        ip_out = _adb(["ip", "addr", "show", "wlan0"])
        for line in ip_out.splitlines():
            if "inet " in line:
                wifi_ip = line.strip().split()[1].split("/")[0]
                break

        if not wifi_ip:
            ip_out2 = _adb(["ifconfig", "wlan0"])
            for line in ip_out2.splitlines():
                if "inet addr:" in line:
                    wifi_ip = line.strip().split("inet addr:")[1].split()[0]
                    break

        info["phone_model"]        = model or "Unknown Android"
        info["phone_manufacturer"] = manufacturer or ""
        info["phone_hostname"]     = hostname or device_name or serial
        info["phone_ip"]           = wifi_ip if wifi_ip else "N/A (no WiFi)"
        info["android_version"]    = android_ver or ""
        info["phone_user"]         = f"user@{model or serial}"

    except Exception as e:
        logger.debug("ADB info error for %s: %s", serial, e)

    return info


def get_mtp_device_info(friendly_name: str, instance_id: str) -> dict:
    """
    Get MTP (phone/tablet) device info from Windows.
    Returns device name, serial extracted from instance ID.
    """
    serial = "N/A"
    parts = instance_id.split("\\")
    if len(parts) >= 3:
        serial = parts[-1].replace("_", "")[:16]

    phone_ip = "N/A (USB only)"

    return {
        "phone_model":    friendly_name,
        "phone_hostname": friendly_name.replace(" ", "-"),
        "phone_ip":       phone_ip,
        "phone_user":     f"user@{friendly_name}",
        "serial":         serial,
    }


# ── Classifier ────────────────────────────────────────────────────────

def classify_device(device_info: dict) -> str:
    name  = (device_info.get("device_name") or "").lower()
    cls   = (device_info.get("device_class") or "").lower()
    serial = (device_info.get("serial_number") or "").lower()

    if device_info.get("is_adb"):
        return "PHONE_ADB"
    if device_info.get("is_mtp") or cls == "wpd":
        return "PHONE_MTP"
    if any(x in name for x in ["storage", "disk", "flash", "drive",
                                 "sandisk", "kingston", "pen"]):
        return "STORAGE"
    if any(x in name for x in ["keyboard", "mouse", "hid", "input"]):
        return "HID_INPUT"
    if any(x in name for x in ["camera", "webcam", "cam"]):
        return "CAMERA"
    if "hub" in name:
        return "HUB"
    if any(x in name for x in ["audio", "headset", "speaker", "mic"]):
        return "AUDIO"
    if any(x in name for x in ["bluetooth", "bt "]):
        return "BLUETOOTH_ADAPTER"
    return "UNKNOWN_USB"


# risk_level, should_alert — should_alert=False means the event is tracked
# internally (for state diffing) but NEVER written to the DB, dashboard,
# or notifications. This keeps internal PC hardware out of your incident feed.
RISK_MAP = {
    "STORAGE":           ("HIGH",   True),
    "PHONE_MTP":         ("HIGH",   True),
    "PHONE_ADB":         ("HIGH",   True),
    "HID_INPUT":         ("LOW",    False),
    "CAMERA":            ("MEDIUM", True),
    "HUB":               ("LOW",    False),
    "AUDIO":             ("LOW",    False),
    "BLUETOOTH_ADAPTER": ("MEDIUM", False),
    "UNKNOWN_USB":       ("MEDIUM", True),
}


# ── Base monitor ──────────────────────────────────────────────────────

class USBMonitor(ABC):
    def __init__(self, db: DatabaseManager,
                 on_event: Optional[DeviceEventCallback] = None):
        self.db = db
        self.on_event = on_event
        self._running = False

    @abstractmethod
    def start(self): raise NotImplementedError
    @abstractmethod
    def stop(self):  raise NotImplementedError

    def _handle_event(self, event_type: str,
                      device_info: Dict[str, Optional[str]]) -> None:
        try:
            device_type = classify_device(device_info)
            device_info["device_type"] = device_type
            risk_level, should_alert = RISK_MAP.get(device_type, ("LOW", True))

            if not should_alert:
                # Internal PC hardware (hub/BT/audio/HID) — never write to
                # DB or dashboard, just skip silently.
                logger.debug("Ignoring non-alertable device event: %s (%s)",
                             device_info.get("device_name"), device_type)
                return

            platform_name = "windows" if settings.is_windows else "linux"
            self.db.insert_usb_event(
                event_type=event_type,
                device_name=device_info.get("device_name"),
                vendor_id=device_info.get("vendor_id"),
                product_id=device_info.get("product_id"),
                serial_number=device_info.get("serial_number"),
                mount_path=device_info.get("mount_path"),
                platform_name=platform_name,
                timestamp=utc_now_iso(),
            )

            if self.on_event:
                self.on_event(event_type, device_info)

            device_host = device_info.get("device_hostname") or device_info.get("device_name") or "Unknown Device"
            device_ip   = device_info.get("device_ip") or "N/A"
            device_user = device_info.get("device_user") or "device_user"
            device_mac  = device_info.get("mac_address") or "N/A"

            from agent.identity import get_host_identity
            import getpass
            pc_identity = get_host_identity()
            pc_user     = getpass.getuser()

            details = (
                f"DeviceName={device_info.get('device_name')} "
                f"Type={device_type} Risk={risk_level} "
                f"DeviceHost={device_host} DeviceIP={device_ip} "
                f"Serial={device_info.get('serial_number') or 'N/A'} "
                f"ConnectedTo={pc_identity.hostname} "
                f"PCUser={pc_user} PCIP={pc_identity.ip}"
            )
            log_event(
                module="USBMonitor",
                event_type=f"USB_{event_type}_{device_type}",
                details=details,
            )

            try:
                from agent.event_shipper import ship_usb_event
                ship_usb_event({
                    "event_type":     event_type,
                    "device_name":    device_info.get("device_name"),
                    "device_type":    device_type,
                    "serial_number":  device_info.get("serial_number"),
                    "mount_path":     device_info.get("mount_path"),
                    "vendor_id":      device_info.get("vendor_id"),
                    "risk_level":     risk_level,
                    "device_hostname": device_host,
                    "device_ip":       device_ip,
                    "device_user":     device_user,
                    "hostname":       pc_identity.hostname,
                    "ip_address":     pc_identity.ip,
                    "mac_address":    pc_identity.mac,
                    "os_user":        pc_user,
                    "platform":       platform_name,
                    "timestamp":      utc_now_iso(),
                })
            except Exception:
                pass

            if event_type == "INSERTED" and should_alert:
                self._raise_alert(
                    device_info, device_type, risk_level,
                    device_host, device_ip, device_user,
                    pc_identity, pc_user,
                )

        except Exception:
            logger.exception("Failed to handle USB %s event", event_type)

    def _raise_alert(self, device_info, device_type, risk_level,
                     device_host, device_ip, device_user,
                     pc_identity, pc_user):
        name   = device_info.get("device_name", "Unknown Device")
        serial = device_info.get("serial_number", "N/A")
        mount  = device_info.get("mount_path", "N/A")

        alert_types = {
            "STORAGE":           "USB_STORAGE_INSERTED",
            "PHONE_MTP":         "PHONE_MTP_CONNECTED",
            "PHONE_ADB":         "PHONE_ADB_CONNECTED",
            "HID_INPUT":         "USB_HID_INSERTED",
            "CAMERA":            "USB_CAMERA_INSERTED",
            "HUB":               "USB_HUB_INSERTED",
            "AUDIO":             "USB_AUDIO_INSERTED",
            "BLUETOOTH_ADAPTER": "USB_BT_ADAPTER_INSERTED",
            "UNKNOWN_USB":       "USB_DEVICE_INSERTED",
        }
        alert_type = alert_types.get(device_type, "USB_DEVICE_INSERTED")

        if device_type in ("PHONE_MTP", "PHONE_ADB"):
            message = (
                f"Phone/Tablet connected via USB cable.\n"
                f"Device      : {name}\n"
                f"Device Host : {device_host}\n"
                f"Device IP   : {device_ip}\n"
                f"Device User : {device_user}\n"
                f"Serial      : {serial}\n"
                f"Connected To: {pc_identity.hostname} ({pc_identity.ip})\n"
                f"PC User     : {pc_user}\n"
                f"Risk        : {risk_level}"
            )
        else:
            message = (
                f"{device_type.replace('_', ' ')} detected: {name}\n"
                f"Device      : {name}\n"
                f"Serial      : {serial}\n"
                f"Mount       : {mount}\n"
                f"Connected To: {pc_identity.hostname} ({pc_identity.ip})\n"
                f"PC User     : {pc_user}\n"
                f"Risk        : {risk_level}"
            )

        logger.warning("USB ALERT [%s]: %s | Device: %s | DeviceIP: %s",
                       alert_type, name, device_host, device_ip)

        try:
            from agent.notifier import send_push_notification
            send_push_notification(
                file_name=name,
                file_path=mount or "N/A",
                risk_score={"HIGH": 80, "MEDIUM": 50, "LOW": 20}.get(risk_level, 30),
                severity=risk_level,
                matched_rules=[f"{device_type} | Host:{device_host} | IP:{device_ip}"],
                os_user=device_user,
                blocked=False,
            )
        except Exception:
            pass

        try:
            from agent.event_shipper import ship_alert
            ship_alert({
                "id":           str(uuid.uuid4()),
                "alert_type":   alert_type,
                "risk_score":   {"HIGH": 80, "MEDIUM": 50, "LOW": 20}.get(risk_level, 30),
                "severity":     risk_level,
                "os_user":      device_user,
                "hostname":     device_host,
                "ip_address":   device_ip,
                "mac_address":  device_info.get("mac_address", "N/A"),
                "agent_host":   pc_identity.hostname,
                "agent_ip":     pc_identity.ip,
                "agent_user":   pc_user,
                "file_name":    name,
                "file_path":    mount or "N/A",
                "message":      message,
                "status":       "OPEN",
                "timestamp":    utc_now_iso(),
            })
        except Exception:
            pass


# ── Windows monitor ───────────────────────────────────────────────────

class WindowsUSBMonitor(USBMonitor):
    def __init__(self, db, on_event=None):
        super().__init__(db, on_event)
        self._stop_flag        = threading.Event()
        self._thread           = None

        _state = _load_state()
        self._known_storage:   Dict[str, dict] = _state.get("storage", {})
        self._known_mtp:       Dict[str, dict] = _state.get("mtp", {})
        self._known_adb:       Dict[str, dict] = _state.get("adb", {})
        self._known_all_usb:   Dict[str, dict] = _state.get("all_usb", {})

        # Debounce buffers — a device must appear on 2 consecutive polls
        # before it's treated as a real insertion (kills flicker/duplicates)
        self._pending_storage: Dict[str, dict] = {}
        self._pending_mtp:     Dict[str, dict] = {}
        self._pending_all_usb: Dict[str, dict] = {}

        # Cooldown — the same device key cannot fire another alert within
        # this many seconds of its last alert. Absorbs rapid mount/unmount
        # flapping that some USB drives exhibit right after insertion.
        self._last_alert_time: Dict[str, float] = {}
        self._alert_cooldown_seconds = 5

        if _state:
            logger.info(
                "Loaded known USB state: %d storage, %d mtp, %d adb, %d other",
                len(self._known_storage), len(self._known_mtp),
                len(self._known_adb), len(self._known_all_usb),
            )

    def start(self):
        self._stop_flag.clear()
        self._thread = threading.Thread(
            target=self._poll, daemon=True, name="usb-monitor"
        )
        self._thread.start()
        self._running = True
        logger.info("WindowsUSBMonitor started — detecting storage + phones")

    def stop(self):
        self._stop_flag.set()
        if self._thread:
            self._thread.join(timeout=5)
        self._running = False

    def _persist_state(self):
        _save_state({
            "storage":  self._known_storage,
            "mtp":      self._known_mtp,
            "adb":      self._known_adb,
            "all_usb":  self._known_all_usb,
        })

    def _should_fire(self, key: str) -> bool:
        """
        Cooldown gate: returns True only if this device key hasn't fired
        an alert in the last `_alert_cooldown_seconds`. Prevents rapid
        mount/unmount flapping from producing multiple alerts for what
        is really a single physical insertion or removal.
        """
        now = time.time()
        last = self._last_alert_time.get(key, 0)
        if now - last < self._alert_cooldown_seconds:
            return False
        self._last_alert_time[key] = now
        return True

    def _poll(self):
        while not self._stop_flag.is_set():
            try:
                self._check_storage()
                self._check_mtp_phones()
                self._check_adb_phones()
                self._check_all_usb()
            except Exception:
                logger.exception("USB poll error")
            self._stop_flag.wait(settings.poll_interval_seconds)

    def _check_storage(self):
        import psutil
        current = {}
        for part in psutil.disk_partitions(all=False):
            opts = (part.opts or "").lower()
            if "removable" not in opts and part.fstype.lower() not in {"fat32","exfat","fat"}:
                continue
            current[part.device] = {
                "device_name":    f"USB Storage ({part.device})",
                "vendor_id":      None,
                "product_id":     None,
                "serial_number":  f"STORAGE-{part.device.rstrip(':\\\\')}",
                "mount_path":     part.mountpoint,
                "device_class":   "storage",
                "device_hostname": f"USB-Drive-{part.device.rstrip(':\\\\')}",
                "device_ip":      "N/A (storage device)",
                "device_user":    "storage_device",
            }

        for dev, info in current.items():
            if dev in self._known_storage:
                self._pending_storage.pop(dev, None)
                continue
            if dev in self._pending_storage:
                if self._should_fire(f"storage:{dev}"):
                    self._handle_event("INSERTED", info)
                self._pending_storage.pop(dev, None)
                self._known_storage[dev] = info
            else:
                self._pending_storage[dev] = info

        for dev, info in list(self._known_storage.items()):
            if dev not in current:
                if self._should_fire(f"storage:{dev}"):
                    self._handle_event("REMOVED", info)
                self._known_storage.pop(dev, None)

        for dev in list(self._pending_storage.keys()):
            if dev not in current:
                self._pending_storage.pop(dev, None)

        self._persist_state()

    def _check_mtp_phones(self):
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
                 "Get-PnpDevice -Class 'WPD' | Where-Object {$_.Status -eq 'OK'} | "
                 "Select-Object FriendlyName,InstanceId | ConvertTo-Json"],
                capture_output=True, text=True, timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if not r.stdout.strip():
                for iid, info in list(self._known_mtp.items()):
                    if self._should_fire(f"mtp:{iid}"):
                        self._handle_event("REMOVED", info)
                self._known_mtp = {}
                self._pending_mtp = {}
                self._persist_state()
                return

            import json as _json
            devices = _json.loads(r.stdout)
            if isinstance(devices, dict):
                devices = [devices]

            current = {}
            for d in devices:
                iid  = d.get("InstanceId", "") or ""
                name = d.get("FriendlyName", "Unknown Phone") or "Unknown Phone"
                phone_info = get_mtp_device_info(name, iid)
                current[iid] = {
                    "device_name":    name,
                    "vendor_id":      None,
                    "product_id":     None,
                    "serial_number":  phone_info["serial"],
                    "mount_path":     None,
                    "device_class":   "wpd",
                    "is_mtp":         True,
                    "device_hostname": phone_info["phone_hostname"],
                    "device_ip":       phone_info["phone_ip"],
                    "device_user":     phone_info["phone_user"],
                }

            for iid, info in current.items():
                if iid in self._known_mtp:
                    self._pending_mtp.pop(iid, None)
                    continue
                if iid in self._pending_mtp:
                    if self._should_fire(f"mtp:{iid}"):
                        logger.warning("PHONE MTP connected: %s", info["device_name"])
                        self._handle_event("INSERTED", info)
                    self._pending_mtp.pop(iid, None)
                    self._known_mtp[iid] = info
                else:
                    self._pending_mtp[iid] = info

            for iid, info in list(self._known_mtp.items()):
                if iid not in current:
                    if self._should_fire(f"mtp:{iid}"):
                        self._handle_event("REMOVED", info)
                    self._known_mtp.pop(iid, None)

            for iid in list(self._pending_mtp.keys()):
                if iid not in current:
                    self._pending_mtp.pop(iid, None)

            self._persist_state()
        except Exception as e:
            logger.debug("MTP check: %s", e)

    def _check_adb_phones(self):
        try:
            r = subprocess.run(
                ["adb", "devices"],
                capture_output=True, text=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            current = {}
            for line in r.stdout.strip().split("\n")[1:]:
                if "\tdevice" not in line:
                    continue
                serial = line.split("\t")[0].strip()
                phone_info = get_adb_device_info(serial)
                model = phone_info["phone_model"]
                mfr   = phone_info["phone_manufacturer"]
                name  = f"{mfr} {model}".strip() if mfr else model
                current[serial] = {
                    "device_name":    name or f"Android ({serial})",
                    "vendor_id":      None,
                    "product_id":     None,
                    "serial_number":  serial,
                    "mount_path":     None,
                    "device_class":   "adb",
                    "is_adb":         True,
                    "device_hostname": phone_info["phone_hostname"],
                    "device_ip":       phone_info["phone_ip"],
                    "device_user":     phone_info["phone_user"],
                    "android_version": phone_info["android_version"],
                }

            for serial, info in current.items():
                if serial not in self._known_adb:
                    if self._should_fire(f"adb:{serial}"):
                        logger.warning("ADB PHONE: %s | IP: %s | Host: %s",
                                       info["device_name"],
                                       info["device_ip"],
                                       info["device_hostname"])
                        self._handle_event("INSERTED", info)
            for serial, info in list(self._known_adb.items()):
                if serial not in current:
                    if self._should_fire(f"adb:{serial}"):
                        self._handle_event("REMOVED", info)
            self._known_adb = current
            self._persist_state()
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.debug("ADB check: %s", e)

    def _check_all_usb(self):
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
                 "Get-PnpDevice | Where-Object {"
                 "$_.InstanceId -like 'USB*' -and $_.Status -eq 'OK'} | "
                 "Select-Object FriendlyName,InstanceId,Class | ConvertTo-Json"],
                capture_output=True, text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if not r.stdout.strip():
                return
            import json as _json
            try:
                devices = _json.loads(r.stdout)
            except Exception:
                return
            if isinstance(devices, dict):
                devices = [devices]

            current = {}
            # Skip classes handled by other checkers (storage/mtp already
            # covered above), AND skip classes that are just fixed internal
            # PC hardware — never security-relevant, never logged/alerted.
            skip_classes = {
                "diskdrive", "volume", "wpd", "cdrom", "media",
                "usb",          # generic hub/controller/composite entries
                "bluetooth",    # internal Bluetooth radio
                "net",          # internal network adapters
                "hidclass",     # keyboard/mouse/internal HID
                "image",        # internal/integrated camera
                "mediadevices", # internal audio devices
            }
            # Build a set of device names already tracked by the storage/MTP
            # checkers this cycle, so the same physical drive/phone never
            # gets double-alerted under a second detection path here.
            already_handled_names = set()
            for info in self._known_storage.values():
                already_handled_names.add((info.get("device_name") or "").lower())
            for info in self._known_mtp.values():
                already_handled_names.add((info.get("device_name") or "").lower())

            for d in devices:
                iid  = d.get("InstanceId","") or ""
                name = d.get("FriendlyName","Unknown USB") or "Unknown USB"
                cls  = (d.get("Class","") or "").lower()
                if cls in skip_classes:
                    continue
                # USBSTOR is Windows' dedicated namespace for mass-storage
                # devices — always already handled by _check_storage.
                if iid.upper().startswith("USBSTOR"):
                    continue
                # Also skip by name match, in case a device surfaces under
                # a different instance ID / class than the storage checker saw.
                if name.lower() in already_handled_names:
                    continue
                current[iid] = {
                    "device_name":    name,
                    "vendor_id":      None,
                    "product_id":     None,
                    "serial_number":  f"USB-{iid[-12:]}",
                    "mount_path":     None,
                    "device_class":   cls,
                    "device_hostname": name.replace(" ", "-"),
                    "device_ip":       "N/A (USB device)",
                    "device_user":     "usb_device",
                }

            for iid, info in current.items():
                if iid in self._known_all_usb:
                    self._pending_all_usb.pop(iid, None)
                    continue
                if iid in self._pending_all_usb:
                    if self._should_fire(f"usb:{iid}"):
                        logger.info("USB device: %s [%s]",
                                    info["device_name"], info["device_class"])
                        self._handle_event("INSERTED", info)
                    self._pending_all_usb.pop(iid, None)
                    self._known_all_usb[iid] = info
                else:
                    self._pending_all_usb[iid] = info

            for iid, info in list(self._known_all_usb.items()):
                if iid not in current:
                    if self._should_fire(f"usb:{iid}"):
                        self._handle_event("REMOVED", info)
                    self._known_all_usb.pop(iid, None)

            for iid in list(self._pending_all_usb.keys()):
                if iid not in current:
                    self._pending_all_usb.pop(iid, None)

            self._persist_state()
        except Exception as e:
            logger.debug("All-USB check: %s", e)


# ── Linux monitor ─────────────────────────────────────────────────────

class LinuxUSBMonitor(USBMonitor):
    def __init__(self, db, on_event=None):
        super().__init__(db, on_event)
        self._observer = None
        self._last_alert_time: Dict[str, float] = {}
        self._alert_cooldown_seconds = 5

    def _should_fire(self, key: str) -> bool:
        now = time.time()
        last = self._last_alert_time.get(key, 0)
        if now - last < self._alert_cooldown_seconds:
            return False
        self._last_alert_time[key] = now
        return True

    def start(self):
        try:
            import pyudev
        except ImportError:
            logger.error("pyudev not installed")
            raise
        ctx = pyudev.Context()
        mon = pyudev.Monitor.from_netlink(ctx)
        mon.filter_by(subsystem="usb")
        self._observer = pyudev.MonitorObserver(
            mon, callback=self._cb, name="usb-observer"
        )
        self._observer.start()
        self._running = True
        logger.info("LinuxUSBMonitor started")

    def stop(self):
        if self._observer:
            self._observer.stop()
        self._running = False

    def _cb(self, action, device):
        try:
            name   = device.get("ID_MODEL", "Unknown USB")
            vendor = device.get("ID_VENDOR_ID","")
            prod   = device.get("ID_MODEL_ID","")
            serial = device.get("ID_SERIAL_SHORT", device.get("ID_SERIAL","UNKNOWN"))
            mount  = self._mount(device)
            info   = {
                "device_name": name, "vendor_id": vendor,
                "product_id": prod, "serial_number": serial,
                "mount_path": mount, "device_class": device.get("DEVTYPE",""),
                "device_hostname": name.replace(" ","-"),
                "device_ip": "N/A", "device_user": "usb_device",
            }
            key = f"linux:{serial}"
            if action == "add":
                if self._should_fire(key):
                    self._handle_event("INSERTED", info)
            elif action == "remove":
                if self._should_fire(key):
                    self._handle_event("REMOVED", info)
        except Exception:
            logger.exception("udev error")

    @staticmethod
    def _mount(device):
        try:
            node = device.device_node
            if not node:
                return None
            with open("/proc/mounts") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == node:
                        return parts[1]
        except Exception:
            pass
        return None


# ── Factory ───────────────────────────────────────────────────────────

def create_usb_monitor(db: DatabaseManager,
                       on_event=None) -> USBMonitor:
    if platform.system().lower() == "linux":
        return LinuxUSBMonitor(db, on_event)
    return WindowsUSBMonitor(db, on_event)