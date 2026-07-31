"""config/settings.py — Agent configuration."""
from __future__ import annotations
import os, platform
from dataclasses import dataclass, field
from pathlib import Path
from typing import List
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
_ENV = PROJECT_ROOT / ".env"
if _ENV.exists():
    load_dotenv(dotenv_path=_ENV)
else:
    load_dotenv()

def _bool(name, default):
    r = os.getenv(name)
    return default if r is None else r.strip().lower() in {"1","true","yes","on"}

def _int(name, default):
    r = os.getenv(name)
    try: return int(r) if r else default
    except: return default

def _list(name, default):
    r = os.getenv(name)
    return default if not r else [i.strip().lower() for i in r.split(",") if i.strip()]

def _ilist(name, default):
    r = os.getenv(name,"")
    try: return [int(d.strip()) for d in r.split(",") if d.strip().isdigit()]
    except: return default

def _resolve(raw):
    p = Path(raw)
    return str(p if p.is_absolute() else PROJECT_ROOT / p)

@dataclass(frozen=True)
class Settings:
    app_env:     str  = field(default_factory=lambda: os.getenv("APP_ENV","development"))
    app_name:    str  = field(default_factory=lambda: os.getenv("APP_NAME","Nexora DLP Agent"))
    app_version: str  = field(default_factory=lambda: os.getenv("APP_VERSION","1.0.0"))

    db_path:             str  = field(default_factory=lambda: _resolve(os.getenv("DB_PATH","database/usb_dlp.db")))
    db_timeout_seconds:  int  = field(default_factory=lambda: _int("DB_TIMEOUT_SECONDS",30))

    poll_interval_seconds: int  = field(default_factory=lambda: _int("POLL_INTERVAL_SECONDS",2))
    linux_media_root:      str  = field(default_factory=lambda: os.getenv("LINUX_MEDIA_ROOT","/media"))

    scan_extensions:       List[str] = field(default_factory=lambda: _list("SCAN_EXTENSIONS",["txt","csv","log","json","xml"]))
    max_scan_size_mb:      int  = field(default_factory=lambda: _int("MAX_SCAN_SIZE_MB",50))
    file_read_chunk_size:  int  = field(default_factory=lambda: _int("FILE_READ_CHUNK_SIZE",65536))

    risk_low_max:    int = field(default_factory=lambda: _int("RISK_LOW_MAX",30))
    risk_medium_max: int = field(default_factory=lambda: _int("RISK_MEDIUM_MAX",60))
    policy_block_threshold: int = field(default_factory=lambda: _int("POLICY_BLOCK_THRESHOLD",60))

    log_level:        str = field(default_factory=lambda: os.getenv("LOG_LEVEL","INFO"))
    log_dir:          str = field(default_factory=lambda: _resolve(os.getenv("LOG_DIR","logs")))
    log_file:         str = field(default_factory=lambda: os.getenv("LOG_FILE","usb_dlp_agent.log"))
    log_max_bytes:    int = field(default_factory=lambda: _int("LOG_MAX_BYTES",5*1024*1024))
    log_backup_count: int = field(default_factory=lambda: _int("LOG_BACKUP_COUNT",5))

    office_hours_start: int       = field(default_factory=lambda: _int("OFFICE_HOURS_START",9))
    office_hours_end:   int       = field(default_factory=lambda: _int("OFFICE_HOURS_END",18))
    office_days:        List[int] = field(default_factory=lambda: _ilist("OFFICE_DAYS",[0,1,2,3,4]))

    nexora_server_url:    str = field(default_factory=lambda: os.getenv("NEXORA_SERVER_URL",""))
    nexora_server_secret: str = field(default_factory=lambda: os.getenv("NEXORA_SERVER_SECRET","nexora-dlp-secret"))

    @property
    def max_scan_size_bytes(self): return self.max_scan_size_mb * 1024 * 1024
    @property
    def is_windows(self): return platform.system().lower()=="windows"
    @property
    def is_linux(self):   return platform.system().lower()=="linux"

    def ensure_directories(self):
        Path(self.log_dir).mkdir(parents=True, exist_ok=True)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

settings = Settings()
settings.ensure_directories()
