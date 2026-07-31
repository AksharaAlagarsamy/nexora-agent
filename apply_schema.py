"""Run once to apply Phase 2 database schema."""
import sqlite3
from pathlib import Path

DB_PATH     = "database/usb_dlp.db"
SCHEMA_FILE = "database/schema_phase2.sql"

Path("database").mkdir(exist_ok=True)
conn = sqlite3.connect(DB_PATH)
conn.executescript(Path(SCHEMA_FILE).read_text(encoding="utf-8"))
conn.close()
print("Schema applied. Tables: behavioral_features, user_profiles, ml_scores")
