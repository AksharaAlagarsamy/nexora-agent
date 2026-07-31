-- =============================================================================
-- Nexora DLP — Phase 2 Schema Extension
-- Adds behavioral_features, user_profiles, and ml_scores tables.
-- Append this to database/schema.sql OR run it once directly:
--     python -c "
--     import sqlite3
--     conn = sqlite3.connect('database/usb_dlp.db')
--     conn.executescript(open('database/schema_phase2.sql').read())
--     conn.close(); print('Phase 2 schema applied.')
--     "
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Table: behavioral_features
-- Stores extracted behavioral features for every scanned file event.
-- One row per file event. Used as ML training + inference input.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS behavioral_features (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    file_event_id           INTEGER,
    risk_log_id             INTEGER,
    os_user                 TEXT    NOT NULL,
    hour_of_day             INTEGER NOT NULL,   -- 0-23
    day_of_week             INTEGER NOT NULL,   -- 0=Mon ... 6=Sun
    is_weekend              INTEGER NOT NULL DEFAULT 0,  -- 0/1
    is_after_hours          INTEGER NOT NULL DEFAULT 0,  -- 0/1
    file_size_bytes         INTEGER NOT NULL DEFAULT 0,
    file_size_kb            REAL    NOT NULL DEFAULT 0,
    extension               TEXT    DEFAULT '',
    rule_risk_score         INTEGER NOT NULL DEFAULT 0,
    files_last_60s          INTEGER NOT NULL DEFAULT 0,  -- burst count
    files_last_300s         INTEGER NOT NULL DEFAULT 0,  -- 5-min count
    session_file_count      INTEGER NOT NULL DEFAULT 0,
    is_sensitive            INTEGER NOT NULL DEFAULT 0,  -- 0/1
    decision                TEXT    DEFAULT 'ALLOW',
    timestamp               TEXT    NOT NULL,
    FOREIGN KEY (file_event_id) REFERENCES file_events (id) ON DELETE SET NULL,
    FOREIGN KEY (risk_log_id)   REFERENCES risk_logs (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_bf_os_user   ON behavioral_features (os_user);
CREATE INDEX IF NOT EXISTS idx_bf_timestamp ON behavioral_features (timestamp);
CREATE INDEX IF NOT EXISTS idx_bf_user_ts   ON behavioral_features (os_user, timestamp);

-- -----------------------------------------------------------------------------
-- Table: user_profiles
-- Stores per-user behavioral baseline (rolling 30-day window).
-- Updated by user_profiler.py every time new features are collected.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_profiles (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    os_user                 TEXT    NOT NULL UNIQUE,
    sample_count            INTEGER NOT NULL DEFAULT 0,
    mean_hour               REAL    DEFAULT 12.0,
    std_hour                REAL    DEFAULT 3.0,
    mean_file_size_kb       REAL    DEFAULT 100.0,
    std_file_size_kb        REAL    DEFAULT 50.0,
    mean_files_per_min      REAL    DEFAULT 1.0,
    std_files_per_min       REAL    DEFAULT 0.5,
    mean_risk_score         REAL    DEFAULT 10.0,
    std_risk_score          REAL    DEFAULT 5.0,
    typical_extensions      TEXT    DEFAULT '[]',   -- JSON array
    after_hours_rate        REAL    DEFAULT 0.0,    -- 0.0 to 1.0
    weekend_rate            REAL    DEFAULT 0.0,
    last_updated            TEXT    NOT NULL,
    created_at              TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_up_os_user ON user_profiles (os_user);

-- -----------------------------------------------------------------------------
-- Table: ml_scores
-- Stores ML anomaly scores for every analyzed file event.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ml_scores (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    file_event_id           INTEGER,
    behavioral_feature_id   INTEGER,
    os_user                 TEXT    NOT NULL,
    isolation_forest_score  REAL    DEFAULT 0.0,   -- 0.0 (normal) to 1.0 (anomaly)
    zscore_deviation        REAL    DEFAULT 0.0,   -- standard deviations from baseline
    combined_anomaly_score  REAL    DEFAULT 0.0,   -- 0.0 to 1.0
    rule_risk_score         INTEGER DEFAULT 0,
    dynamic_risk_score      INTEGER DEFAULT 0,     -- final Phase 2 score 0-100
    dynamic_decision        TEXT    DEFAULT 'ALLOW',
    explanation             TEXT    DEFAULT '',
    timestamp               TEXT    NOT NULL,
    FOREIGN KEY (file_event_id) REFERENCES file_events (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ml_os_user   ON ml_scores (os_user);
CREATE INDEX IF NOT EXISTS idx_ml_timestamp ON ml_scores (timestamp);
