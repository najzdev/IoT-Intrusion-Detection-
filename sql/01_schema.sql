-- Serving layer for Grafana (fed by Spark) + Airflow metadata database.
CREATE DATABASE airflow;

-- ---------------------------------------------------------------- alerts
CREATE TABLE IF NOT EXISTS security_alerts (
    event_id        TEXT PRIMARY KEY,
    event_ts        TIMESTAMPTZ NOT NULL,
    src_ip          TEXT,
    src_port        INTEGER,
    dst_ip          TEXT,
    dst_port        INTEGER,
    device_id       TEXT,
    device_type     TEXT,
    proto           TEXT,
    service         TEXT,
    conn_state      TEXT,
    predicted_class TEXT NOT NULL,
    confidence      DOUBLE PRECISION,
    true_class      TEXT,
    label_raw       TEXT,
    model_version   TEXT,
    total_bytes     DOUBLE PRECISION,
    inserted_at     TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS security_alerts_ts_idx ON security_alerts (event_ts DESC);
CREATE INDEX IF NOT EXISTS security_alerts_device_idx ON security_alerts (device_id, event_ts DESC);

-- ------------------------------------------------------------------ gold
CREATE TABLE IF NOT EXISTS gold_attacks_by_type (
    window_start     TIMESTAMPTZ NOT NULL,
    attack_type      TEXT NOT NULL,          -- includes 'Normal' to show total traffic
    event_count      BIGINT NOT NULL,
    total_bytes      BIGINT,
    avg_confidence   DOUBLE PRECISION,
    correct_count    BIGINT,                 -- prediction == ground truth (live accuracy)
    devices_targeted BIGINT,
    unique_sources   BIGINT,
    PRIMARY KEY (window_start, attack_type)
);

CREATE TABLE IF NOT EXISTS gold_attacks_by_device (
    window_start   TIMESTAMPTZ NOT NULL,
    device_id      TEXT NOT NULL,
    device_type    TEXT,
    attack_type    TEXT NOT NULL,
    event_count    BIGINT NOT NULL,
    total_bytes    BIGINT,
    max_confidence DOUBLE PRECISION,
    unique_sources BIGINT,
    last_seen      TIMESTAMPTZ,
    PRIMARY KEY (window_start, device_id, attack_type)
);
CREATE INDEX IF NOT EXISTS gold_device_ws_idx ON gold_attacks_by_device (window_start DESC);

-- -------------------------------------------------------------- pipeline
CREATE TABLE IF NOT EXISTS pipeline_metrics (
    batch_id      BIGINT PRIMARY KEY,
    processed_at  TIMESTAMPTZ NOT NULL,
    events        BIGINT,
    attacks       BIGINT,
    ingest_lag_s  DOUBLE PRECISION,
    batch_seconds DOUBLE PRECISION,
    model_version TEXT
);

CREATE TABLE IF NOT EXISTS model_registry (
    version            TEXT PRIMARY KEY,
    trained_at         TIMESTAMPTZ NOT NULL,
    source             TEXT,
    train_rows         BIGINT,
    test_rows          BIGINT,
    accuracy           DOUBLE PRECISION,
    f1                 DOUBLE PRECISION,
    weighted_precision DOUBLE PRECISION,
    weighted_recall    DOUBLE PRECISION,
    per_class          JSONB,
    confusion          JSONB,
    feature_importance JSONB,
    champion_version   TEXT,
    champion_f1        DOUBLE PRECISION,
    promoted           BOOLEAN,
    is_current         BOOLEAN DEFAULT FALSE
);

-- --------------------------------------------------------------- reports
CREATE TABLE IF NOT EXISTS security_reports (
    report_id         TEXT PRIMARY KEY,
    generated_at      TIMESTAMPTZ NOT NULL,
    period_start      TIMESTAMPTZ,
    period_end        TIMESTAMPTZ,
    total_events      BIGINT,
    attack_events     BIGINT,
    attack_ratio      DOUBLE PRECISION,
    devices_attacked  BIGINT,
    top_attack_type   TEXT,
    top_target_device TEXT,
    live_accuracy     DOUBLE PRECISION,
    incremental_rows  BIGINT,
    report_path       TEXT,
    summary           JSONB
);

CREATE TABLE IF NOT EXISTS traffic_stats (
    report_id TEXT REFERENCES security_reports (report_id) ON DELETE CASCADE,
    dimension TEXT,
    dim_value TEXT,
    metric    TEXT,
    value     DOUBLE PRECISION,
    PRIMARY KEY (report_id, dimension, dim_value, metric)
);
