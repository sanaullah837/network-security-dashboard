-- Network Security Monitoring Dashboard: database schema (PostgreSQL)

CREATE TABLE uploads (
    id          SERIAL PRIMARY KEY,
    filename    TEXT NOT NULL,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE log_entries (
    id               SERIAL PRIMARY KEY,
    upload_id        INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    log_time         TIMESTAMP NOT NULL,
    source_ip        INET NOT NULL,
    destination_ip   INET,
    destination_port INTEGER
        CHECK (destination_port >= 0 AND destination_port <= 65535),
    event_type       TEXT NOT NULL,
    status           TEXT NOT NULL,
    username         TEXT
);

CREATE TABLE alerts (
    id             SERIAL PRIMARY KEY,
    upload_id      INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    alert_type     TEXT NOT NULL,
    source_ip      INET NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High')),
    description    TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    ai_explanation TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);