-- D1 schema of the standalone reports worker. Apply with: wrangler d1 execute <DB_NAME> --file=schema.sql
-- No link to the main Kassentra IDC server. Only hashes of the author key and IP addresses are stored.

CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    signature_hash TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    exception TEXT NOT NULL,
    frames_json TEXT NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL,
    app_version TEXT NOT NULL,
    build INTEGER NOT NULL,
    model TEXT NOT NULL,
    android TEXT NOT NULL,
    lang TEXT NOT NULL,
    screen TEXT NOT NULL,
    causes_json TEXT NOT NULL,
    frames_json TEXT NOT NULL,
    count INTEGER NOT NULL,
    first_time INTEGER NOT NULL,
    last_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_group ON reports(group_id);
CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL,
    text TEXT NOT NULL,
    contact TEXT NOT NULL,
    app_version TEXT NOT NULL,
    build INTEGER NOT NULL,
    model TEXT NOT NULL,
    android TEXT NOT NULL,
    lang TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_group ON messages(group_id);
CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at);

-- IP addresses are stored only as an HMAC with a daily salt; rows expire within a day.
CREATE TABLE IF NOT EXISTS ip_rate (
    ip_hash TEXT NOT NULL,
    day TEXT NOT NULL,
    count INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (ip_hash, day)
);
CREATE INDEX IF NOT EXISTS idx_ip_rate_expires ON ip_rate(expires_at);

CREATE TABLE IF NOT EXISTS daily_total (
    day TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

-- Failed author key attempts are limited per IP and globally.
CREATE TABLE IF NOT EXISTS auth_fail (
    key TEXT PRIMARY KEY,
    fails INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
