-- C337 (audit): failed owner-key attempts, for a limit on sign-in and OAuth consent.
CREATE TABLE IF NOT EXISTS idc_login_fail (
 source TEXT NOT NULL,
 at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idc_login_fail_source ON idc_login_fail(source, at);
