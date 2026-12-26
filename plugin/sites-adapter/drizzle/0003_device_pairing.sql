-- Device pairing is a separate candidate; no secrets or owner seed data.
CREATE TABLE stage1b_device_pairing (
  device TEXT PRIMARY KEY,
  credential_digest TEXT NOT NULL UNIQUE,
  code_digest TEXT NOT NULL UNIQUE,
  expires INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX stage1b_device_pairing_expiry ON stage1b_device_pairing(expires);
