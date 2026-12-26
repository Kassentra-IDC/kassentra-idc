-- Parallel schema: preserve C26's pilot_jobs table for rollback.
CREATE TABLE stage1b_jobs (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  idem TEXT NOT NULL,
  op TEXT CHECK(op IN ('rdc_list_devices','rdc_read_test_marker')),
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  purge INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','leased','started','done','cancelled','expired','unknown')),
  lease TEXT,
  lease_authority TEXT,
  lease_until INTEGER,
  outcome TEXT,
  UNIQUE(owner, idem),
  CHECK(op IS NOT NULL OR state='cancelled')
);
--> statement-breakpoint
CREATE INDEX stage1b_claim ON stage1b_jobs(state, created, id);
--> statement-breakpoint
CREATE INDEX stage1b_purge ON stage1b_jobs(purge);
