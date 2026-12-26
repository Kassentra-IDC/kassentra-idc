-- Independent candidate; existing C35 queue and credentials are untouched.
CREATE TABLE stage1b_device_credentials (
  device TEXT NOT NULL, owner TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK(generation>=1),
  digest TEXT NOT NULL UNIQUE,
  revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
  PRIMARY KEY(device,generation)
);
--> statement-breakpoint
CREATE VIEW stage1b_active_devices AS
SELECT d.device,d.owner,d.generation,d.digest FROM stage1b_device_credentials d
WHERE d.revoked=0 AND NOT EXISTS (
  SELECT 1 FROM stage1b_device_credentials n WHERE n.device=d.device AND n.generation>d.generation
);
--> statement-breakpoint
CREATE TABLE stage1b_device_jobs (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
 idem TEXT NOT NULL, op TEXT CHECK(op IN ('rdc_list_devices','rdc_read_test_marker')),
 created INTEGER NOT NULL, expires INTEGER NOT NULL, purge INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','leased','started','done','cancelled','expired','unknown')),
 lease TEXT, lease_until INTEGER, outcome TEXT,
 UNIQUE(owner,idem), CHECK(op IS NOT NULL OR state='cancelled')
);
--> statement-breakpoint
CREATE INDEX stage1b_device_claim ON stage1b_device_jobs(device,generation,state,created,id);
--> statement-breakpoint
CREATE INDEX stage1b_device_purge ON stage1b_device_jobs(purge);
