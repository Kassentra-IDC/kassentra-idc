-- Old grants retain system-info scope; process diagnostics require a new explicit epoch.
ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN scope TEXT NOT NULL DEFAULT 'system-info' CHECK(scope IN ('system-info','diagnostics'));
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v3 AS
SELECT a.device,a.owner,a.generation,a.digest,a.expires,g.scope
FROM stage1b_linux_authorized_devices_v2 a JOIN stage1b_linux_grant_epochs g
 ON a.device=g.device AND a.owner=g.owner AND a.generation=g.generation AND a.expires=g.expires;
--> statement-breakpoint
CREATE TABLE stage1b_linux_jobs_next (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
 idem TEXT NOT NULL, op TEXT CHECK(op IN ('rdc_system_info','rdc_list_processes')),
 created INTEGER NOT NULL, expires INTEGER NOT NULL, purge INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','leased','started','done','cancelled','expired','unknown')),
 lease TEXT, lease_until INTEGER, outcome TEXT, grant_until INTEGER,
 UNIQUE(owner,idem), CHECK(op IS NOT NULL OR state='cancelled')
);
--> statement-breakpoint
INSERT INTO stage1b_linux_jobs_next(id,owner,device,generation,idem,op,created,expires,purge,state,lease,lease_until,outcome,grant_until)
SELECT id,owner,device,generation,idem,op,created,expires,purge,state,lease,lease_until,outcome,grant_until FROM stage1b_linux_jobs;
--> statement-breakpoint
DROP TABLE stage1b_linux_jobs;
--> statement-breakpoint
ALTER TABLE stage1b_linux_jobs_next RENAME TO stage1b_linux_jobs;
--> statement-breakpoint
CREATE INDEX stage1b_linux_claim ON stage1b_linux_jobs(device,generation,state,created,id);
--> statement-breakpoint
CREATE INDEX stage1b_linux_purge ON stage1b_linux_jobs(purge);
