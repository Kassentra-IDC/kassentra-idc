-- Optional phone (ADB) permission inside an owner-signed shift; preserve all grants and jobs.
DROP TRIGGER stage1b_linux_command_consume;
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v3;
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v2;
--> statement-breakpoint
CREATE TABLE stage1b_linux_grant_epochs_next (
 device TEXT NOT NULL, owner TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation>=1),
 granted INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>granted AND expires-granted<=43200000),
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 scope TEXT NOT NULL DEFAULT 'system-info' CHECK(scope IN ('system-info','diagnostics','workspace-list','workspace-read','terminal-status','terminal-command','terminal-session','terminal-session-android')),
 command_hash TEXT, command_job_id TEXT,
 CHECK((scope='terminal-command' AND command_hash IS NOT NULL AND length(command_hash)=64 AND command_hash NOT GLOB '*[^0-9a-f]*') OR (scope<>'terminal-command' AND command_hash IS NULL AND command_job_id IS NULL)),
 PRIMARY KEY(device,generation,expires)
);
--> statement-breakpoint
INSERT INTO stage1b_linux_grant_epochs_next(device,owner,generation,granted,expires,revoked,scope,command_hash,command_job_id)
SELECT device,owner,generation,granted,expires,revoked,scope,command_hash,command_job_id FROM stage1b_linux_grant_epochs;
--> statement-breakpoint
DROP TABLE stage1b_linux_grant_epochs;
--> statement-breakpoint
ALTER TABLE stage1b_linux_grant_epochs_next RENAME TO stage1b_linux_grant_epochs;
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v2 AS
SELECT a.device,a.owner,a.generation,a.digest,g.expires
FROM stage1b_active_devices a JOIN stage1b_linux_grant_epochs g
 ON g.device=a.device AND g.owner=a.owner AND g.generation=a.generation
WHERE g.revoked=0 AND g.expires >
 CAST(strftime('%s','now') AS INTEGER)*1000 + CAST(substr(strftime('%f','now'),4,3) AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM stage1b_linux_grant_epochs n
 WHERE n.device=g.device AND n.generation=g.generation AND n.expires>g.expires);
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v3 AS
SELECT a.device,a.owner,a.generation,a.digest,a.expires,g.scope,g.command_hash,g.command_job_id
FROM stage1b_linux_authorized_devices_v2 a JOIN stage1b_linux_grant_epochs g
 ON a.device=g.device AND a.owner=g.owner AND a.generation=g.generation AND a.expires=g.expires;
--> statement-breakpoint
CREATE TABLE stage1b_linux_jobs_next (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
 idem TEXT NOT NULL, op TEXT CHECK(op IN ('rdc_system_info','rdc_list_processes','rdc_list_dir','rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair')),
 created INTEGER NOT NULL, expires INTEGER NOT NULL, purge INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','leased','started','done','cancelled','expired','unknown')),
 lease TEXT, lease_until INTEGER, outcome TEXT, grant_until INTEGER, request_args TEXT,
 UNIQUE(owner,idem), CHECK(op IS NOT NULL OR state='cancelled'),
 CHECK((op IN ('rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair') AND request_args IS NOT NULL) OR ((op IS NULL OR op NOT IN ('rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair')) AND request_args IS NULL))
);
--> statement-breakpoint
INSERT INTO stage1b_linux_jobs_next(id,owner,device,generation,idem,op,created,expires,purge,state,lease,lease_until,outcome,grant_until,request_args)
SELECT id,owner,device,generation,idem,op,created,expires,purge,state,lease,lease_until,outcome,grant_until,request_args FROM stage1b_linux_jobs;
--> statement-breakpoint
DROP TABLE stage1b_linux_jobs;
--> statement-breakpoint
ALTER TABLE stage1b_linux_jobs_next RENAME TO stage1b_linux_jobs;
--> statement-breakpoint
CREATE INDEX stage1b_linux_claim ON stage1b_linux_jobs(device,generation,state,created,id);
--> statement-breakpoint
CREATE INDEX stage1b_linux_purge ON stage1b_linux_jobs(purge);
--> statement-breakpoint
CREATE TRIGGER stage1b_linux_command_consume
AFTER INSERT ON stage1b_linux_jobs
WHEN NEW.op='rdc_run' AND EXISTS(
 SELECT 1 FROM stage1b_linux_grant_epochs g WHERE g.device=NEW.device AND g.owner=NEW.owner AND g.generation=NEW.generation AND g.expires=NEW.grant_until AND g.scope='terminal-command'
)
BEGIN
 UPDATE stage1b_linux_grant_epochs SET command_job_id=NEW.id
 WHERE device=NEW.device AND owner=NEW.owner AND generation=NEW.generation AND expires=NEW.grant_until AND scope='terminal-command' AND revoked=0 AND command_job_id IS NULL;
 SELECT CASE WHEN changes()<>1 THEN RAISE(ABORT,'terminal approval already spent') END;
END;
