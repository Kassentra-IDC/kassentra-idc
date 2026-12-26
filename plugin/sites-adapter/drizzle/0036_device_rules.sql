-- C325: the owner's limits for one machine: read-only, forbidden kinds of commands, allowed folders.
CREATE TABLE IF NOT EXISTS idc_device_rules (
 owner TEXT NOT NULL, device TEXT NOT NULL,
 readonly INTEGER NOT NULL DEFAULT 0 CHECK(readonly IN (0,1)),
 deny TEXT NOT NULL DEFAULT '[]', folders TEXT NOT NULL DEFAULT '[]',
 updated INTEGER NOT NULL,
 PRIMARY KEY(owner,device)
);
--> statement-breakpoint
-- C325: the read-only access ('workspace-read') may last up to 30 days; every other scope stays within 12 hours.
DROP TRIGGER stage1b_linux_command_consume;
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v3;
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v2;
--> statement-breakpoint
CREATE TABLE stage1b_linux_grant_epochs_next (
 device TEXT NOT NULL, owner TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation>=1),
 granted INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>granted AND (expires-granted<=43200000 OR (scope='workspace-read' AND expires-granted<=2592000000))),
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 scope TEXT NOT NULL DEFAULT 'system-info' CHECK(scope IN ('system-info','diagnostics','workspace-list','workspace-read','terminal-status','terminal-command','terminal-session','terminal-session-android')),
 command_hash TEXT, command_job_id TEXT, extended_until INTEGER, extension_request TEXT,
 CHECK((scope='terminal-command' AND command_hash IS NOT NULL AND length(command_hash)=64 AND command_hash NOT GLOB '*[^0-9a-f]*') OR (scope<>'terminal-command' AND command_hash IS NULL AND command_job_id IS NULL)),
 PRIMARY KEY(device,generation,expires)
);
--> statement-breakpoint
INSERT INTO stage1b_linux_grant_epochs_next(device,owner,generation,granted,expires,revoked,scope,command_hash,command_job_id,extended_until,extension_request)
SELECT device,owner,generation,granted,expires,revoked,scope,command_hash,command_job_id,extended_until,extension_request FROM stage1b_linux_grant_epochs;
--> statement-breakpoint
DROP TABLE stage1b_linux_grant_epochs;
--> statement-breakpoint
ALTER TABLE stage1b_linux_grant_epochs_next RENAME TO stage1b_linux_grant_epochs;
--> statement-breakpoint
CREATE TRIGGER idc_block_overlap BEFORE INSERT ON stage1b_linux_grant_epochs
WHEN EXISTS(SELECT 1 FROM stage1b_linux_grant_epochs WHERE device=NEW.device AND generation=NEW.generation
 AND revoked=0 AND extended_until>NEW.granted)
BEGIN SELECT RAISE(IGNORE); END;
--> statement-breakpoint
CREATE TRIGGER idc_extension_journal AFTER UPDATE OF extended_until ON stage1b_linux_grant_epochs
BEGIN
 INSERT INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary,state)
 VALUES(lower(hex(randomblob(16))),NEW.owner,NEW.device,NEW.expires,
 CAST(strftime('%s','now') AS INTEGER)*1000,'owner_extend','{extended_until} '||datetime(NEW.extended_until/1000,'unixepoch')||' UTC','done');
 UPDATE idc_extensions SET state='approved' WHERE device=NEW.device AND generation=NEW.generation
 AND epoch=NEW.expires AND state='pending' AND id=NEW.extension_request;
END;
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v2 AS
SELECT a.device,a.owner,a.generation,a.digest,g.expires
FROM stage1b_active_devices a JOIN stage1b_linux_grant_epochs g
 ON g.device=a.device AND g.owner=a.owner AND g.generation=a.generation
WHERE g.revoked=0 AND coalesce(g.extended_until,g.expires) >
 CAST(strftime('%s','now') AS INTEGER)*1000 + CAST(substr(strftime('%f','now'),4,3) AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM stage1b_linux_grant_epochs n
 WHERE n.device=g.device AND n.generation=g.generation AND (n.granted>g.granted OR (n.granted=g.granted AND n.expires>g.expires)));
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v3 AS
SELECT a.device,a.owner,a.generation,a.digest,a.expires,coalesce(g.extended_until,g.expires) AS deadline,g.scope,g.command_hash,g.command_job_id
FROM stage1b_linux_authorized_devices_v2 a JOIN stage1b_linux_grant_epochs g
 ON a.device=g.device AND a.owner=g.owner AND a.generation=g.generation AND a.expires=g.expires;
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
