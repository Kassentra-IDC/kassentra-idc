-- expires remains the immutable epoch key for jobs, leases and revocation.
ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN extended_until INTEGER;
--> statement-breakpoint
ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN extension_request TEXT;
--> statement-breakpoint
CREATE TABLE idc_extensions (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
 epoch INTEGER NOT NULL, client TEXT NOT NULL, minutes INTEGER NOT NULL CHECK(minutes BETWEEN 5 AND 240),
 reason TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
 state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','approved','denied'))
);
--> statement-breakpoint
CREATE INDEX idc_extension_rate ON idc_extensions(device,generation,epoch,created);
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
 CAST(strftime('%s','now') AS INTEGER)*1000,'owner_extend','Смена продлена до '||datetime(NEW.extended_until/1000,'unixepoch')||' UTC','done');
 UPDATE idc_extensions SET state='approved' WHERE device=NEW.device AND generation=NEW.generation
 AND epoch=NEW.expires AND state='pending' AND id=NEW.extension_request;
END;
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v3;
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v2;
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
