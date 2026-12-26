-- C125: the current shift is the newest CREATED active epoch, not the one with the latest deadline,
-- so a shorter shift can follow a revoked longer one. Tables, history and the one-use trigger unchanged.
DROP VIEW stage1b_linux_authorized_devices_v3;
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v2;
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v2 AS
SELECT a.device,a.owner,a.generation,a.digest,g.expires
FROM stage1b_active_devices a JOIN stage1b_linux_grant_epochs g
 ON g.device=a.device AND g.owner=a.owner AND g.generation=a.generation
WHERE g.revoked=0 AND g.expires >
 CAST(strftime('%s','now') AS INTEGER)*1000 + CAST(substr(strftime('%f','now'),4,3) AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM stage1b_linux_grant_epochs n
 WHERE n.device=g.device AND n.generation=g.generation AND (n.granted>g.granted OR (n.granted=g.granted AND n.expires>g.expires)));
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v3 AS
SELECT a.device,a.owner,a.generation,a.digest,a.expires,g.scope,g.command_hash,g.command_job_id
FROM stage1b_linux_authorized_devices_v2 a JOIN stage1b_linux_grant_epochs g
 ON a.device=g.device AND a.owner=g.owner AND a.generation=g.generation AND a.expires=g.expires;
