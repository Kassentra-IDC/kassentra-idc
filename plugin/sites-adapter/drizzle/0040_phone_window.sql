-- C413: the owner may add the phone (ADB) to an access that is already open, or take it away, for a time of its own.
-- phone_until: NULL = as the access was opened; 0 or a past time = no phone; a future time = phone until then.
-- The epoch key (expires) and the access itself do not change. The view answers with the scope that holds right now,
-- so every existing check (enqueue, claim, start, result) follows it.
ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN phone_until INTEGER;
--> statement-breakpoint
-- C414: 1 = only the phone was opened: no commands, no files and no screen of the computer.
ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN computer_off INTEGER NOT NULL DEFAULT 0 CHECK(computer_off IN (0,1));
--> statement-breakpoint
DROP VIEW stage1b_linux_authorized_devices_v3;
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices_v3 AS
SELECT a.device,a.owner,a.generation,a.digest,a.expires,coalesce(g.extended_until,g.expires) AS deadline,
 CASE WHEN g.computer_off=1 THEN 'phone-session'
  WHEN g.phone_until IS NULL OR g.scope NOT IN ('terminal-session','terminal-session-android') THEN g.scope
  WHEN g.phone_until > CAST(strftime('%s','now') AS INTEGER)*1000 + CAST(substr(strftime('%f','now'),4,3) AS INTEGER) THEN 'terminal-session-android'
  ELSE 'terminal-session' END AS scope,
 g.command_hash,g.command_job_id,g.phone_until
FROM stage1b_linux_authorized_devices_v2 a JOIN stage1b_linux_grant_epochs g
 ON a.device=g.device AND a.owner=g.owner AND a.generation=g.generation AND a.expires=g.expires;
--> statement-breakpoint
CREATE TRIGGER idc_phone_journal AFTER UPDATE OF phone_until ON stage1b_linux_grant_epochs
BEGIN
 INSERT INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary,state)
 VALUES(lower(hex(randomblob(16))),NEW.owner,NEW.device,NEW.expires,
 CAST(strftime('%s','now') AS INTEGER)*1000,'owner_phone',
 CASE WHEN coalesce(NEW.phone_until,0)=0 THEN '{phone_off}' WHEN NEW.phone_until>=8640000000000000 THEN '{phone_on}'
  ELSE '{phone_until} '||datetime(NEW.phone_until/1000,'unixepoch')||' UTC' END,'done');
END;
