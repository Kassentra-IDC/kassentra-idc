ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN permit TEXT;
--> statement-breakpoint
ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN access_request TEXT;
--> statement-breakpoint
ALTER TABLE idc_device_rules ADD COLUMN readonly_screen INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE idc_owner_apps ADD COLUMN rolling INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
UPDATE idc_owner_safety SET off=json_insert(off,'$[#]','script');
--> statement-breakpoint
CREATE TABLE idc_keys(device TEXT PRIMARY KEY, pinned TEXT, offer TEXT);
--> statement-breakpoint
CREATE TABLE idc_leftovers(owner TEXT,device TEXT,epoch INTEGER,ended INTEGER,changes TEXT,created INTEGER,seen INTEGER DEFAULT 0,PRIMARY KEY(owner,device,epoch));
--> statement-breakpoint
CREATE TABLE idc_pair_window(hash TEXT PRIMARY KEY,expires INTEGER NOT NULL);
--> statement-breakpoint
ALTER TABLE stage1b_device_pairing ADD COLUMN source TEXT;
--> statement-breakpoint
ALTER TABLE idc_pair_rate ADD COLUMN reserve INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
DROP TRIGGER stage1b_linux_image_retention;
--> statement-breakpoint
DROP TRIGGER stage1b_linux_image_delete;
--> statement-breakpoint
CREATE TABLE blobs_new(job TEXT NOT NULL,seq INTEGER NOT NULL CHECK(seq>=0 AND seq<64),data TEXT NOT NULL CHECK(length(data)<=65600),PRIMARY KEY(job,seq));
--> statement-breakpoint
INSERT INTO blobs_new SELECT * FROM stage1b_linux_blobs;
--> statement-breakpoint
DROP TABLE stage1b_linux_blobs;
--> statement-breakpoint
ALTER TABLE blobs_new RENAME TO stage1b_linux_blobs;
--> statement-breakpoint
ALTER TABLE idc_confirmations RENAME TO confirmations_old;
--> statement-breakpoint
CREATE TABLE idc_confirmations (
 id TEXT PRIMARY KEY CHECK(length(id)=43),
 owner TEXT NOT NULL,
 device TEXT NOT NULL DEFAULT '',
 client TEXT NOT NULL DEFAULT '' CHECK(length(client)<=100),
 tool TEXT NOT NULL CHECK(length(tool)<=64),
 detail TEXT NOT NULL CHECK(length(detail)<=213400),
 mode TEXT NOT NULL DEFAULT '' CHECK(length(mode)<=40),
 categories TEXT NOT NULL CHECK(length(categories)<=256),
 args_hash TEXT NOT NULL CHECK(length(args_hash)=64),
 state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','allowed','denied','used')),
 created INTEGER NOT NULL,
 expires INTEGER NOT NULL
);
--> statement-breakpoint
INSERT INTO idc_confirmations SELECT * FROM confirmations_old;
--> statement-breakpoint
DROP TABLE confirmations_old;
--> statement-breakpoint
ALTER TABLE idc_confirmations ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
CREATE INDEX idc_confirmations_owner ON idc_confirmations(owner,state,expires);
--> statement-breakpoint
CREATE INDEX idc_confirmations_hash ON idc_confirmations(owner,args_hash,state);

--> statement-breakpoint
CREATE TRIGGER stage1b_linux_image_retention AFTER INSERT ON stage1b_linux_blobs
BEGIN
 UPDATE stage1b_linux_jobs SET purge=created+3600000
 WHERE id=NEW.job AND purge<>created+3600000;
END;
--> statement-breakpoint
CREATE TRIGGER stage1b_linux_image_delete AFTER DELETE ON stage1b_linux_jobs
WHEN OLD.op IN ('rdc_adb_screenshot','rdc_screen_screenshot','rdc_screen_batch','rdc_image_read')
BEGIN
 DELETE FROM stage1b_linux_blobs WHERE job=OLD.id;
END;

--> statement-breakpoint
CREATE TRIGGER idc_access_INSERT AFTER INSERT ON stage1b_linux_grant_epochs
WHEN NEW.access_request IS NOT NULL BEGIN
 UPDATE idc_access_requests SET state='approved' WHERE id=NEW.access_request AND device=NEW.device AND state='pending';
END;
--> statement-breakpoint
CREATE TRIGGER idc_access_UPDATE AFTER UPDATE OF access_request ON stage1b_linux_grant_epochs
WHEN NEW.access_request IS NOT NULL BEGIN
 UPDATE idc_access_requests SET state='approved' WHERE id=NEW.access_request AND device=NEW.device AND state='pending';
END;
--> statement-breakpoint
CREATE TRIGGER idc_pair_capacity AFTER INSERT ON stage1b_device_pairing
WHEN (SELECT count(*) FROM stage1b_device_pairing)>16 BEGIN
 DELETE FROM stage1b_device_pairing WHERE device=(
  SELECT device FROM stage1b_device_pairing WHERE device<>NEW.device
  ORDER BY count(*) OVER (PARTITION BY source) DESC,expires,rowid LIMIT 1);
END;
--> statement-breakpoint
ALTER TABLE stage1b_linux_grant_epochs ADD COLUMN resume_owner TEXT;
--> statement-breakpoint
CREATE TRIGGER idc_resume_on_open AFTER INSERT ON stage1b_linux_grant_epochs
WHEN NEW.resume_owner IS NOT NULL BEGIN
 UPDATE idc_owner_safety SET stopped=0 WHERE owner=NEW.resume_owner;
END;
