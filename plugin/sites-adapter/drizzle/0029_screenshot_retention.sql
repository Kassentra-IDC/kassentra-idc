-- Keep the result retrievable with its chunks. Jobs without uploads keep the usual TTL.
CREATE INDEX stage1b_linux_screenshots ON stage1b_linux_jobs(owner,device,created DESC,id DESC)
 WHERE op IN ('rdc_adb_screenshot','rdc_screen_screenshot');
--> statement-breakpoint
UPDATE stage1b_linux_jobs SET purge=created+3600000
 WHERE op IN ('rdc_adb_screenshot','rdc_screen_screenshot')
 AND EXISTS (SELECT 1 FROM stage1b_linux_blobs WHERE job=stage1b_linux_jobs.id);
--> statement-breakpoint
CREATE TRIGGER stage1b_linux_image_retention AFTER INSERT ON stage1b_linux_blobs
BEGIN
 UPDATE stage1b_linux_jobs SET purge=created+3600000
 WHERE id=NEW.job AND purge<>created+3600000;
END;
--> statement-breakpoint
CREATE TRIGGER stage1b_linux_image_delete AFTER DELETE ON stage1b_linux_jobs
WHEN OLD.op IN ('rdc_adb_screenshot','rdc_screen_screenshot')
BEGIN
 DELETE FROM stage1b_linux_blobs WHERE job=OLD.id;
END;
