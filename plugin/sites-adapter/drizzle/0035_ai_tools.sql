-- C324: new AI tools (lines, batch, shell, backups, images, Android extras): rebuild of the op CHECK as in 0034.
DROP TRIGGER stage1b_linux_image_retention;
--> statement-breakpoint
DROP TRIGGER stage1b_linux_command_consume;
--> statement-breakpoint
CREATE TABLE stage1b_linux_jobs_next (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
 idem TEXT NOT NULL, op TEXT CHECK(op IN ('rdc_system_info','rdc_list_processes','rdc_list_dir','rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_search','rdc_doc_read','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair','rdc_adb_screenshot','rdc_adb_input','rdc_adb_logcat','rdc_adb_awake','rdc_adb_launch','rdc_android_build','rdc_screen_screenshot','rdc_screen_input','rdc_screen_batch','rdc_app_launch','rdc_system_health','rdc_agent_list','rdc_agent_start','rdc_window_list','rdc_window_activate','rdc_clipboard_get','rdc_clipboard_set','rdc_a11y_tree','rdc_a11y_act','rdc_read_lines','rdc_edit_lines','rdc_batch','rdc_shell_exec','rdc_backup_list','rdc_restore','rdc_image_read','rdc_adb_info','rdc_adb_app_stop','rdc_adb_record')),
 created INTEGER NOT NULL, expires INTEGER NOT NULL, purge INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','leased','started','done','cancelled','expired','unknown')),
 lease TEXT, lease_until INTEGER, outcome TEXT, grant_until INTEGER, request_args TEXT,
 UNIQUE(owner,idem), CHECK(op IS NOT NULL OR state='cancelled'),
 CHECK((op IN ('rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_search','rdc_doc_read','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair','rdc_adb_screenshot','rdc_adb_input','rdc_adb_logcat','rdc_adb_awake','rdc_adb_launch','rdc_android_build','rdc_screen_screenshot','rdc_screen_input','rdc_screen_batch','rdc_app_launch','rdc_system_health','rdc_agent_list','rdc_agent_start','rdc_window_list','rdc_window_activate','rdc_clipboard_get','rdc_clipboard_set','rdc_a11y_tree','rdc_a11y_act','rdc_read_lines','rdc_edit_lines','rdc_batch','rdc_shell_exec','rdc_backup_list','rdc_restore','rdc_image_read','rdc_adb_info','rdc_adb_app_stop','rdc_adb_record') AND request_args IS NOT NULL) OR ((op IS NULL OR op NOT IN ('rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_search','rdc_doc_read','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair','rdc_adb_screenshot','rdc_adb_input','rdc_adb_logcat','rdc_adb_awake','rdc_adb_launch','rdc_android_build','rdc_screen_screenshot','rdc_screen_input','rdc_screen_batch','rdc_app_launch','rdc_system_health','rdc_agent_list','rdc_agent_start','rdc_window_list','rdc_window_activate','rdc_clipboard_get','rdc_clipboard_set','rdc_a11y_tree','rdc_a11y_act','rdc_read_lines','rdc_edit_lines','rdc_batch','rdc_shell_exec','rdc_backup_list','rdc_restore','rdc_image_read','rdc_adb_info','rdc_adb_app_stop','rdc_adb_record')) AND request_args IS NULL))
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

--> statement-breakpoint
-- Keep the result retrievable with its chunks. Jobs without uploads keep the usual TTL.
DROP INDEX IF EXISTS stage1b_linux_screenshots;
--> statement-breakpoint
CREATE INDEX stage1b_linux_screenshots ON stage1b_linux_jobs(owner,device,created DESC,id DESC)
 WHERE op IN ('rdc_adb_screenshot','rdc_screen_screenshot','rdc_screen_batch','rdc_image_read');
--> statement-breakpoint
UPDATE stage1b_linux_jobs SET purge=created+3600000
 WHERE op IN ('rdc_adb_screenshot','rdc_screen_screenshot','rdc_screen_batch','rdc_image_read')
 AND EXISTS (SELECT 1 FROM stage1b_linux_blobs WHERE job=stage1b_linux_jobs.id);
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
