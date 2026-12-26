-- Stage C: accessibility tree read/act (AT-SPI) for terminal shifts; jobs preserved.
DROP TRIGGER stage1b_linux_command_consume;
--> statement-breakpoint
CREATE TABLE stage1b_linux_jobs_next (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
 idem TEXT NOT NULL, op TEXT CHECK(op IN ('rdc_system_info','rdc_list_processes','rdc_list_dir','rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair','rdc_adb_screenshot','rdc_adb_input','rdc_adb_logcat','rdc_adb_awake','rdc_adb_launch','rdc_android_build','rdc_screen_screenshot','rdc_screen_input','rdc_system_health','rdc_agent_list','rdc_agent_start','rdc_window_list','rdc_window_activate','rdc_clipboard_get','rdc_clipboard_set','rdc_a11y_tree','rdc_a11y_act')),
 created INTEGER NOT NULL, expires INTEGER NOT NULL, purge INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','leased','started','done','cancelled','expired','unknown')),
 lease TEXT, lease_until INTEGER, outcome TEXT, grant_until INTEGER, request_args TEXT,
 UNIQUE(owner,idem), CHECK(op IS NOT NULL OR state='cancelled'),
 CHECK((op IN ('rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair','rdc_adb_screenshot','rdc_adb_input','rdc_adb_logcat','rdc_adb_awake','rdc_adb_launch','rdc_android_build','rdc_screen_screenshot','rdc_screen_input','rdc_system_health','rdc_agent_list','rdc_agent_start','rdc_window_list','rdc_window_activate','rdc_clipboard_get','rdc_clipboard_set','rdc_a11y_tree','rdc_a11y_act') AND request_args IS NOT NULL) OR ((op IS NULL OR op NOT IN ('rdc_read_file','rdc_run','rdc_process_output','rdc_process_input','rdc_kill','rdc_file_read','rdc_file_info','rdc_write_file','rdc_edit_file','rdc_move','rdc_adb_devices','rdc_adb_shell','rdc_adb_push','rdc_adb_pull','rdc_adb_install','rdc_adb_connect','rdc_adb_pair','rdc_adb_screenshot','rdc_adb_input','rdc_adb_logcat','rdc_adb_awake','rdc_adb_launch','rdc_android_build','rdc_screen_screenshot','rdc_screen_input','rdc_system_health','rdc_agent_list','rdc_agent_start','rdc_window_list','rdc_window_activate','rdc_clipboard_get','rdc_clipboard_set','rdc_a11y_tree','rdc_a11y_act')) AND request_args IS NULL))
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
