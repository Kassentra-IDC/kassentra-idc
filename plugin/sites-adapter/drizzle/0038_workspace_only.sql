-- C339 (audit): "change only the workspace" limit of a machine, enforced on the device by Landlock.
ALTER TABLE idc_device_rules ADD COLUMN workspace_only INTEGER NOT NULL DEFAULT 0 CHECK(workspace_only IN (0,1));
