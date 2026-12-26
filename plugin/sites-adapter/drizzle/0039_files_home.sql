-- C378: the owner lets the AI file tools work from the home folder of this machine (default: workspace only).
ALTER TABLE idc_device_rules ADD COLUMN files_home INTEGER NOT NULL DEFAULT 0 CHECK(files_home IN (0,1));
