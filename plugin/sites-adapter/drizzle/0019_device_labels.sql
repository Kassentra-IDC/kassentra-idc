-- Owner-chosen human names for registered devices (multi-device /owner page). No secrets.
CREATE TABLE stage1b_device_labels (
 device TEXT PRIMARY KEY, owner TEXT NOT NULL,
 label TEXT NOT NULL CHECK(length(label)>=1 AND length(label)<=40)
);
