ALTER TABLE stage1b_device_pairing ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
CREATE TRIGGER idc_pair_attempt_limit AFTER UPDATE OF attempts ON stage1b_device_pairing
WHEN NEW.attempts >= 5 BEGIN
  DELETE FROM stage1b_device_pairing WHERE device=NEW.device;
END;
--> statement-breakpoint
-- Reservations outlive rejection. No IP addresses or device credentials.
CREATE TABLE idc_pair_rate (source TEXT, expires INTEGER NOT NULL);
