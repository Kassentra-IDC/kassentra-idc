-- Independent, one-time capability per credential generation. No default grant.
CREATE TABLE stage1b_linux_grants (
 device TEXT NOT NULL, owner TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation>=1),
 granted INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>granted AND expires-granted<=3600000),
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 PRIMARY KEY(device,generation)
);
--> statement-breakpoint
CREATE VIEW stage1b_linux_authorized_devices AS
SELECT a.device,a.owner,a.generation,a.digest,g.expires
FROM stage1b_active_devices a JOIN stage1b_linux_grants g
 ON g.device=a.device AND g.owner=a.owner AND g.generation=a.generation
WHERE g.revoked=0 AND g.expires >
 CAST(strftime('%s','now') AS INTEGER)*1000 + CAST(substr(strftime('%f','now'),4,3) AS INTEGER);
