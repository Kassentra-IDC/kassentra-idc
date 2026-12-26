-- C175: the owner's own app (Android): one-time pairing codes and app tokens, separate from AI OAuth tokens and web sessions.
CREATE TABLE idc_owner_apps (
 digest TEXT PRIMARY KEY CHECK(length(digest)=64),
 kind TEXT NOT NULL CHECK(kind IN ('code','token')),
 owner TEXT NOT NULL,
 name TEXT NOT NULL DEFAULT '' CHECK(length(name)<=60),
 created INTEGER NOT NULL,
 expires INTEGER NOT NULL,
 last_used INTEGER,
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
);
