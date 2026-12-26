-- Self-hosted Kassentra IDC server: standard OAuth 2.1 for any MCP client (Claude, ChatGPT, ...),
-- owner web sessions. Secrets are stored only as SHA-256 digests.
CREATE TABLE idc_oauth_clients (
 id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 8 AND 512),
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100),
 redirect_uris TEXT NOT NULL CHECK(length(redirect_uris) <= 4096),
 secret_digest TEXT CHECK(secret_digest IS NULL OR length(secret_digest)=64),
 created INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE idc_oauth_codes (
 digest TEXT PRIMARY KEY CHECK(length(digest)=64),
 client TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 challenge TEXT NOT NULL CHECK(length(challenge) BETWEEN 43 AND 128),
 owner TEXT NOT NULL,
 expires INTEGER NOT NULL,
 used INTEGER NOT NULL DEFAULT 0 CHECK(used IN (0,1))
);
--> statement-breakpoint
CREATE TABLE idc_oauth_tokens (
 digest TEXT PRIMARY KEY CHECK(length(digest)=64),
 kind TEXT NOT NULL CHECK(kind IN ('access','refresh','web')),
 client TEXT NOT NULL,
 owner TEXT NOT NULL,
 expires INTEGER NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 created INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX idc_oauth_tokens_client ON idc_oauth_tokens(client, kind);
--> statement-breakpoint
CREATE TABLE idc_access_requests (
 id TEXT PRIMARY KEY CHECK(length(id)=43),
 owner TEXT NOT NULL,
 device TEXT NOT NULL,
 hours INTEGER NOT NULL CHECK(hours IN (1,8,12)),
 android INTEGER NOT NULL CHECK(android IN (0,1)),
 client_name TEXT NOT NULL,
 created INTEGER NOT NULL,
 expires INTEGER NOT NULL,
 state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','approved','denied'))
);
