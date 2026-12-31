-- C421: sign-in families (a refresh token used twice ends the whole sign-in, 90 days at most) and
-- confirmations that keep the full text, bound to one AI app and one access.
ALTER TABLE idc_oauth_tokens ADD COLUMN family TEXT;
--> statement-breakpoint
ALTER TABLE idc_oauth_tokens ADD COLUMN started INTEGER;
--> statement-breakpoint
ALTER TABLE idc_oauth_tokens ADD COLUMN rotated INTEGER;
--> statement-breakpoint
CREATE INDEX idc_oauth_tokens_family ON idc_oauth_tokens(family);
--> statement-breakpoint
DROP TABLE idc_confirmations;
--> statement-breakpoint
CREATE TABLE idc_confirmations (
 id TEXT PRIMARY KEY CHECK(length(id)=43),
 owner TEXT NOT NULL,
 device TEXT NOT NULL DEFAULT '',
 client TEXT NOT NULL DEFAULT '' CHECK(length(client)<=100),
 tool TEXT NOT NULL CHECK(length(tool)<=64),
 detail TEXT NOT NULL CHECK(length(detail)<=40000),
 mode TEXT NOT NULL DEFAULT '' CHECK(length(mode)<=40),
 categories TEXT NOT NULL CHECK(length(categories)<=256),
 args_hash TEXT NOT NULL CHECK(length(args_hash)=64),
 state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','allowed','denied','used')),
 created INTEGER NOT NULL,
 expires INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX idc_confirmations_owner ON idc_confirmations(owner,state,expires);
--> statement-breakpoint
CREATE INDEX idc_confirmations_hash ON idc_confirmations(owner,args_hash,state);
