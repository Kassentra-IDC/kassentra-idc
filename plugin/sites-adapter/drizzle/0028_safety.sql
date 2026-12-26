-- C193 (A3): owner STOP switch, dangerous-action rules and per-action confirmations from the owner's app.
CREATE TABLE idc_owner_safety (
 owner TEXT PRIMARY KEY,
 stopped INTEGER NOT NULL DEFAULT 0 CHECK(stopped IN (0,1)),
 off TEXT NOT NULL DEFAULT '[]' CHECK(length(off)<=512),
 custom TEXT NOT NULL DEFAULT '[]' CHECK(length(custom)<=4096),
 updated INTEGER NOT NULL
);
CREATE TABLE idc_confirmations (
 id TEXT PRIMARY KEY CHECK(length(id)=43),
 owner TEXT NOT NULL,
 device TEXT NOT NULL DEFAULT '',
 client TEXT NOT NULL DEFAULT '' CHECK(length(client)<=100),
 tool TEXT NOT NULL CHECK(length(tool)<=64),
 detail TEXT NOT NULL CHECK(length(detail)<=1200),
 categories TEXT NOT NULL CHECK(length(categories)<=256),
 args_hash TEXT NOT NULL CHECK(length(args_hash)=64),
 state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','allowed','denied','used')),
 created INTEGER NOT NULL,
 expires INTEGER NOT NULL
);
CREATE INDEX idc_confirmations_owner ON idc_confirmations(owner,state,expires);
CREATE INDEX idc_confirmations_hash ON idc_confirmations(owner,args_hash,state);
