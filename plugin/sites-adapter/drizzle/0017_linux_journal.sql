-- Owner-visible action journal (7 days): what the AI did, when, with what result. Owner-only page.
CREATE TABLE stage1b_linux_journal (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL, epoch INTEGER NOT NULL,
 created INTEGER NOT NULL, op TEXT NOT NULL, summary TEXT NOT NULL CHECK(length(summary)<=240),
 state TEXT NOT NULL DEFAULT 'pending', result TEXT CHECK(result IS NULL OR length(result)<=120)
);
--> statement-breakpoint
CREATE INDEX stage1b_linux_journal_owner ON stage1b_linux_journal(owner,device,created);
