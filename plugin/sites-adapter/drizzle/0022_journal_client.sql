-- Which AI app (OAuth client) requested each journaled action; NULL for older rows and owner pages.
ALTER TABLE stage1b_linux_journal ADD COLUMN client TEXT CHECK(client IS NULL OR length(client)<=100);
