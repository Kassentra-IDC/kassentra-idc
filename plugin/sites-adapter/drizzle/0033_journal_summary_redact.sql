-- C314: legacy owner-journal summaries could contain command arguments or input.
-- Keep operation, timestamps, state, result and client; clear only the free-form summary text.
UPDATE stage1b_linux_journal SET summary='';
