-- DROP COLUMN, not a table rebuild: no index or constraint names push_refs,
-- and rebuilding proxy_tokens is not needed to remove it.
ALTER TABLE proxy_tokens DROP COLUMN push_refs;
