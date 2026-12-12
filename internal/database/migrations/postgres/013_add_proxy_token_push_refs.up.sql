-- push_refs restricts which branch refs a token may write (goodtune/ghp#418).
-- An empty array, the default for every existing token, means no restriction.
ALTER TABLE proxy_tokens ADD COLUMN push_refs JSONB NOT NULL DEFAULT '[]';
