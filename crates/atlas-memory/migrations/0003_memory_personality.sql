ALTER TABLE facts ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
UPDATE facts SET updated_at = created_at WHERE updated_at = 0;

ALTER TABLE corrections ADD COLUMN trigger_terms TEXT NOT NULL DEFAULT '';
ALTER TABLE corrections ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE corrections ADD COLUMN source_message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL;
UPDATE corrections SET updated_at = created_at WHERE updated_at = 0;
