-- Safe, backward-compatible migration: adds indexed `category` column with default.
BEGIN;
ALTER TABLE items ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'general';
CREATE INDEX IF NOT EXISTS idx_items_category ON items (category);
UPDATE schema_version SET version = 'v2', applied_at = now() WHERE id = 1;
COMMIT;
