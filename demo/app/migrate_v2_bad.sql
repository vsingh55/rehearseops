-- Deliberately broken migration for RehearseOps canary failure demonstration:
-- renames `title` column that the live API queries, breaking `/items` with HTTP 500.
BEGIN;
ALTER TABLE items RENAME COLUMN title TO legacy_label;
UPDATE schema_version SET version = 'v2-broken', applied_at = now() WHERE id = 1;
COMMIT;
