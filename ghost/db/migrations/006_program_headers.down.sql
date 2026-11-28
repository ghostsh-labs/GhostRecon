-- Reverses 006_program_headers. Lossless for everything that existed before 006: no
-- pre-existing table, column, constraint or row is touched. The recorded program
-- headers themselves are dropped; take a backup first if they must be kept.
BEGIN;
SELECT pg_advisory_xact_lock(306155246420);
DROP TABLE company_headers;
DELETE FROM schema_migrations WHERE name = '006_program_headers';
COMMIT;
