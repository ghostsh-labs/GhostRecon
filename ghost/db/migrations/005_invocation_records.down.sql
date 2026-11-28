-- Reverses 005_invocation_records. Lossless for everything that existed before 005:
-- no pre-existing table, column, constraint or row is touched. The transcripts and
-- node-to-iteration links themselves are dropped (nothing else stores them); take a
-- backup first if they must be kept.
BEGIN;
SELECT pg_advisory_xact_lock(306155246420);
DROP TABLE iteration_nodes;
DROP TABLE invocation_records;
DELETE FROM schema_migrations WHERE name = '005_invocation_records';
COMMIT;
