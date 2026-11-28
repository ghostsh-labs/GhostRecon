-- Reverses 007_fact_evidence. Lossless for everything that existed before 007: no
-- pre-existing table, column, constraint or row is touched. The stored HTTP exchanges
-- themselves are dropped; confirmed facts created after 007 keep their payload
-- references, which then point at nothing. Take a backup first if they must be kept.
BEGIN;
SELECT pg_advisory_xact_lock(306155246420);
DROP TRIGGER trg_fact_evidence ON exploration_nodes;
DROP FUNCTION ghost_fact_evidence_check();
DROP TABLE http_exchanges;
DELETE FROM schema_migrations WHERE name = '007_fact_evidence';
COMMIT;
