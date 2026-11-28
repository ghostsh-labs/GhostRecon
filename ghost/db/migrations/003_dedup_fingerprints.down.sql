-- Reverses 003. Everything removed is derived and can be recomputed from the findings
-- (fingerprints, comparisons, results, retry state). Queue rows themselves are kept,
-- so no finding loses its pending check. Operator decisions do not exist until Phase C;
-- once they do, this rollback must gain a refusal guard like 001 and 002.
BEGIN;
SELECT pg_advisory_xact_lock(306155246420);
LOCK TABLE finding_check_queue IN ACCESS EXCLUSIVE MODE;
DROP VIEW finding_check_status;
DROP VIEW finding_comparison_status;
DROP TABLE finding_check_results, finding_comparisons, finding_fingerprints;
DROP INDEX finding_check_queue_due;
ALTER TABLE finding_check_queue
    DROP COLUMN state, DROP COLUMN attempts, DROP COLUMN next_attempt_at,
    DROP COLUMN last_error, DROP COLUMN service_unavailable_since, DROP COLUMN missing_fields;
DELETE FROM schema_migrations WHERE name='003_dedup_fingerprints';
COMMIT;
