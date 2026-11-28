BEGIN;
SELECT pg_advisory_xact_lock(306155246420);
LOCK TABLE companies, program_registry, program_references, program_link_history,
           finding_check_queue IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM program_registry) OR EXISTS (SELECT FROM finding_check_queue)
       OR EXISTS (SELECT FROM program_link_history) THEN
        RAISE EXCEPTION 'rollback would discard program identity records';
    END IF;
END $$;
DROP VIEW verified_program_findings;
DROP TABLE finding_check_queue, program_link_history, program_references;
ALTER TABLE companies DROP COLUMN program_id;
DROP TABLE program_registry;
DELETE FROM schema_migrations WHERE name='002_program_identity';
COMMIT;
