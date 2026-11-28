BEGIN;
SELECT pg_advisory_xact_lock(306155246420);
LOCK TABLE exploration_nodes IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE name = '001_finding_review') THEN
        RAISE EXCEPTION '001_finding_review has not been applied';
    END IF;
    IF EXISTS (SELECT 1 FROM exploration_nodes WHERE kind = 'finding'
               AND state IN ('pending_review', 'confirmed')) THEN
        RAISE EXCEPTION 'rollback would lose pending review or acceptance data';
    END IF;
END $$;

DROP VIEW finding_reviews;
ALTER TABLE exploration_nodes
    DROP CONSTRAINT ck_finding_acceptance,
    DROP CONSTRAINT ck_node_state,
    DROP COLUMN accepted_at,
    DROP COLUMN reviewer,
    DROP COLUMN reproduction_attested;

ALTER TABLE exploration_nodes DISABLE TRIGGER trg_expnodes_upd;
UPDATE exploration_nodes SET state = 'confirmed'
WHERE kind = 'finding' AND state = 'legacy_confirmed';
ALTER TABLE exploration_nodes ENABLE TRIGGER trg_expnodes_upd;
ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_state CHECK (
    (kind='begin'   AND state IN ('open')) OR
    (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
    (kind='goal'    AND state IN ('open','met','abandoned')) OR
    (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
    (kind='finding' AND state IN ('confirmed','dismissed')) OR
    (kind='hint'    AND state IN ('active','consumed')) OR
    (kind='digest'  AND state IN ('active','superseded'))
);
DELETE FROM schema_migrations WHERE name = '001_finding_review';
COMMIT;
