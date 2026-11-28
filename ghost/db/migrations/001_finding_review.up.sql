-- Applied once, in the same transaction as the schema_migrations record.
LOCK TABLE exploration_nodes IN ACCESS EXCLUSIVE MODE;
ALTER TABLE exploration_nodes
    ADD COLUMN accepted_at timestamptz,
    ADD COLUMN reviewer text,
    ADD COLUMN reproduction_attested boolean,
    DROP CONSTRAINT ck_node_state;

-- Keep historical update timestamps intact during the classification change.
ALTER TABLE exploration_nodes DISABLE TRIGGER trg_expnodes_upd;
UPDATE exploration_nodes
SET state = 'legacy_confirmed'
WHERE kind = 'finding' AND state = 'confirmed';
ALTER TABLE exploration_nodes ENABLE TRIGGER trg_expnodes_upd;

ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_state CHECK (
    (kind='begin'   AND state IN ('open')) OR
    (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
    (kind='goal'    AND state IN ('open','met','abandoned')) OR
    (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
    (kind='finding' AND state IN ('legacy_confirmed','pending_review','confirmed','dismissed')) OR
    (kind='hint'    AND state IN ('active','consumed')) OR
    (kind='digest'  AND state IN ('active','superseded'))
);

ALTER TABLE exploration_nodes ADD CONSTRAINT ck_finding_acceptance CHECK (
    CASE WHEN kind = 'finding' AND state = 'confirmed' THEN
        accepted_at IS NOT NULL AND reviewer IS NOT NULL AND reviewer ~ '[^[:space:]]'
        AND reproduction_attested IS TRUE
    ELSE
        accepted_at IS NULL AND reviewer IS NULL AND reproduction_attested IS NULL
    END
);

CREATE VIEW finding_reviews AS
SELECT e.task_id, n.id AS finding_id, n.state, n.accepted_at, n.reviewer,
       n.reproduction_attested,
       (n.state = 'confirmed' AND n.accepted_at IS NOT NULL AND
        n.reviewer IS NOT NULL AND n.reviewer ~ '[^[:space:]]' AND
        n.reproduction_attested IS TRUE) AS submission_ready
FROM exploration_nodes n JOIN explorations e ON e.id = n.exploration_id
WHERE n.kind = 'finding';
