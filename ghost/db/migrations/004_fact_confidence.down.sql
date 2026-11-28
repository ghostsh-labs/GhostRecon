-- Reverses 004_fact_confidence. Lossless: the payload still records each fact's
-- confidence and source, so re-applying the up migration restores the labels.
BEGIN;
LOCK TABLE exploration_nodes IN ACCESS EXCLUSIVE MODE;
ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_state;

ALTER TABLE exploration_nodes DISABLE TRIGGER trg_expnodes_upd;
UPDATE exploration_nodes SET state = 'confirmed' WHERE kind = 'fact' AND state = 'inferred';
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

DELETE FROM schema_migrations WHERE name = '004_fact_confidence';
COMMIT;
