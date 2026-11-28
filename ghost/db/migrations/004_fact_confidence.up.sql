-- Applied once, in the same transaction as the schema_migrations record.
-- Facts gain the state 'inferred'. A fact stays 'confirmed' only when its payload says
-- it was observed in a response GHOST fetched (confidence 'observed' and source
-- 'target_response' or 'tool_output'); every other confirmed fact was a hypothesis and
-- becomes 'inferred'. Payloads are not changed, so the down migration is lossless.
LOCK TABLE exploration_nodes IN ACCESS EXCLUSIVE MODE;
ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_state;

-- Keep historical update timestamps intact during the relabel.
ALTER TABLE exploration_nodes DISABLE TRIGGER trg_expnodes_upd;
UPDATE exploration_nodes
SET state = 'inferred'
WHERE kind = 'fact' AND state = 'confirmed'
  AND NOT (COALESCE(payload->>'confidence', '') = 'observed'
           AND COALESCE(payload->>'source', '') IN ('target_response', 'tool_output'));
ALTER TABLE exploration_nodes ENABLE TRIGGER trg_expnodes_upd;

ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_state CHECK (
    (kind='begin'   AND state IN ('open')) OR
    (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
    (kind='goal'    AND state IN ('open','met','abandoned')) OR
    (kind='fact'    AND state IN ('inferred','confirmed','dismissed','origin')) OR
    (kind='finding' AND state IN ('legacy_confirmed','pending_review','confirmed','dismissed')) OR
    (kind='hint'    AND state IN ('active','consumed')) OR
    (kind='digest'  AND state IN ('active','superseded'))
);
