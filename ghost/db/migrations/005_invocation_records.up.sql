-- Phase 6: invocation transcripts. One row per engine CLI call made inside a
-- dashboard iteration, on success and on error, holding the exact text sent to the
-- CLI and the exact text it printed. Raw and unredacted: GHOST is local-only. If it
-- ever becomes multi-user or network-exposed, this table needs access control.
--
-- iteration_id is the per-iteration ID the server hands out in its 202 ack (it is
-- otherwise held in memory only). iteration_nodes records which iteration wrote each
-- node, so the record inspector can show a node's transcript without guessing from
-- timestamps. Neither table is read by the planner or the worker.

CREATE TABLE invocation_records (
    id bigserial PRIMARY KEY,
    task_id bigint NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id bigint NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    iteration_id bigint NOT NULL CHECK (iteration_id > 0),
    role text NOT NULL CHECK (role IN ('planner','worker','analyzer')),
    prompt_text text NOT NULL,
    response_text text NOT NULL DEFAULT '',
    error_text text NOT NULL DEFAULT '',
    model_name text NOT NULL DEFAULT '',
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    CHECK (finished_at >= started_at)
);
CREATE INDEX invocation_records_task_iteration ON invocation_records(task_id, iteration_id, id);
CREATE INDEX invocation_records_started ON invocation_records(started_at);

CREATE TABLE iteration_nodes (
    node_id bigint PRIMARY KEY REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    exploration_id bigint NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    iteration_id bigint NOT NULL CHECK (iteration_id > 0)
);
CREATE INDEX iteration_nodes_iteration ON iteration_nodes(exploration_id, iteration_id);
