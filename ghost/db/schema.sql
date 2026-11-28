-- GHOST dual-graph schema (Postgres + pgvector). Applied idempotently at startup,
-- then numbered migrations in db/migrations/*.sql. A published migration is never
-- edited; fixes land as a new migration. Ported (trimmed to the vertical slice)
-- from the ARTEX/AntiFox review — see knowledge/artex-review/04-ghost-go-design.md.

CREATE EXTENSION IF NOT EXISTS vector;   -- pgvector, for the self-learning knowledge base

-- shared trigger: stamp updated_at on UPDATE
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

CREATE TABLE IF NOT EXISTS schema_migrations (
    name       TEXT PRIMARY KEY,
    sha256     TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─────────────────────────────── asset graph (global) ───────────────────────────────
CREATE TABLE IF NOT EXISTS companies (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    nkey       TEXT,                 -- normalized key for dedup
    platform   TEXT,                 -- e.g. 'hackerone'
    handle     TEXT,                 -- program handle on the platform
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_companies_nkey ON companies(nkey);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS url    TEXT;  -- program link (e.g. hackerone.com/<handle>)
ALTER TABLE companies ADD COLUMN IF NOT EXISTS policy TEXT;  -- raw program rules/policy text

CREATE TABLE IF NOT EXISTS assets (
    id          BIGSERIAL PRIMARY KEY,
    company_id  BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    type        TEXT NOT NULL CHECK (type IN ('domain','ip','service','url')),
    domain      TEXT,
    root_domain TEXT,
    ip          TEXT,
    url         TEXT,
    technologies TEXT[] NOT NULL DEFAULT '{}',
    task_ids    BIGINT[] NOT NULL DEFAULT '{}',
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_assets_company ON assets(company_id) WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_assets_domain  ON assets(domain)     WHERE domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_assets_task    ON assets USING GIN(task_ids);

-- the program's authorized scope (the HackerOne policy, parsed)
CREATE TABLE IF NOT EXISTS company_scope (
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','ip','cidr','wildcard','url','other')),
    in_scope   BOOLEAN NOT NULL DEFAULT true,   -- false = explicitly out of scope
    value      TEXT NOT NULL,
    note       TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_company_scope_company ON company_scope(company_id);

-- ─────────────────────────────── tasks ───────────────────────────────
CREATE TABLE IF NOT EXISTS tasks (
    id                     BIGSERIAL PRIMARY KEY,
    company_id             BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    title                  TEXT NOT NULL,
    goal                   TEXT NOT NULL,
    status                 TEXT NOT NULL DEFAULT 'created'
                             CHECK (status IN ('created','running','paused','done','failed')),
    plan_heartbeat_seconds INT NOT NULL DEFAULT 600,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_tasks_upd ON tasks;
CREATE TRIGGER trg_tasks_upd BEFORE UPDATE ON tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- per-task scope (minimal-scope intake: the one target the operator named)
CREATE TABLE IF NOT EXISTS task_scope (
    id      BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL CHECK (kind IN ('root_domain','subdomain','ip','cidr','company')),
    value   TEXT NOT NULL,
    reason  TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_scope_task ON task_scope(task_id);

-- ─────────────────────────────── exploration graph (per task) ───────────────────────────────
CREATE TABLE IF NOT EXISTS explorations (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    goal       TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','achieved','failed')),
    round_no   BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_exp_upd ON explorations;
CREATE TRIGGER trg_exp_upd BEFORE UPDATE ON explorations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id               BIGSERIAL PRIMARY KEY,
    exploration_id   BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL,
    payload          JSONB NOT NULL DEFAULT '{}',
    priority         INT  NOT NULL DEFAULT 0,
    state            TEXT NOT NULL DEFAULT 'open',
    origin           TEXT,
    owner            TEXT,
    content_version  INT NOT NULL DEFAULT 0,
    cold_since_round BIGINT,
    last_heartbeat_at TIMESTAMPTZ,
    unclaim_token    TEXT,            -- fencing token of the current claim (intent lease)
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at     TIMESTAMPTZ,
    CONSTRAINT ck_node_kind CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest')),
    CONSTRAINT ck_node_state CHECK (
        (kind='begin'   AND state IN ('open')) OR
        (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
        (kind='goal'    AND state IN ('open','met','abandoned')) OR
        (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
        (kind='finding' AND state IN ('confirmed','dismissed')) OR
        (kind='hint'    AND state IN ('active','consumed')) OR
        (kind='digest'  AND state IN ('active','superseded'))
    )
);
CREATE INDEX IF NOT EXISTS idx_expnodes_part     ON exploration_nodes(exploration_id, kind);
CREATE INDEX IF NOT EXISTS idx_expnodes_frontier ON exploration_nodes(exploration_id, priority DESC)
    WHERE kind='intent' AND state='open';
DROP TRIGGER IF EXISTS trg_expnodes_upd ON exploration_nodes;
CREATE TRIGGER trg_expnodes_upd BEFORE UPDATE ON exploration_nodes
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS exploration_edges (
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    src_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    dst_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    rel            TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (exploration_id, src_id, rel, dst_id),
    CONSTRAINT ck_edge_noself CHECK (src_id <> dst_id),
    CONSTRAINT ck_edge_rel CHECK (rel IN ('spawns','derived_from','yields','proves','covers'))
);
CREATE INDEX IF NOT EXISTS idx_expedges_src ON exploration_edges(src_id, rel);
CREATE INDEX IF NOT EXISTS idx_expedges_dst ON exploration_edges(dst_id, rel);

CREATE TABLE IF NOT EXISTS exploration_anchors (
    node_id  BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchor_asset ON exploration_anchors(asset_id);

CREATE TABLE IF NOT EXISTS task_constraints (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('allow','deny')),
    text           TEXT NOT NULL,
    origin         TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_constraints_exp ON task_constraints(exploration_id);

-- per-step activity trace: the observation-dashboard feed + token accounting
CREATE TABLE IF NOT EXISTS activity (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    node_id        BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    worker         TEXT,
    kind           TEXT,
    tool           TEXT,
    tool_use_id    TEXT,
    is_error       BOOLEAN NOT NULL DEFAULT false,
    summary        TEXT,
    detail         TEXT,
    metadata       JSONB NOT NULL DEFAULT '{}',
    input_tokens   INTEGER,
    output_tokens  INTEGER,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_act_node   ON activity(exploration_id, node_id, id);
CREATE INDEX IF NOT EXISTS idx_act_since  ON activity(exploration_id, id);
CREATE INDEX IF NOT EXISTS idx_act_latest ON activity(exploration_id, created_at DESC);

-- ─────────────────────────────── knowledge base (pgvector, self-learning) ───────────────────────────────
-- vector(1536) default dim (OpenAI text-embedding-3-small); Reindex handles a dim change.
CREATE TABLE IF NOT EXISTS knowledge_docs (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT REFERENCES tasks(id) ON DELETE CASCADE,  -- NULL = global
    category   TEXT,
    title      TEXT NOT NULL,
    content    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_kdocs_scope ON knowledge_docs(task_id);

CREATE TABLE IF NOT EXISTS knowledge_chunks (
    id        BIGSERIAL PRIMARY KEY,
    doc_id    BIGINT NOT NULL REFERENCES knowledge_docs(id) ON DELETE CASCADE,
    idx       INT NOT NULL,
    content   TEXT NOT NULL,
    model     TEXT,
    embedding vector(1536)
);
CREATE INDEX IF NOT EXISTS idx_kchunks_doc ON knowledge_chunks(doc_id);
CREATE INDEX IF NOT EXISTS idx_kchunks_vec ON knowledge_chunks
    USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS knowledge_retrieval_log (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT,
    agent      TEXT,
    query      TEXT,
    scope      TEXT,
    mode       TEXT,
    topk       INT,
    hits       INT,
    doc_ids    BIGINT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- the write-back half of self-learning: distilled per-task outcomes, later indexed into knowledge_docs
CREATE TABLE IF NOT EXISTS task_outcomes (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    vulnclass    TEXT,
    surface      TEXT,
    result       TEXT NOT NULL CHECK (result IN ('proved','dead_end','inconclusive')),
    evidence_ref TEXT,
    detail       TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_outcomes_task ON task_outcomes(task_id);
