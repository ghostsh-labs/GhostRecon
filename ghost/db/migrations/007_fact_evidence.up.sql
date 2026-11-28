-- Evidence-grounded facts. Every live HTTP request the gated fetch makes is stored as an
-- http_exchanges row (method, URL as sent, status, response SHA-256, truncated headers
-- and body, error), linked to its task, exploration and activity row, so findings and
-- confirmed facts can be audited offline. A fact may be stored or updated with state
-- 'confirmed' only when its payload names a stored exchange of the same exploration that
-- produced a response, and repeats that exchange's response hash:
--   payload.evidence_exchange_id = http_exchanges.id
--   payload.evidence_sha256      = http_exchanges.response_sha256
-- Rows that existed before 007 are not touched: the check runs on INSERT, and on UPDATE
-- only when state or payload changes.

CREATE TABLE http_exchanges (
    id bigserial PRIMARY KEY,
    task_id bigint NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id bigint NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    activity_id bigint REFERENCES activity(id) ON DELETE SET NULL,
    method text NOT NULL CHECK (method = 'GET'),
    url text NOT NULL CHECK (url ~ '^https?://'),
    status integer NOT NULL DEFAULT 0 CHECK (status BETWEEN 0 AND 999),
    error_text text NOT NULL DEFAULT '',
    request_headers text NOT NULL DEFAULT '',
    response_headers text NOT NULL DEFAULT '',
    response_body text NOT NULL DEFAULT '',
    body_truncated boolean NOT NULL DEFAULT false,
    response_bytes integer NOT NULL DEFAULT 0 CHECK (response_bytes >= 0),
    response_sha256 text NOT NULL DEFAULT '' CHECK (response_sha256 = '' OR response_sha256 ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 0) = (response_sha256 = ''))
);
CREATE INDEX http_exchanges_exploration ON http_exchanges(exploration_id, id);
CREATE INDEX http_exchanges_activity ON http_exchanges(activity_id);

CREATE FUNCTION ghost_fact_evidence_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    ref text := NEW.payload->>'evidence_exchange_id';
BEGIN
    IF NEW.kind <> 'fact' OR NEW.state <> 'confirmed' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.state = NEW.state AND OLD.payload = NEW.payload THEN
        RETURN NEW;
    END IF;
    IF ref IS NULL OR ref !~ '^[0-9]{1,18}$' OR NOT EXISTS (
        SELECT 1 FROM http_exchanges x
        WHERE x.id = ref::bigint AND x.exploration_id = NEW.exploration_id
          AND x.status > 0 AND x.error_text = ''
          AND x.response_sha256 = COALESCE(NEW.payload->>'evidence_sha256', '')
    ) THEN
        RAISE EXCEPTION 'a confirmed fact must reference a stored HTTP response of its exploration (evidence_exchange_id + evidence_sha256)'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER trg_fact_evidence BEFORE INSERT OR UPDATE OF state, payload ON exploration_nodes
    FOR EACH ROW EXECUTE FUNCTION ghost_fact_evidence_check();
