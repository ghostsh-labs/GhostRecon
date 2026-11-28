-- Dedup Phase B1: fingerprints, cached comparisons, per-finding check results and
-- retry state. Observation only: nothing here changes acceptance or export.
-- No receipts, cookies, headers, excerpts or response bodies are stored: only the
-- embedding of the redacted text and metadata about how it was built.

CREATE TABLE finding_fingerprints (
    finding_id bigint PRIMARY KEY REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    program_id bigint NOT NULL REFERENCES program_registry(id),
    embedding vector(768) NOT NULL,
    model_name text NOT NULL CHECK (btrim(model_name) <> ''),
    model_version text NOT NULL CHECK (btrim(model_version) <> ''),
    model_digest text NOT NULL CHECK (btrim(model_digest) <> ''),
    redaction_version text NOT NULL CHECK (btrim(redaction_version) <> ''),
    input_digest text NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
    computed_at timestamptz NOT NULL
);
CREATE INDEX finding_fingerprints_candidates
    ON finding_fingerprints(program_id, model_version, redaction_version);

CREATE TABLE finding_comparisons (
    subject_finding_id bigint NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    candidate_finding_id bigint NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    program_id bigint NOT NULL REFERENCES program_registry(id),
    cosine_score real NOT NULL CHECK (cosine_score BETWEEN -1 AND 1),
    model_version text NOT NULL,
    redaction_version text NOT NULL,
    program_revision_at_compute bigint NOT NULL,
    computed_at timestamptz NOT NULL,
    PRIMARY KEY (subject_finding_id, candidate_finding_id, model_version, redaction_version),
    CHECK (subject_finding_id <> candidate_finding_id)
);
CREATE INDEX finding_comparisons_program_subject ON finding_comparisons(program_id, subject_finding_id);
CREATE INDEX finding_comparisons_candidate ON finding_comparisons(candidate_finding_id);

-- One row per completed check. Needed because a check with no candidate above the
-- 0.70 storage floor leaves no comparison row to carry its revision stamp.
CREATE TABLE finding_check_results (
    finding_id bigint NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    program_id bigint NOT NULL REFERENCES program_registry(id),
    model_version text NOT NULL,
    redaction_version text NOT NULL,
    program_revision_at_compute bigint NOT NULL,
    candidates_compared integer NOT NULL CHECK (candidates_compared >= 0),
    max_score real CHECK (max_score BETWEEN -1 AND 1),
    thresholds_version text NOT NULL,
    would_advise boolean NOT NULL,
    would_hold boolean NOT NULL,
    completed_at timestamptz NOT NULL,
    PRIMARY KEY (finding_id, model_version, redaction_version)
);

ALTER TABLE finding_check_queue
    ADD COLUMN state text NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'waiting_service', 'failed', 'sanitized_needed')),
    ADD COLUMN attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    ADD COLUMN next_attempt_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN last_error text,
    ADD COLUMN service_unavailable_since timestamptz,
    ADD COLUMN missing_fields text[];
CREATE INDEX finding_check_queue_due ON finding_check_queue(next_attempt_at, finding_id)
    WHERE state IN ('queued', 'waiting_service');

-- Stale = computed under an older program membership, or the finding has since moved
-- to another program. Reported only; nothing enforces it in Phase B.
CREATE VIEW finding_comparison_status AS
SELECT c.*, p.membership_revision AS program_revision_now,
       (c.program_revision_at_compute < p.membership_revision) AS stale
FROM finding_comparisons c JOIN program_registry p ON p.id = c.program_id;

CREATE VIEW finding_check_status AS
SELECT r.*, p.membership_revision AS program_revision_now,
       (r.program_revision_at_compute < p.membership_revision
        OR v.program_id IS DISTINCT FROM r.program_id) AS stale
FROM finding_check_results r
JOIN program_registry p ON p.id = r.program_id
LEFT JOIN verified_program_findings v ON v.finding_id = r.finding_id;
