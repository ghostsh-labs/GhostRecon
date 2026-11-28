
CREATE TABLE IF NOT EXISTS cases (
    slug TEXT PRIMARY KEY,
    case_type TEXT NOT NULL CHECK (case_type IN ('cti-campaign', 'client-surface')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    tags TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_indicators (
    case_slug TEXT NOT NULL REFERENCES cases(slug) ON DELETE CASCADE,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    PRIMARY KEY (case_slug, indicator_type, indicator_value, evidence_sha256)
);

CREATE INDEX IF NOT EXISTS case_indicators_match
    ON case_indicators (indicator_type, indicator_value, case_slug);

CREATE VIEW IF NOT EXISTS case_overlaps AS
SELECT a.indicator_type, a.indicator_value,
       a.case_slug AS left_case, b.case_slug AS right_case,
       a.evidence_sha256 AS left_evidence_sha256, b.evidence_sha256 AS right_evidence_sha256,
       a.artifact_id AS left_artifact, b.artifact_id AS right_artifact
FROM case_indicators a JOIN case_indicators b
  ON a.indicator_type = b.indicator_type AND a.indicator_value = b.indicator_value
 AND a.case_slug < b.case_slug;

PRAGMA user_version = 1;
