CREATE TABLE program_registry (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (btrim(name) <> ''),
    membership_revision bigint NOT NULL DEFAULT 0
);
CREATE TABLE program_references (
    program_id bigint NOT NULL REFERENCES program_registry(id),
    platform text NOT NULL CHECK (platform <> '' AND platform = lower(btrim(platform))),
    reference text NOT NULL CHECK (reference <> '' AND reference = btrim(reference)),
    is_primary boolean NOT NULL,
    verified_by text NOT NULL CHECK (btrim(verified_by) <> ''),
    verified_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (platform, reference)
);
CREATE UNIQUE INDEX program_primary_reference ON program_references(program_id) WHERE is_primary;
ALTER TABLE companies ADD COLUMN program_id bigint REFERENCES program_registry(id);

CREATE TABLE program_link_history (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_id bigint NOT NULL,
    company_id bigint NOT NULL,
    previous_program_id bigint REFERENCES program_registry(id),
    program_id bigint NOT NULL REFERENCES program_registry(id),
    verified_by text NOT NULL CHECK (btrim(verified_by) <> ''),
    linked_at timestamptz NOT NULL DEFAULT now()
);
CREATE VIEW verified_program_findings AS
SELECT c.program_id, c.id AS company_id, t.id AS task_id, n.id AS finding_id
FROM companies c JOIN tasks t ON t.company_id=c.id
JOIN explorations e ON e.task_id=t.id JOIN exploration_nodes n ON n.exploration_id=e.id
WHERE c.program_id IS NOT NULL AND n.kind='finding';

CREATE TABLE finding_check_queue (
    finding_id bigint PRIMARY KEY REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    program_id bigint NOT NULL REFERENCES program_registry(id),
    queued_at timestamptz NOT NULL DEFAULT now()
);
