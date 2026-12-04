CREATE TABLE plan_proposals (
    proposal_id TEXT PRIMARY KEY,
    yaml TEXT NOT NULL, yaml_blake3 TEXT NOT NULL, rationale TEXT NOT NULL,
    base_revision TEXT NOT NULL, challenge TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending_human','applying','approved','rejected')),
    created_at_ms INTEGER NOT NULL, approved_by TEXT, approved_at_ms INTEGER
);
-- Only repositories enrolled in the signed workflow have an anchor row.
CREATE TABLE plan_authority (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision TEXT NOT NULL);
PRAGMA user_version=4;
