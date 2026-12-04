CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    target_id TEXT,
    actor TEXT NOT NULL,
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json))
);
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;
CREATE TABLE leases (
    lease_id TEXT PRIMARY KEY NOT NULL,
    target_id TEXT NOT NULL UNIQUE,
    holder TEXT NOT NULL,
    worktree_path TEXT NOT NULL,
    scope_write_json TEXT NOT NULL,
    base_tree_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    spin_fingerprint TEXT,
    spin_count INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE action_cache (
    cache_key TEXT PRIMARY KEY NOT NULL,
    gate_id TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    stdout_hash TEXT NOT NULL,
    artifact_hashes_json TEXT NOT NULL,
    read_set_json TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE TABLE attestations (
    attestation_id TEXT PRIMARY KEY NOT NULL,
    target_id TEXT NOT NULL,
    source_tree_hash TEXT NOT NULL,
    artifact_hashes_json TEXT NOT NULL,
    gate_proofs_json TEXT NOT NULL,
    contract_lock_hash TEXT NOT NULL,
    isolation_level TEXT NOT NULL CHECK(isolation_level IN ('kernel_strict','os_profile','worktree_diff_only')),
    valid INTEGER NOT NULL DEFAULT 1 CHECK(valid IN (0,1)),
    created_at_ms INTEGER NOT NULL
);
CREATE TABLE contract_proposals (
    proposal_id TEXT PRIMARY KEY NOT NULL,
    target_id TEXT NOT NULL,
    lease_id TEXT NOT NULL REFERENCES leases(lease_id),
    impacted_contracts_json TEXT NOT NULL,
    symbol_diff_json TEXT NOT NULL,
    required_regressions_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending_human','approved','rejected')),
    approved_by TEXT,
    approved_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL
);
PRAGMA user_version=1;
