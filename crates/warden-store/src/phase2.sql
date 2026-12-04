-- Preserve historical leases (and proposal foreign keys) across reacquisition.
CREATE TABLE leases_new (
 lease_id TEXT PRIMARY KEY NOT NULL, target_id TEXT NOT NULL, holder TEXT NOT NULL,
 worktree_path TEXT NOT NULL, scope_write_json TEXT NOT NULL, base_tree_hash TEXT NOT NULL,
 status TEXT NOT NULL, spin_fingerprint TEXT, spin_count INTEGER NOT NULL DEFAULT 0,
 created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
 base_commit TEXT, plan_hash TEXT
);
INSERT INTO leases_new SELECT *,NULL,NULL FROM leases;
DROP TABLE leases;
ALTER TABLE leases_new RENAME TO leases;
CREATE UNIQUE INDEX active_target ON leases(target_id)
 WHERE status IN ('active','verifying','pending_human','suspended_spin_loop');
ALTER TABLE contract_proposals ADD COLUMN challenge TEXT;
ALTER TABLE contract_proposals ADD COLUMN review_commit TEXT;
ALTER TABLE attestations ADD COLUMN commit_oid TEXT;
ALTER TABLE attestations ADD COLUMN lease_id TEXT REFERENCES leases(lease_id);
PRAGMA user_version=2;
