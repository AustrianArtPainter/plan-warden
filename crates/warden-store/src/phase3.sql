ALTER TABLE action_cache ADD COLUMN action_id TEXT;
ALTER TABLE action_cache ADD COLUMN proof_json TEXT;
CREATE INDEX cache_candidates ON action_cache(action_id,created_at_ms DESC);
CREATE INDEX gate_events ON events(target_id,event_type,id);
PRAGMA user_version=3;
