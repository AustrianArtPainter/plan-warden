//! Durable state owned by the daemon's single database worker.
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Store(Connection);

pub fn now_ms() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

#[derive(Serialize)]
pub struct Event {
    pub id: i64,
    pub ts_ms: i64,
    pub event_type: String,
    pub target_id: Option<String>,
    pub actor: String,
    pub payload: Value,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA busy_timeout=5000; PRAGMA foreign_keys=OFF; PRAGMA recursive_triggers=ON;",
        )?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        ensure!(
            mode.eq_ignore_ascii_case("wal"),
            "SQLite refused WAL mode ({mode})"
        );
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        let tx = conn.transaction()?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => tx.execute_batch(include_str!("schema.sql"))?,
            1..=4 => (),
            _ => anyhow::bail!("unsupported database schema version {version}"),
        }
        if version < 2 {
            tx.execute_batch(include_str!("phase2.sql"))?;
            ensure!(
                !tx.prepare("PRAGMA foreign_key_check")?.exists([])?,
                "invalid lease references during migration"
            );
        }
        if version < 3 {
            tx.execute_batch(include_str!("phase3.sql"))?;
        }
        if version < 4 {
            tx.execute_batch(include_str!("phase6.sql"))?;
        }
        tx.commit()?;
        conn.execute_batch("PRAGMA foreign_keys=ON")?;
        Ok(Self(conn))
    }

    pub fn connection(&mut self) -> &mut Connection {
        &mut self.0
    }

    /// All previously live leases have lost their owner. Audit their transition
    /// in the same transaction so repeated crashes cannot split or duplicate it.
    pub fn recover(&mut self) -> Result<()> {
        let tx = self.0.transaction()?;
        let ts = now_ms()?;
        tx.execute(
            "INSERT INTO events(ts_ms,event_type,target_id,actor,payload_json)
            SELECT ?1,'lease.interrupted',target_id,'wardend',
                   json_object('lease_id',lease_id,'previous_status',status)
            FROM leases WHERE status IN ('active','verifying') ORDER BY lease_id",
            [ts],
        )?;
        let changed = tx.execute(
            "UPDATE leases SET status='interrupted',updated_at_ms=?1
            WHERE status IN ('active','verifying')",
            [ts],
        )?;
        tx.execute(
            "INSERT INTO events(ts_ms,event_type,actor,payload_json)
            VALUES (?1,'daemon.started','wardend',?2)",
            params![ts, json!({"interrupted_leases":changed}).to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn append(&mut self, kind: &str, actor: &str, payload: &Value) -> Result<i64> {
        self.0
            .prepare_cached(
                "INSERT INTO events(ts_ms,event_type,target_id,actor,payload_json)
            VALUES (?1,?2,?3,?4,?5)",
            )?
            .execute(params![
                now_ms()?,
                kind,
                payload["target_id"].as_str(),
                actor,
                payload.to_string()
            ])?;
        Ok(self.0.last_insert_rowid())
    }

    pub fn status(&self) -> Result<Value> {
        let mut status=self.0.query_row("SELECT
            (SELECT count(*) FROM events),(SELECT coalesce(max(id),0) FROM events),
            (SELECT count(*) FROM leases WHERE status IN ('active','verifying')),
            (SELECT count(*) FROM leases WHERE status='interrupted'),
            (SELECT count(*) FROM action_cache),(SELECT count(*) FROM attestations WHERE valid=1),
            (SELECT count(*) FROM contract_proposals WHERE status='pending_human') + (SELECT count(*) FROM plan_proposals WHERE status='pending_human')", [], |r| {
            Ok(json!({"pid":std::process::id(),"event_count":r.get::<_,i64>(0)?,"last_event_id":r.get::<_,i64>(1)?,
                "active_leases":r.get::<_,i64>(2)?,"interrupted_leases":r.get::<_,i64>(3)?,
                "cache_entries":r.get::<_,i64>(4)?,"valid_attestations":r.get::<_,i64>(5)?,
                "pending_proposals":r.get::<_,i64>(6)?}))
        })?;
        use rusqlite::OptionalExtension;
        let proof:Option<(String,String)>=self.0.query_row("SELECT isolation_level,gate_proofs_json FROM attestations ORDER BY rowid DESC LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let (level, gates) = match proof {
            Some((l, g)) => (Some(l), serde_json::from_str::<Vec<Value>>(&g)?),
            None => (None, vec![]),
        };
        status["isolation_level"] = json!(level);
        status["readset_mode"] = json!(if gates.is_empty() {
            None
        } else if gates.iter().all(|g| g["readset_mode"] == "dynamic") {
            Some("dynamic")
        } else {
            Some("static_fallback")
        });
        status["isolation_reason"] = gates
            .iter()
            .find_map(|g| g["isolation_reason"].as_str())
            .map_or(Value::Null, |v| json!(v));
        // A blocked or running verification may be newer than the last receipt.
        let running:Option<String>=self.0.query_row("SELECT payload_json FROM events WHERE event_type IN ('gate.started','gate.finished') AND id>(SELECT coalesce(max(id),0) FROM events WHERE event_type='publication.finished') ORDER BY id DESC LIMIT 1",[],|r|r.get(0)).optional()?;
        if let Some(raw) = running {
            let gate: Value = serde_json::from_str(&raw)?;
            for key in ["isolation_level", "isolation_reason", "readset_mode"] {
                status[key] = gate[key].clone();
            }
        }
        Ok(status)
    }

    pub fn proposals(&self) -> Result<Vec<Value>> {
        let mut stmt = self.0.prepare("SELECT proposal_id,target_id,lease_id,status,created_at_ms,challenge,impacted_contracts_json,symbol_diff_json,required_regressions_json,review_commit FROM contract_proposals ORDER BY created_at_ms,proposal_id")?;
        let mut rows = stmt.query([])?;
        let mut proposals = Vec::new();
        while let Some(r) = rows.next()? {
            proposals.push(json!({
                "proposal_type":"contract","proposal_id":r.get::<_,String>(0)?, "target_id":r.get::<_,String>(1)?,
                "lease_id":r.get::<_,String>(2)?, "status":r.get::<_,String>(3)?,
                "created_at_ms":r.get::<_,i64>(4)?, "challenge":r.get::<_,Option<String>>(5)?,
                "impacted_contracts":serde_json::from_str::<Value>(&r.get::<_,String>(6)?)?,
                "symbol_diff":serde_json::from_str::<Value>(&r.get::<_,String>(7)?)?,
                "required_regressions":serde_json::from_str::<Value>(&r.get::<_,String>(8)?)?,
                "review_commit":r.get::<_,Option<String>>(9)?
            }));
        }
        let mut plans = self.0.prepare("SELECT proposal_id,yaml,yaml_blake3,rationale,challenge,status,created_at_ms FROM plan_proposals ORDER BY created_at_ms,proposal_id")?;
        let mut rows = plans.query([])?;
        while let Some(r) = rows.next()? {
            proposals.push(json!({"proposal_type":"plan","proposal_id":r.get::<_,String>(0)?,
                "yaml":r.get::<_,String>(1)?,"yaml_blake3":r.get::<_,String>(2)?,"rationale":r.get::<_,String>(3)?,
                "challenge":r.get::<_,String>(4)?,"status":r.get::<_,String>(5)?,"created_at_ms":r.get::<_,i64>(6)?}));
        }
        Ok(proposals)
    }

    pub fn receipt(&self, id: &str) -> Result<Value> {
        let raw: String = self.0.query_row(
            "SELECT json_object('attestation_id',attestation_id,'target_id',target_id,'valid',valid,
                'lease_id',lease_id,'source_tree_hash',source_tree_hash,'artifact_hashes',json(artifact_hashes_json),
                'gate_proofs',json(gate_proofs_json),'contract_lock_hash',contract_lock_hash,
                'isolation_level',isolation_level,'created_at_ms',created_at_ms,'commit',commit_oid)
             FROM attestations WHERE attestation_id=?1 OR target_id=?1
             ORDER BY (attestation_id=?1) DESC,rowid DESC LIMIT 1",
            [id], |r| r.get(0))?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn advisories(&self, receipt: Option<&str>, lease: Option<&str>) -> Result<Vec<Value>> {
        let mut stmt = self.0.prepare(
            "SELECT ts_ms,event_type,json_extract(payload_json,'$.text') FROM events
             WHERE actor='advisory' AND event_type IN ('advisory.suggestion','advisory.error') AND (
                json_extract(payload_json,'$.context.viewed_attestation.attestation_id')=?1 OR
                json_extract(payload_json,'$.context.lease_id')=?2 OR
                json_extract(payload_json,'$.context.proposal_id') IN
                   (SELECT proposal_id FROM contract_proposals WHERE lease_id=?2))
             ORDER BY id DESC LIMIT 16",
        )?;
        let rows = stmt.query_map(params![receipt,lease], |r| {
            Ok(json!({"ts_ms":r.get::<_,i64>(0)?,"type":r.get::<_,String>(1)?,"text":r.get::<_,String>(2)?}))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    pub fn dashboard(&mut self) -> Result<Value> {
        fn list(db: &Connection, sql: &str) -> Result<Vec<Value>> {
            let mut stmt = db.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.map(|s| Ok(serde_json::from_str(&s?)?)).collect()
        }
        let tx = self.0.transaction()?;
        let leases = list(
            &tx,
            "SELECT json_object('lease_id',lease_id,'target_id',target_id,'status',status,'worktree_path',worktree_path,'spin_count',spin_count) FROM leases ORDER BY rowid DESC",
        )?;
        let gates = list(
            &tx,
            "WITH submissions AS (
                 SELECT target_id,max(id) AS start FROM events WHERE event_type='snapshot.frozen' GROUP BY target_id
             ), latest AS (
                 SELECT max(e.id) AS id FROM events e JOIN submissions s ON s.target_id=e.target_id AND e.id>s.start
                 WHERE e.event_type IN ('gate.dispatched','gate.finished','gate.started','gate.failed','gate.cancelled') AND e.actor='wardend'
                 GROUP BY e.target_id,json_extract(e.payload_json,'$.gate_id')
             ) SELECT json_set(payload_json,'$.event_id',id,'$.target_id',target_id,'$.state',substr(event_type,6))
               FROM events JOIN latest USING(id) ORDER BY id",
        )?;
        let receipts = list(
            &tx,
            "SELECT json_object('attestation_id',attestation_id,'target_id',target_id,'valid',valid,'isolation_level',isolation_level) FROM attestations ORDER BY rowid DESC",
        )?;
        let cursor: i64 =
            tx.query_row("SELECT coalesce(max(id),0) FROM events", [], |r| r.get(0))?;
        tx.commit()?;
        Ok(
            json!({"leases":leases,"gate_states":gates,"attestations":receipts,"proposals":self.proposals()?,"cursor":cursor}),
        )
    }
    pub fn events_after(&self, cursor: i64) -> Result<Vec<Event>> {
        let mut stmt = self.0.prepare_cached(
            "SELECT id,ts_ms,event_type,target_id,actor,payload_json
            FROM events WHERE id>?1 ORDER BY id LIMIT 64",
        )?;
        let mut rows = stmt.query([cursor])?;
        let mut events = Vec::new();
        while let Some(r) = rows.next()? {
            events.push(Event {
                id: r.get(0)?,
                ts_ms: r.get(1)?,
                event_type: r.get(2)?,
                target_id: r.get(3)?,
                actor: r.get(4)?,
                payload: serde_json::from_str(&r.get::<_, String>(5)?)?,
            });
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_pragmas_and_append_only_audit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(&dir.path().join("warden.db"))?;
        let conn = &store.0;
        let journal: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        assert_eq!(journal, "wal");
        for (pragma, want) in [
            ("synchronous", 1),
            ("busy_timeout", 5000),
            ("foreign_keys", 1),
        ] {
            let actual: i64 = conn.pragma_query_value(None, pragma, |r| r.get(0))?;
            assert_eq!(actual, want, "{pragma}");
        }
        let tables = conn.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?
            .query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            tables,
            [
                "action_cache",
                "attestations",
                "contract_proposals",
                "events",
                "leases",
                "plan_authority",
                "plan_proposals"
            ]
        );
        let id = store.append("hook", "hook", &json!({"source":"test"}))?;
        for sql in [
            "UPDATE events SET actor='changed' WHERE id=?1",
            "DELETE FROM events WHERE id=?1",
            "INSERT OR REPLACE INTO events SELECT * FROM events WHERE id=?1",
        ] {
            let error = store.0.execute(sql, [id]).unwrap_err();
            assert!(error.to_string().contains("append-only"), "{error}");
        }
        assert_eq!(store.events_after(0)?[0].payload["source"], "test");
        Ok(())
    }

    #[test]
    fn recovery_rolls_back_as_a_unit_on_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut s = Store::open(&dir.path().join("warden.db"))?;
        s.0.execute_batch("INSERT INTO leases(lease_id,target_id,holder,worktree_path,scope_write_json,base_tree_hash,status,created_at_ms,updated_at_ms)
            VALUES ('l','t','a','w','[]','h','verifying',1,1);
            CREATE TRIGGER fail_start BEFORE INSERT ON events WHEN NEW.event_type='daemon.started'
            BEGIN SELECT RAISE(ABORT,'simulated failure'); END;")?;
        assert!(s.recover().is_err());
        assert_eq!(s.status()?["active_leases"], 1);
        assert!(s.events_after(0)?.is_empty());
        s.0.execute_batch("DROP TRIGGER fail_start")?;
        s.recover()?;
        s.recover()?;
        assert_eq!(
            s.events_after(0)?
                .iter()
                .filter(|e| e.event_type == "lease.interrupted")
                .count(),
            1
        );
        Ok(())
    }
}
