use super::*;
use serde::{Deserialize, Serialize};
use warden_analyzer::contracts;
use warden_sandbox::snapshot::{Leaf, Manifest};

#[derive(Serialize, Deserialize)]
pub(super) struct Receipt {
    pub id: String,
    pub lease: String,
    pub source: String,
    pub artifacts: Value,
    pub proofs: Value,
    pub ledger: String,
    pub isolation: String,
    pub proposal: Option<String>,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Publication {
    pub target: String,
    pub parent: String,
    pub commit: String,
    pub invalidate: BTreeSet<String>,
    pub receipt: Option<Receipt>,
}
pub(super) fn commit(
    work: &Path,
    parent: &str,
    files: &Manifest,
    old: &Manifest,
    source: &Path,
    msg: &str,
) -> Result<String> {
    let mut index = Vec::new();
    for p in snapshot::changed(old, files) {
        if let Some(Leaf { hash, executable }) = files.get(&p) {
            let bytes = fs::read(source.join(&p))?;
            ensure!(
                blake3::hash(&bytes).to_hex().as_str() == hash,
                "sealed file changed: {p}"
            );
            let oid = git::feed(
                git::command(work).args(["hash-object", "-w", "--stdin"]),
                &bytes,
            )?;
            let mode = if *executable { "100755" } else { "100644" };
            index.extend_from_slice(
                format!("{mode} {}\t{p}\0", std::str::from_utf8(&oid)?.trim()).as_bytes(),
            );
        } else {
            // Use the repository's hash width (SHA-1 or SHA-256).
            index.extend_from_slice(format!("0 {}\t{p}\0", "0".repeat(parent.len())).as_bytes());
        }
    }
    git::feed(
        git::command(work).args(["update-index", "-z", "--index-info"]),
        &index,
    )?;
    let tree = git::run(work, &["write-tree"])?;
    git::run(work, &["commit-tree", &tree, "-p", parent, "-m", msg])
}
impl Engine {
    pub(super) fn publish(&mut self, pubn: Publication) -> Result<Value> {
        ensure!(
            git::run(&self.root, &["rev-parse", "HEAD"])? == pubn.parent,
            "publication base advanced; resubmit"
        );
        let payload = serde_json::to_value(&pubn)?;
        audit(
            self.store.connection(),
            "publication.prepared",
            &pubn.target,
            &payload,
        )?;
        let merged = git::run(
            &self.root,
            &["merge", "--ff-only", "--no-edit", &pubn.commit],
        );
        if let Err(e) = merged {
            audit(
                self.store.connection(),
                "publication.aborted",
                &pubn.target,
                &payload,
            )?;
            return Err(e);
        }
        ensure!(
            git::run(&self.root, &["rev-parse", "HEAD"])? == pubn.commit,
            "publication head changed"
        );
        self.finish(&pubn)
    }
    pub(super) fn reconcile(&mut self) -> Result<()> {
        // Git and SQLite do not share a transaction. Journal the exact candidate
        // first; after restart only a commit actually reachable in Git may sign.
        let mut q=self.store.connection().prepare("SELECT p.payload_json FROM events p WHERE p.event_type='publication.prepared' AND NOT EXISTS
           (SELECT 1 FROM events e WHERE e.id>p.id AND e.event_type IN ('publication.finished','publication.aborted') AND json_extract(e.payload_json,'$.commit')=json_extract(p.payload_json,'$.commit')) ORDER BY p.id")?;
        let rows = q
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        for row in rows {
            let p: Publication = serde_json::from_str(&row)?;
            let status = git::command(&self.root)
                .args(["merge-base", "--is-ancestor", &p.commit, "HEAD"])
                .status()?;
            match status.code() {
                Some(0) => {
                    self.finish(&p)?;
                }
                Some(1) => {
                    audit(
                        self.store.connection(),
                        "publication.aborted",
                        &p.target,
                        &json!({"commit":p.commit}),
                    )?;
                }
                _ => anyhow::bail!("cannot reconcile Git publication {}", p.commit),
            }
        }
        Ok(())
    }
    fn finish(&mut self, p: &Publication) -> Result<Value> {
        let tx = self.store.connection().transaction()?;
        let ts = now_ms()?;
        for t in &p.invalidate {
            tx.execute("UPDATE attestations SET valid=0 WHERE target_id=?", [t])?;
            tx.execute("UPDATE leases SET status='invalidated',updated_at_ms=? WHERE target_id=? AND status IN ('active','verifying','pending_human','suspended_spin_loop')",params![ts,t])?;
            tx.execute("UPDATE contract_proposals SET status='rejected' WHERE target_id=? AND status='pending_human' AND proposal_id IS NOT ?",
                params![t,p.receipt.as_ref().and_then(|r|r.proposal.as_deref())])?;
        }
        let result = if let Some(r) = &p.receipt {
            if let Some(id) = &r.proposal {
                ensure!(tx.execute("UPDATE contract_proposals SET status='approved',approved_by='warden-human',approved_at_ms=? WHERE proposal_id=? AND status='pending_human'",params![ts,id])?==1,"proposal no longer pending");
            }
            tx.execute("UPDATE contract_proposals SET status='rejected' WHERE lease_id=? AND status='pending_human'",[&r.lease])?;
            tx.execute("UPDATE leases SET status='verified',updated_at_ms=?,spin_count=0,spin_fingerprint=NULL WHERE lease_id=?",params![ts,r.lease])?;
            tx.execute("INSERT INTO attestations(attestation_id,target_id,source_tree_hash,artifact_hashes_json,gate_proofs_json,contract_lock_hash,isolation_level,created_at_ms,commit_oid,lease_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                params![r.id,p.target,r.source,r.artifacts.to_string(),r.proofs.to_string(),r.ledger,r.isolation,ts,p.commit,r.lease])?;
            json!({"status":"verified","attestation_id":r.id,"commit":p.commit,"source_tree_hash":r.source,"artifact_hashes":r.artifacts,"gate_proofs":r.proofs,"isolation_level":r.isolation,"contract_lock_hash":r.ledger})
        } else {
            json!({"status":"rolled_back","commit":p.commit,"invalidated":p.invalidate})
        };
        audit(&tx, "publication.finished", &p.target, &result)?;
        tx.commit()?;
        Ok(result)
    }
    pub(super) fn rollback(&mut self, name: &str) -> Result<Value> {
        let (plan, _) = plan(&self.root)?;
        target(&plan, name)?;
        let invalid = descendants(&plan, [name.to_owned()]);
        let head = git::run(&self.root, &["rev-parse", "HEAD"])?;
        let tmp = tempfile::tempdir_in(self.root.join(".warden"))?;
        let work = git::Worktree::add(&self.root, tmp.path().join("rollback"), &head)?;
        let mut q = self.store.connection().prepare(
            "SELECT target_id,commit_oid FROM attestations WHERE valid=1 ORDER BY rowid DESC",
        )?;
        let rows = q
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        let mut any = false;
        for (t, oid) in rows.into_iter().filter(|(t, _)| invalid.contains(t)) {
            any = true;
            // Reverse each signed patch in isolation. Keep ledger entries owned
            // by independent targets that were signed after this commit.
            let parent = format!("{oid}^");
            let current = read_ledger(&work.path, "WORKTREE")?;
            let before = read_ledger(&work.path, &parent)?;
            let after = read_ledger(&work.path, &oid)?;
            let mut ledger = current;
            for key in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
                let old = serde_json::to_value(before.get(key))?;
                let new = serde_json::to_value(after.get(key))?;
                if old != new {
                    ensure!(
                        serde_json::to_value(ledger.get(key))? == new,
                        "rollback contract conflict: {key}"
                    );
                    if let Some(c) = before.get(key) {
                        ledger.insert(key.clone(), c.clone());
                    } else {
                        ledger.remove(key);
                    }
                }
            }
            let patch = git::bytes(
                &work.path,
                &["diff", "--no-renames", "--binary", &oid, &parent, "--", "."],
            )?;
            if !patch.is_empty() {
                git::feed(
                    git::command(&work.path).args([
                        "apply",
                        "--index",
                        "--exclude=.warden/contracts.lock",
                        "--allow-empty",
                        "-",
                    ]),
                    &patch,
                )
                .with_context(|| format!("rollback conflicts with later changes to {t}"))?;
            }
            let path = work.path.join(".warden/contracts.lock");
            if ledger.is_empty()
                && before.is_empty()
                && !git::command(&work.path)
                    .args([
                        "cat-file",
                        "-e",
                        &format!("{parent}:.warden/contracts.lock"),
                    ])
                    .output()?
                    .status
                    .success()
            {
                if path.exists() {
                    fs::remove_file(&path)?;
                    git::run(
                        &work.path,
                        &["update-index", "--remove", ".warden/contracts.lock"],
                    )?;
                }
            } else {
                fs::write(&path, contracts::encode(&ledger)?)?;
                git::run(&work.path, &["add", "-f", "--", ".warden/contracts.lock"])?;
            }
        }
        if !any {
            let active:bool=self.store.connection().query_row("SELECT EXISTS(SELECT 1 FROM leases WHERE target_id=? AND status IN ('active','pending_human','suspended_spin_loop'))",[name],|r|r.get(0))?;
            ensure!(active, "nothing to roll back for {name}");
        }
        let tree = git::run(&work.path, &["write-tree"])?;
        let oid = git::run(
            &work.path,
            &[
                "commit-tree",
                &tree,
                "-p",
                &head,
                "-m",
                &format!("Warden rollback {name}"),
            ],
        )?;
        self.publish(Publication {
            target: name.into(),
            parent: head,
            commit: oid,
            invalidate: invalid,
            receipt: None,
        })
    }
}
fn read_ledger(work: &Path, rev: &str) -> Result<contracts::Ledger> {
    let b = if rev == "WORKTREE" {
        super::verify::optional_file(&work.join(".warden/contracts.lock"))?
    } else if git::bytes(work, &["ls-tree", rev, "--", ".warden/contracts.lock"])?.is_empty() {
        None
    } else {
        Some(git::bytes(
            work,
            &["show", &format!("{rev}:.warden/contracts.lock")],
        )?)
    };
    contracts::decode(b.as_deref())
}
