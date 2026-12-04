use super::{
    publication::{Publication, Receipt, commit},
    *,
};
use std::collections::BTreeMap;
use warden_analyzer::{
    Changes,
    contracts::{self, Regression},
};
use warden_core::plan::{Gate, contains_path};
use warden_sandbox::{gate::Proof, snapshot::Manifest};

pub(super) fn optional_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn analyze(base: &Path, old: &Manifest, source: &Path, new: &Manifest) -> Result<Changes> {
    let mut diff = Changes::default();
    for p in snapshot::changed(old, new) {
        let before = old.get(&p).map(|_| fs::read(base.join(&p))).transpose()?;
        let after = new.get(&p).map(|_| fs::read(source.join(&p))).transpose()?;
        diff.add(&p, before.as_deref(), after.as_deref())?;
    }
    Ok(diff)
}
fn replace(source: Option<&Path>, root: &Path, p: &str) -> Result<()> {
    let dst = root.join(p);
    if snapshot::regular(root, p)?.is_some() {
        snapshot::permissions(&dst, true, false)?;
        fs::remove_file(&dst)?;
    }
    if let Some(src) = source {
        snapshot::copy_file(src, &dst, false)?;
    }
    Ok(())
}
fn regressions(ledger: &contracts::Ledger, impacted: &[String]) -> Vec<(String, Vec<Gate>)> {
    let mut groups = Vec::new();
    for key in impacted {
        let c = &ledger[key];
        let mut gates = Vec::new();
        for (i, r) in c.regression_gates.iter().enumerate() {
            let g = match r {
                Regression::Gate(g) => g.clone(),
                Regression::Command(cmd) => Gate {
                    id: format!("regression-{i}"),
                    cmd: cmd.clone(),
                    depends_on: vec![],
                    inputs_from: vec![],
                    outputs: vec![],
                    network: false,
                    deterministic: false,
                    runtime: None,
                    timeout_ms: None,
                },
            };
            gates.push(g);
        }
        groups.push((key.clone(), gates));
    }
    groups
}
impl Engine {
    pub(super) fn submit(
        &mut self,
        lease_id: &str,
        approval: Option<(&str, &str)>,
    ) -> Result<Value> {
        let l = self.lease(lease_id)?;
        ensure!(
            matches!(l.status.as_str(), "active" | "pending_human"),
            "lease is {}",
            l.status
        );
        let (plan, plan_hash) = plan(&self.root)?;
        ensure!(
            l.plan == plan_hash,
            "plan changed since lease acquisition; reacquire"
        );
        let t = target(&plan, &l.target)?;
        deps(self.store.connection(), t)?;
        let runs = self.root.join(".warden/runs");
        fs::create_dir_all(&runs)?;
        let temp = tempfile::Builder::new()
            .prefix("verify-")
            .tempdir_in(&runs)?;
        let submitted = temp.path().join("submitted");
        let freeze_started = std::time::Instant::now();
        let candidate = snapshot::freeze(&l.work, &submitted, &all_outputs(&plan))?;
        audit(
            self.store.connection(),
            "snapshot.frozen",
            &t.id,
            &json!({"lease_id":l.id,"elapsed_us":freeze_started.elapsed().as_micros(),"source_files":candidate.len()}),
        )?;
        let _submitted_seal = snapshot::DirectorySeal::new(&submitted)?;
        let base = self.root.join(".warden/bases").join(&l.id);
        let original = snapshot::inspect(&base)?;
        ensure!(
            snapshot::merkle(&original) == l.base_hash,
            "lease baseline corrupted"
        );
        let paths = snapshot::changed(&original, &candidate);
        for p in &paths {
            ensure!(
                t.scope.write.iter().any(|s| contains_path(s, p)),
                "ScopeViolation: {p}"
            );
        }
        let head = git::run(&self.root, &["rev-parse", "HEAD"])?;
        let repo = self.root.clone();
        let checkout = || git::Worktree::add(&repo, temp.path().join("integration"), &head);
        let work = if head != l.base || !paths.is_empty() {
            Some(checkout()?)
        } else {
            None
        };
        // A lease at HEAD already supplies the exact sealed execution tree.
        // Only integrate a second tree when another publication advanced HEAD.
        let (source, old, tree, _integration_seal) = if head == l.base {
            (submitted, original, candidate, None)
        } else {
            let source = temp.path().join("source");
            let old = snapshot::freeze(
                &work.as_ref().context("missing integration worktree")?.path,
                &source,
                &all_outputs(&plan),
            )?;
            let mut tree = old.clone();
            for p in &paths {
                ensure!(original.get(p) == old.get(p), "lease base conflict: {p}");
                let file = candidate.get(p).map(|_| submitted.join(p));
                replace(file.as_deref(), &source, p)?;
                if let Some(v) = candidate.get(p) {
                    tree.insert(p.clone(), v.clone());
                } else {
                    tree.remove(p);
                }
            }
            let seal = snapshot::DirectorySeal::new(&source)?;
            (source, old, tree, Some(seal))
        };
        // Without a checkout, the submitted sealed tree equals the parent baseline.
        let baseline = work.as_ref().map_or(source.as_path(), |w| &w.path);
        let commit_candidate = |files: &Manifest, dir: &Path, message: &str| -> Result<String> {
            if files == &old {
                // Keep an independent receipt commit while reusing the exact parent tree.
                return git::run(
                    &repo,
                    &[
                        "commit-tree",
                        &format!("{head}^{{tree}}"),
                        "-p",
                        &head,
                        "-m",
                        message,
                    ],
                );
            }
            let late_work;
            let work = match &work {
                Some(work) => work,
                None => {
                    late_work = checkout()?;
                    &late_work
                }
            };
            commit(&work.path, &head, files, &old, dir, message)
        };
        let lock = ".warden/contracts.lock";
        ensure!(
            optional_file(&self.root.join(lock))? == optional_file(&source.join(lock))?,
            "commit the trusted contracts.lock before verification"
        );
        let mut ledger = contracts::decode(optional_file(&source.join(lock))?.as_deref())?;
        let source_hash = snapshot::merkle(&tree);
        let preflight = |engine: &mut Self,
                         changes: &Changes,
                         failure: &anyhow::Error|
         -> Result<Option<Value>> {
            let impacted = contracts::impacts(&ledger, &paths, &changes.symbols);
            if approval.is_some() || (impacted.is_empty() && !t.require_human) {
                return Ok(None);
            }
            let groups = regressions(&ledger, &impacted);
            let binding = blake3::hash(&serde_json::to_vec(&json!([
                "failed",
                l.id,
                head,
                plan_hash,
                source_hash,
                impacted,
                groups
            ]))?)
            .to_hex()
            .to_string();
            let review = commit_candidate(&tree, &source, "Warden review of blocked candidate")?;
            let proposal = engine.pending(
                &l,
                &binding,
                &impacted,
                &json!(changes.symbols),
                &json!(groups),
                &review,
            )?;
            audit(
                engine.store.connection(),
                "proposal.gate_failed",
                &t.id,
                &json!({"proposal_id":proposal["proposal_id"],"error":failure.to_string()}),
            )?;
            Ok(Some(proposal))
        };
        let diff = match analyze(baseline, &old, &source, &tree) {
            Ok(d) => d,
            Err(e) => {
                let changes = Changes::default();
                if let Some(p) = preflight(self, &changes, &e)? {
                    return Ok(p);
                }
                return self.failed(&l, &changes, e);
            }
        };
        let packages = warden_sandbox::dependencies::Packages::capture(&self.root, temp.path())?
            .map(std::sync::Arc::new);
        audit(
            self.store.connection(),
            "snapshot.packages",
            &t.id,
            &json!({"lease_id":l.id,"mode":packages.as_ref().map(|p|p.mode)}),
        )?;
        let objects = self.root.join(".warden/cas");
        fs::create_dir_all(&objects)?;
        self.store.connection().execute(
            "UPDATE leases SET status='verifying',updated_at_ms=? WHERE lease_id=?",
            params![now_ms()?, l.id],
        )?;
        let database = self.root.join(".warden/warden.db");
        let pool = self.pool.clone();
        let changes = self.changes.clone();
        let evidence = |root: &Path, tree: &Manifest, scope: &[String]| warden_runner::Evidence {
            root: root.into(),
            tree: std::sync::Arc::new(tree.clone()),
            packages: packages.clone(),
            db: database.clone(),
            target: t.id.clone(),
            lease: l.id.clone(),
            objects: objects.clone(),
            scope: scope.to_vec(),
            pool: pool.clone(),
            changes: changes.clone(),
        };
        let runtime = tokio::runtime::Handle::current();
        let mut proofs = match runtime.block_on(warden_runner::execute_until_cancelled(
            evidence(&source, &tree, &t.scope.write),
            &t.gates,
            true,
            &self.shutdown,
        )) {
            Ok(proofs) => proofs,
            Err(e) => {
                if self.shutdown.is_cancelled() {
                    return self.failed(&l, &diff, e);
                }
                if let Some(p) = preflight(self, &diff, &e)? {
                    return Ok(p);
                }
                return self.failed(&l, &diff, e);
            }
        };
        let result = (|| -> Result<Value> {
            let mut artifacts = BTreeMap::new();
            let mut modes = BTreeMap::new();
            for proof in &proofs {
                for (p, hash) in &proof.artifact_hashes {
                    let mode = *proof
                        .artifact_executable
                        .get(p)
                        .context("missing output mode")?;
                    ensure!(
                        modes.insert(p.clone(), mode).is_none_or(|old| old == mode),
                        "ambiguous output mode {p}"
                    );
                    if let Some(other) = artifacts.insert(p.clone(), hash.clone()) {
                        ensure!(other == *hash, "ambiguous producers for {p}");
                    }
                }
            }
            let final_root = temp.path().join("publication");
            fs::create_dir(&final_root)?;
            snapshot::materialize(&source, &final_root, &tree, &[])?;
            for (p, hash) in &artifacts {
                replace(
                    Some(&snapshot::object_path(&objects, hash)?),
                    &final_root,
                    p,
                )?;
                snapshot::permissions(&final_root.join(p), false, modes[p])?;
            }
            let mut final_tree = snapshot::inspect(&final_root)?;
            for (path, hash) in &artifacts {
                ensure!(
                    final_tree.get(path).is_some_and(|leaf| &leaf.hash == hash),
                    "sealed artifact changed before publication: {path}"
                );
            }
            let effective = analyze(baseline, &old, &final_root, &final_tree)?;
            let changed = snapshot::changed(&old, &final_tree);
            // A producer may overwrite a submitted edit. Both surfaces are subject to contracts.
            let mut protected_paths = paths.clone();
            protected_paths.extend(changed.iter().cloned());
            let mut symbols = diff.symbols.clone();
            symbols.extend(
                effective
                    .symbols
                    .iter()
                    .filter(|s| {
                        !diff.symbols.iter().any(|d| {
                            d.path == s.path
                                && d.name == s.name
                                && d.before == s.before
                                && d.after == s.after
                        })
                    })
                    .cloned(),
            );
            let impacted = contracts::impacts(&ledger, &protected_paths, &symbols);
            let groups = regressions(&ledger, &impacted);
            if !impacted.is_empty() || t.require_human {
                let required = serde_json::to_value(&groups)?;
                let binding = blake3::hash(&serde_json::to_vec(&json!([
                    l.id,
                    head,
                    plan_hash,
                    source_hash,
                    proofs.iter().map(|p| &p.readset_hash).collect::<Vec<_>>(),
                    snapshot::merkle(&final_tree),
                    impacted,
                    symbols,
                    required
                ]))?)
                .to_hex()
                .to_string();
                if let Some((p, challenge)) = approval {
                    ensure!(
                        challenge == format!("warden-v2/{p}/{binding}"),
                        "proposal candidate changed; submit for new human review"
                    );
                } else {
                    let review = commit_candidate(
                        &final_tree,
                        &final_root,
                        "Warden candidate for human review",
                    )?;
                    return self.pending(
                        &l,
                        &binding,
                        &impacted,
                        &json!(symbols),
                        &required,
                        &review,
                    );
                }
                for (key, gates) in groups {
                    let scope = ledger[&key].protected_files.clone();
                    for mut proof in runtime.block_on(warden_runner::execute_until_cancelled(
                        evidence(&final_root, &final_tree, &scope),
                        &gates,
                        false,
                        &self.shutdown,
                    ))? {
                        proof.gate_id = format!("contract/{key}/{}", proof.gate_id);
                        for (p, hash) in &proof.artifact_hashes {
                            ensure!(
                                final_tree.get(p).is_some_and(|v| &v.hash == hash),
                                "regression produced different {p}"
                            );
                        }
                        proofs.push(proof);
                    }
                }
            } else {
                ensure!(approval.is_none(), "stale human proposal");
            }
            contracts::update(
                &mut ledger,
                t,
                &impacted,
                &final_root,
                &final_tree.keys().cloned().collect(),
                &symbols,
            )?;
            let bytes = contracts::encode(&ledger)?;
            let ledger_hash = blake3::hash(&bytes).to_hex().to_string();
            let ledger_file = temp.path().join("ledger");
            fs::write(&ledger_file, bytes)?;
            replace(Some(&ledger_file), &final_root, lock)?;
            final_tree.insert(
                lock.into(),
                snapshot::Leaf {
                    hash: ledger_hash.clone(),
                    executable: false,
                },
            );
            let oid =
                commit_candidate(&final_tree, &final_root, &format!("Warden verify {}", t.id))?;
            let isolation = if proofs
                .iter()
                .any(|p| p.isolation_level == "worktree_diff_only")
            {
                "worktree_diff_only"
            } else if proofs.iter().any(|p| p.isolation_level == "os_profile") {
                "os_profile"
            } else {
                "kernel_strict"
            }
            .to_owned();
            let mut affected: BTreeSet<_> = impacted
                .iter()
                .map(|id| ledger[id].source_target.clone())
                .collect();
            let db = self.store.connection();
            let mut q =
                db.prepare("SELECT target_id,gate_proofs_json FROM attestations WHERE valid=1")?;
            for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (target, raw) = row?;
                if target == t.id
                    || serde_json::from_str::<Vec<Proof>>(&raw)?.iter().any(|p| {
                        p.read_set
                            .keys()
                            .chain(p.artifact_hashes.keys())
                            .any(|k| changed.contains(k))
                    })
                {
                    affected.insert(target);
                }
            }
            drop(q);
            let invalidate = descendants(&plan, affected);
            let r = Receipt {
                id: id(db)?,
                lease: l.id.clone(),
                source: source_hash,
                artifacts: json!(artifacts),
                proofs: json!(proofs),
                ledger: ledger_hash,
                isolation,
                proposal: approval.map(|a| a.0.to_string()),
            };
            self.publish(Publication {
                target: t.id.clone(),
                parent: head.clone(),
                commit: oid,
                invalidate,
                receipt: Some(r),
            })
        })();
        match result {
            Ok(v) => Ok(v),
            Err(e) => self.failed(&l, &diff, e),
        }
    }
    fn failed(&mut self, l: &Lease, changes: &Changes, error: anyhow::Error) -> Result<Value> {
        if self.shutdown.is_cancelled() {
            let tx = self.store.connection().transaction()?;
            tx.execute(
                "UPDATE leases SET status='interrupted',updated_at_ms=? WHERE lease_id=?",
                params![now_ms()?, l.id],
            )?;
            audit(
                &tx,
                "verify.interrupted",
                &l.target,
                &json!({"lease_id": l.id}),
            )?;
            tx.commit()?;
            anyhow::bail!("verification interrupted by daemon shutdown");
        }
        let message = format!("{error:#}");
        let fingerprint = changes.fingerprint(&message)?;
        let tx = self.store.connection().transaction()?;
        let (last, n): (Option<String>, i64) = tx.query_row(
            "SELECT spin_fingerprint,spin_count FROM leases WHERE lease_id=?",
            [&l.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let count = if last.as_deref() == Some(&fingerprint) {
            n + 1
        } else {
            1
        };
        let status = if count >= 3 {
            "suspended_spin_loop"
        } else if l.status == "pending_human" {
            "pending_human"
        } else {
            "active"
        };
        tx.execute("UPDATE leases SET status=?,spin_fingerprint=?,spin_count=?,updated_at_ms=? WHERE lease_id=?",params![status,fingerprint,count,now_ms()?,l.id])?;
        let kind = if count >= 3 {
            "lease.suspended_spin_loop"
        } else {
            "verify.failed"
        };
        audit(
            &tx,
            kind,
            &l.target,
            &json!({"lease_id":l.id,"fingerprint":fingerprint,"count":count,"error":message}),
        )?;
        tx.commit()?;
        anyhow::bail!("{status}: {message}")
    }
}
