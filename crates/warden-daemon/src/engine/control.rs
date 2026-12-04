use super::*;
use std::io::Write;

impl Engine {
    pub(super) fn release(&mut self, id: &str, keep: bool, resume: bool) -> Result<Value> {
        let lease = self.lease(id)?;
        let tx = self.store.connection().transaction()?;
        let status = if resume {
            ensure!(keep, "resume requires keeping the worktree");
            ensure!(
                lease.status == "suspended_spin_loop",
                "lease is {}",
                lease.status
            );
            "active"
        } else {
            ensure!(
                matches!(
                    lease.status.as_str(),
                    "active" | "suspended_spin_loop" | "interrupted"
                ) || (lease.status == "released" && !keep),
                "lease is {}",
                lease.status
            );
            "released"
        };
        // A failed signed regression can suspend a lease with a live proposal.
        // Releasing must never close that human decision implicitly.
        let pending: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM contract_proposals WHERE lease_id=? AND status='pending_human')", [id], |r| r.get(0))?;
        ensure!(
            resume || !pending,
            "a signed proposal decision is required before release"
        );
        let status = if resume && pending {
            "pending_human"
        } else {
            status
        };
        tx.execute("UPDATE leases SET status=?,spin_count=0,spin_fingerprint=NULL,updated_at_ms=? WHERE lease_id=?", params![status,now_ms()?,id])?;
        let result =
            json!({"status":status,"lease_id":id,"worktree_path":lease.work,"keep_worktree":keep});
        audit(
            &tx,
            if resume {
                "lease.resumed"
            } else {
                "lease.released"
            },
            &lease.target,
            &result,
        )?;
        tx.commit()?;
        // Close the lease durably first. A failed cleanup can be retried by ID.
        if !keep && lease.work.try_exists()? {
            let expected = self.root.join(".warden/worktrees").join(id);
            ensure!(
                lease.work == expected && expected.canonicalize()? == expected,
                "unexpected lease worktree path"
            );
            git::run(
                &self.root,
                &[
                    "worktree",
                    "remove",
                    "--force",
                    expected.to_str().context("worktree path")?,
                ],
            )
            .context("lease released; retry worktree cleanup")?;
        }
        Ok(result)
    }

    pub(super) fn save_plan(&mut self, yaml: String, revision: Option<String>) -> Result<Value> {
        let (next, hash) = parse_plan(yaml.as_bytes())?;
        let dir = self.root.join(".warden");
        let path = dir.join("plan.yaml");
        let old = verify::optional_file(&path)?;
        let prev_hash = old
            .as_deref()
            .map(|bytes| blake3::hash(bytes).to_hex().to_string())
            .unwrap_or_default();
        ensure!(
            revision.is_none_or(|r| r == prev_hash),
            "PlanConflict: blueprint changed; reopen the editor"
        );
        let result = json!({"revision":hash,"targets":next.targets.len(),"saved":true});
        if hash == prev_hash {
            return Ok(result);
        }
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(yaml.as_bytes())?;
        file.as_file().sync_all()?;
        // Existing receipts cannot certify changed gates or prerequisites. Commit
        // invalidation before rename so even a crash cannot leave false greens.
        let db = self.store.connection();
        let mut q = db.prepare("SELECT DISTINCT target_id FROM attestations WHERE valid=1")?;
        let signed = q
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        let previous = old
            .as_deref()
            .and_then(|b| parse_plan(b).ok())
            .map(|(p, _)| p);
        let changed = signed.into_iter().filter(|id| {
            let before = previous.as_ref().and_then(|p| target(p, id).ok());
            before.is_none() || before != target(&next, id).ok()
        });
        let affected = descendants(&next, changed);
        let tx = db.transaction()?;
        for id in &affected {
            tx.execute("UPDATE attestations SET valid=0 WHERE target_id=?", [id])?;
        }
        // The lease and every pending signature bind the exact blueprint
        // bytes. Preserve worktrees and retire stale decisions on replacement.
        tx.execute(
            "UPDATE contract_proposals SET status='rejected' WHERE status='pending_human'",
            [],
        )?;
        tx.execute("UPDATE leases SET status='invalidated',updated_at_ms=? WHERE status IN ('active','pending_human','suspended_spin_loop','verifying')", [now_ms()?])?;
        tx.commit()?;
        file.persist(&path)?;
        audit(
            db,
            "plan.saved",
            "",
            &json!({"revision":hash,"invalidated":affected}),
        )?;
        Ok(result)
    }
}

impl crate::State {
    pub(crate) async fn schedule_verification(&self, id: String) -> Result<Value> {
        let mut pending = self.web_verifications.lock().await;
        let lookup = id.clone();
        let lease = self
            .db
            .query(move |store| {
                Ok(store.connection().query_row(
                    "SELECT target_id,status FROM leases WHERE lease_id=?",
                    [lookup],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )?)
            })
            .await;
        let (target, status) = lease?;
        ensure!(status == "active", "VerifyConflict: lease is {status}");
        ensure!(
            pending.insert(id.clone()),
            "VerifyConflict: verification already scheduled"
        );
        drop(pending);
        let accepted = json!({"status":"accepted","lease_id":id,"target_id":target});
        let s = self.clone();
        tokio::spawn(async move {
            let mut event = json!({"lease_id":id,"target_id":target});
            match s.action(Action::Verify(id.clone())).await {
                Ok(result) => {
                    for key in ["status", "attestation_id", "proposal_id"] {
                        if let Some(value) = result.get(key) {
                            event[key] = value.clone();
                        }
                    }
                }
                Err(e) => {
                    event["status"] = json!("failed");
                    event["error"] = json!(format!("{e:#}"));
                }
            }
            let mut pending = s.web_verifications.lock().await;
            if let Err(e) = s.db.append("verify.completed", "wardend", event).await {
                eprintln!("record asynchronous verification: {e}");
            }
            pending.remove(&id);
        });
        Ok(accepted)
    }
}
