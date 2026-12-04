use super::*;

pub(crate) const GUIDANCE: &str = "请先调用 warden_propose_plan 提交蓝图草案并等待人类审批";

impl Engine {
    pub(super) fn manage(&mut self) -> Result<()> {
        let revision = self.current_revision()?;
        self.store.connection().execute(
            "INSERT OR IGNORE INTO plan_authority VALUES(1,?)",
            [revision],
        )?;
        Ok(())
    }
    fn current_revision(&self) -> Result<String> {
        Ok(verify::optional_file(&self.root.join(".warden/plan.yaml"))?
            .map(|v| blake3::hash(&v).to_hex().to_string())
            .unwrap_or_default())
    }
    pub(super) fn propose(&mut self, yaml: String, rationale: String) -> Result<Value> {
        let (_, hash) = parse_plan(yaml.as_bytes())?;
        validate_fields(&serde_yaml_ng::from_str(&yaml)?)?;
        ensure!(!rationale.trim().is_empty(), "provide a rationale");
        self.manage()?;
        let base = self.current_revision()?;
        let db = self.store.connection();
        let p = id(db)?;
        let challenge = format!(
            "warden-v2/plan/{}/{p}/{base}/{hash}",
            crate::global::repo_id(&self.root)
        );
        let tx = db.transaction()?;
        tx.execute("INSERT INTO plan_proposals(proposal_id,yaml,yaml_blake3,rationale,base_revision,challenge,status,created_at_ms) VALUES(?,?,?,?,?,?,'pending_human',?)",params![p,yaml,hash,rationale,base,challenge,now_ms()?])?;
        let result = json!({"proposal_type":"plan","proposal_id":p,"status":"pending_human","yaml_blake3":hash,"challenge":challenge});
        audit(&tx, "plan.pending_human", "", &result)?;
        tx.commit()?;
        crate::global::notify(&self.root, &p);
        Ok(result)
    }
    pub(super) fn finish_plan(&mut self, p: &str, approve: bool) -> Result<Value> {
        let (yaml,hash,base,challenge):(String,String,String,String)=self.store.connection().query_row("SELECT yaml,yaml_blake3,base_revision,challenge FROM plan_proposals WHERE proposal_id=? AND status='pending_human'",[p],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        ensure!(
            challenge
                == format!(
                    "warden-v2/plan/{}/{p}/{base}/{hash}",
                    crate::global::repo_id(&self.root)
                ),
            "proposal challenge mismatch"
        );
        if approve {
            ensure!(
                blake3::hash(yaml.as_bytes()).to_hex().as_str() == hash,
                "proposal payload changed"
            );
            ensure!(
                base == self.current_revision()?,
                "PlanConflict: base revision changed"
            );
            // Durable consent precedes rename. Replay an interrupted installation on startup.
            self.store.connection().execute("UPDATE plan_proposals SET status='applying',approved_by='warden-human',approved_at_ms=? WHERE proposal_id=?",params![now_ms()?,p])?;
            self.recover_plan()?;
        } else {
            let tx = self.store.connection().transaction()?;
            tx.execute("UPDATE plan_proposals SET status='rejected',approved_by='warden-human',approved_at_ms=? WHERE proposal_id=?",params![now_ms()?,p])?;
            audit(&tx, "plan.rejected", "", &json!({"proposal_id":p}))?;
            tx.commit()?;
        }
        Ok(json!({"proposal_id":p,"status":if approve {"approved"}else{"rejected"}}))
    }
    pub(super) fn recover_plan(&mut self) -> Result<()> {
        let row:Option<(String,String,String,String)>=self.store.connection().query_row("SELECT proposal_id,yaml,yaml_blake3,base_revision FROM plan_proposals WHERE status='applying'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        if let Some((p, yaml, hash, base)) = row {
            ensure!(
                blake3::hash(yaml.as_bytes()).to_hex().as_str() == hash,
                "proposal digest mismatch"
            );
            if self.current_revision()? != hash {
                self.save_plan(yaml, Some(base))?;
            }
            initialize_unborn_branch(&self.root)?;
            let tx = self.store.connection().transaction()?;
            tx.execute("UPDATE plan_authority SET revision=?", [&hash])?;
            tx.execute(
                "UPDATE plan_proposals SET status='approved' WHERE proposal_id=?",
                [&p],
            )?;
            audit(
                &tx,
                "plan.approved",
                "",
                &json!({"proposal_id":p,"yaml_blake3":hash}),
            )?;
            tx.commit()?;
        }
        Ok(())
    }
}

// A fresh git init has no commit for worktree add. Establish an empty base
// after consent, without adding any staged or untracked user files.
fn initialize_unborn_branch(root: &Path) -> Result<()> {
    if git::run(root, &["rev-parse", "--verify", "HEAD"]).is_ok() {
        return Ok(());
    }
    let branch = git::run(root, &["symbolic-ref", "HEAD"])?;
    ensure!(branch.starts_with("refs/heads/"), "expected unborn branch");
    let tree = git::feed(git::command(root).arg("mktree"), &[])?;
    let tree = std::str::from_utf8(&tree)?.trim_end();
    let commit = git::run(
        root,
        &[
            "commit-tree",
            tree,
            "-m",
            "Initialize Plan Warden worktree base",
        ],
    )?;
    git::run(
        root,
        &["update-ref", &branch, &commit, &"0".repeat(commit.len())],
    )?;
    Ok(())
}

// Be strict for newly submitted signed manifests without breaking legacy
// Phase 5 manifests with additional display-only metadata.
fn validate_fields(plan: &Value) -> Result<()> {
    fn fields(obj: &Value, allowed: &[&str]) -> Result<()> {
        for key in obj.as_object().context("expected YAML mapping")?.keys() {
            ensure!(
                allowed.contains(&key.as_str()),
                "unknown blueprint field {key}"
            );
        }
        Ok(())
    }
    fields(plan, &["version", "targets"])?;
    for t in plan["targets"].as_array().context("expected targets")? {
        fields(
            t,
            &[
                "id",
                "title",
                "scope",
                "depends_on",
                "require_human",
                "gates",
            ],
        )?;
        ensure!(
            t.get("title").is_none_or(Value::is_string),
            "title must be a string"
        );
        fields(&t["scope"], &["write"])?;
        for g in t["gates"].as_array().context("expected gates")? {
            fields(
                g,
                &[
                    "id",
                    "cmd",
                    "depends_on",
                    "inputs_from",
                    "outputs",
                    "network",
                    "deterministic",
                    "runtime",
                    "timeout_ms",
                ],
            )?;
        }
    }
    Ok(())
}
