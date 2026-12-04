use super::*;
use std::process::Command;

impl Engine {
    /// The daemon stores only an operator-supplied SSH allowed_signers file.
    /// A CLI spelling, a tty or a claimed IPC actor is never proof of consent.
    fn verify_ssh(&self, challenge: &str, signature: &str, action: &str) -> Result<()> {
        let allowed = self
            .signers
            .as_deref()
            .context("human approval requires WARDEN_ALLOWED_SIGNERS at daemon startup")?;
        let temp = tempfile::tempdir()?;
        let signers = temp.path().join("allowed_signers");
        let sig = temp.path().join("decision.sig");
        fs::write(&signers, allowed)?;
        fs::write(&sig, signature)?;
        let mut cmd = Command::new("ssh-keygen");
        cmd.args([
            "-Y",
            "verify",
            "-I",
            "warden-human",
            "-n",
            &format!("warden-{action}"),
            "-f",
        ])
        .arg(signers)
        .arg("-s")
        .arg(sig);
        git::feed(&mut cmd, challenge.as_bytes()).context("invalid human decision signature")?;
        Ok(())
    }
    pub(super) fn decision(
        &mut self,
        p: String,
        action: String,
        proof: super::Proof,
    ) -> Result<Value> {
        ensure!(
            matches!(action.as_str(), "approve" | "reject"),
            "unknown decision"
        );
        let (kind,lease,challenge):(String,String,String)=self.store.connection().query_row(
            "SELECT 'plan','',challenge FROM plan_proposals WHERE proposal_id=?1 AND status='pending_human'
             UNION ALL SELECT 'contract',lease_id,challenge FROM contract_proposals WHERE proposal_id=?1 AND status='pending_human'",
            [&p],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.context("unknown or closed human proposal")?;
        if let super::Proof::Ssh(signature) = proof {
            self.verify_ssh(&challenge, &signature, &action)?;
        } else {
            let config = crate::global::directory()?.canonicalize()?;
            ensure!(
                !config.starts_with(&self.root),
                "passkey trust store must be outside workspace"
            );
            let origin = crate::global::hub_origin()?;
            let binding = serde_json::to_string(&json!([
                "warden.approval.v1",
                crate::global::repo_id(&self.root),
                kind,
                p,
                action,
                challenge,
                origin
            ]))?;
            match proof {
                super::Proof::Challenge => return self.challenges.issue(&binding),
                super::Proof::Passkey(assertion) => {
                    self.challenges.verify(assertion, &binding, &origin)?
                }
                super::Proof::Ssh(_) => unreachable!(),
            }
        }
        if kind == "plan" {
            return self.finish_plan(&p, action == "approve");
        }
        if action == "approve" {
            return self.submit(&lease, Some((&p, &challenge)));
        }
        let target = self.lease(&lease)?.target;
        let tx = self.store.connection().transaction()?;
        tx.execute("UPDATE contract_proposals SET status='rejected',approved_by='warden-human',approved_at_ms=? WHERE proposal_id=?",params![now_ms()?,p])?;
        tx.execute(
            "UPDATE leases SET status='active',updated_at_ms=? WHERE lease_id=?",
            params![now_ms()?, lease],
        )?;
        audit(&tx, "proposal.rejected", &target, &json!({"proposal_id":p}))?;
        tx.commit()?;
        Ok(json!({"status":"rejected","proposal_id":p}))
    }
    pub(super) fn pending(
        &mut self,
        l: &Lease,
        binding: &str,
        impacted: &[String],
        symbols: &Value,
        regressions: &Value,
        review_commit: &str,
    ) -> Result<Value> {
        let db = self.store.connection();
        let old:Option<(String,String)>=db.query_row("SELECT proposal_id,challenge FROM contract_proposals WHERE lease_id=? AND status='pending_human'",[&l.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((id, challenge)) = old
            && challenge.ends_with(binding)
        {
            db.execute(
                "UPDATE leases SET status='pending_human',updated_at_ms=? WHERE lease_id=?",
                params![now_ms()?, l.id],
            )?;
            return Ok(json!({"status":"pending_human","proposal_id":id,"challenge":challenge}));
        }
        let p = id(db)?;
        let challenge = format!("warden-v2/{p}/{binding}");
        git::run(
            &self.root,
            &[
                "update-ref",
                &format!("refs/warden/proposals/{p}"),
                review_commit,
            ],
        )?;
        let tx = db.transaction()?;
        tx.execute("UPDATE contract_proposals SET status='rejected' WHERE lease_id=? AND status='pending_human'",[&l.id])?;
        tx.execute("INSERT INTO contract_proposals(proposal_id,target_id,lease_id,impacted_contracts_json,symbol_diff_json,required_regressions_json,status,created_at_ms,challenge,review_commit) VALUES(?1,?2,?3,?4,?5,?6,'pending_human',?7,?8,?9)",params![p,l.target,l.id,serde_json::to_string(impacted)?,symbols.to_string(),regressions.to_string(),now_ms()?,challenge,review_commit])?;
        tx.execute("UPDATE leases SET status='pending_human',updated_at_ms=?,spin_count=0,spin_fingerprint=NULL WHERE lease_id=?",params![now_ms()?,l.id])?;
        let result = json!({"status":"pending_human","proposal_id":p,"challenge":challenge,"target_id":l.target});
        audit(&tx, "proposal.pending_human", &l.target, &result)?;
        tx.commit()?;
        crate::global::notify(&self.root, &p);
        Ok(result)
    }
}
