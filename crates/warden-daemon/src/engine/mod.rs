//! One publication coordinator per daemon. Gates run off the Tokio and SQLite
//! workers; status, hook acknowledgements and SSE remain available throughout.
mod approval;
mod blueprint;
mod control;
mod publication;
mod verify;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
use warden_core::plan::{Plan, Target, overlaps};
use warden_sandbox::{git, snapshot};
use warden_store::{Store, now_ms};

pub(super) struct Engine {
    root: PathBuf,
    shutdown: tokio_util::sync::CancellationToken,
    store: Store,
    challenges: crate::passkey::Challenges,
    signers: Option<Vec<u8>>,
    pool: warden_runner::chromium::Pool,
    changes: tokio::sync::watch::Sender<i64>,
}
pub(super) enum Proof {
    Ssh(String),
    Challenge,
    Passkey(crate::passkey::Assertion),
}
pub(super) enum Action {
    Manage,
    Propose(String, String),
    Decide(String, String, Proof),
    Tag(String),
    Lease(String),
    Verify(String),
    Release {
        id: String,
        keep_worktree: bool,
        resume: bool,
    },
    SavePlan {
        yaml: String,
        revision: Option<String>,
    },
    Rollback(String),
}
struct Lease {
    id: String,
    target: String,
    work: PathBuf,
    base: String,
    base_hash: String,
    plan: String,
    status: String,
}
fn id(db: &Connection) -> Result<String> {
    Ok(db.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?)
}
fn audit(db: &Connection, kind: &str, target: &str, payload: &Value) -> Result<()> {
    db.execute("INSERT INTO events(ts_ms,event_type,target_id,actor,payload_json) VALUES (?1,?2,?3,'wardend',?4)",params![now_ms()?,kind,target,payload.to_string()])?;
    Ok(())
}
pub(super) fn plan(root: &Path) -> Result<(Plan, String)> {
    let bytes = fs::read(root.join(".warden/plan.yaml")).context("missing .warden/plan.yaml")?;
    parse_plan(&bytes)
}
pub(super) fn parse_plan(bytes: &[u8]) -> Result<(Plan, String)> {
    let plan: Plan = serde_yaml_ng::from_slice(bytes)?;
    plan.validate()?;
    Ok((plan, blake3::hash(bytes).to_hex().to_string()))
}
fn target<'a>(plan: &'a Plan, id: &str) -> Result<&'a Target> {
    plan.targets
        .iter()
        .find(|t| t.id == id)
        .with_context(|| format!("unknown target {id}"))
}
fn all_outputs(plan: &Plan) -> Vec<String> {
    plan.targets
        .iter()
        .flat_map(|t| &t.gates)
        .flat_map(|g| g.outputs.iter().cloned())
        .collect()
}
fn deps(db: &Connection, t: &Target) -> Result<()> {
    for dep in &t.depends_on {
        ensure!(
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM attestations WHERE target_id=? AND valid=1)",
                [dep],
                |r| r.get::<_, bool>(0)
            )?,
            "unverified prerequisite {dep}"
        );
    }
    Ok(())
}
fn descendants(plan: &Plan, ids: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    let mut ids: BTreeSet<_> = ids.into_iter().collect();
    loop {
        let n = ids.len();
        for t in &plan.targets {
            if t.depends_on.iter().any(|d| ids.contains(d)) {
                ids.insert(t.id.clone());
            }
        }
        if ids.len() == n {
            return ids;
        }
    }
}
impl Engine {
    pub fn open(
        root: &Path,
        pool: warden_runner::chromium::Pool,
        changes: tokio::sync::watch::Sender<i64>,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<Self> {
        let signers = std::env::var_os("WARDEN_ALLOWED_SIGNERS")
            .map(|p| -> Result<_> {
                let path = fs::canonicalize(p)?;
                ensure!(
                    !path.starts_with(root),
                    "human trust anchor must be outside workspace"
                );
                Ok(fs::read(path)?)
            })
            .transpose()?;
        let mut engine = Self {
            root: root.into(),
            shutdown,
            store: Store::open(&root.join(".warden/warden.db"))?,
            signers,
            challenges: Default::default(),
            pool,
            changes,
        };
        if root.join(".git").exists() && !root.join(".warden/plan.yaml").try_exists()? {
            engine.manage()?;
        }
        engine.recover_plan()?;
        engine.reconcile()?;
        recover_scratch(root)?;
        Ok(engine)
    }
    pub fn act(&mut self, action: Action) -> Result<Value> {
        self.recover_plan()?;
        self.reconcile()?;
        match action {
            Action::Tag(name) => {
                ensure!(!name.starts_with('-'), "invalid tag name");
                git::run(
                    &self.root,
                    &["check-ref-format", &format!("refs/tags/{name}")],
                )?;
                let (plan, _) = plan(&self.root)?;
                let head = git::run(&self.root, &["rev-parse", "HEAD"])?;
                let db = self.store.connection();
                for t in &plan.targets {
                    ensure!(db.query_row("SELECT EXISTS(SELECT 1 FROM attestations WHERE valid=1 AND target_id=?)",[&t.id],|r|r.get::<_,bool>(0))?,"unverified target {}",t.id);
                }
                let lock: String = db.query_row(
                    "SELECT contract_lock_hash FROM attestations WHERE valid=1 AND commit_oid=?",
                    [&head],
                    |r| r.get(0),
                )?;
                git::run(
                    &self.root,
                    &[
                        "tag",
                        "-a",
                        "-m",
                        &format!("Warden contracts.lock BLAKE3 {lock}"),
                        &name,
                        &head,
                    ],
                )?;
                Ok(json!({"tag":name,"commit":head,"contract_lock_hash":lock}))
            }
            Action::Lease(t) => Self::acquire(&self.root, &t),
            Action::Release {
                id,
                keep_worktree,
                resume,
            } => self.release(&id, keep_worktree, resume),
            Action::SavePlan { yaml, revision } => {
                let managed = self
                    .store
                    .connection()
                    .prepare("SELECT 1 FROM plan_authority")?
                    .exists([])?;
                ensure!(!managed, "{}", blueprint::GUIDANCE);
                self.save_plan(yaml, revision)
            }
            Action::Verify(l) => self.submit(&l, None),
            Action::Rollback(t) => self.rollback(&t),
            Action::Decide(id, action, proof) => self.decision(id, action, proof),
            Action::Propose(yaml, reason) => self.propose(yaml, reason),
            Action::Manage => {
                self.manage()?;
                Ok(json!({"managed":true}))
            }
        }
    }
    fn lease(&mut self, id: &str) -> Result<Lease> {
        self.store.connection().query_row("SELECT target_id,worktree_path,base_commit,base_tree_hash,plan_hash,status FROM leases WHERE lease_id=?",[id],|r|Ok(Lease{id:id.to_string(),target:r.get(0)?,work:PathBuf::from(r.get::<_,String>(1)?),base:r.get(2)?,base_hash:r.get(3)?,plan:r.get(4)?,status:r.get(5)?})).optional()?.context("unknown lease")
    }
    pub(super) fn acquire(root: &Path, name: &str) -> Result<Value> {
        let mut store = Store::open(&root.join(".warden/warden.db"))?;
        let expected: Option<String> = store
            .connection()
            .query_row("SELECT revision FROM plan_authority", [], |r| r.get(0))
            .optional()?;
        ensure!(
            !expected.as_deref().is_some_and(str::is_empty)
                && root.join(".warden/plan.yaml").is_file(),
            "{}",
            blueprint::GUIDANCE
        );
        let (plan, plan_hash) = plan(root)?;
        ensure!(
            expected.is_none_or(|h| h == plan_hash),
            "{}",
            blueprint::GUIDANCE
        );
        let t = target(&plan, name)?;
        let db = store.connection();
        admit(db, t)?;
        let l = id(db)?;
        let head = git::run(root, &["rev-parse", "--verify", "HEAD"])?;
        let work = git::Worktree::add(root, root.join(".warden/worktrees").join(&l), &head)?;
        let base = root.join(".warden/bases").join(&l);
        let hash = snapshot::merkle(&snapshot::freeze(&work.path, &base, &all_outputs(&plan))?);
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        admit(&tx, t)?;
        let ts = now_ms()?;
        tx.execute("INSERT INTO leases(lease_id,target_id,holder,worktree_path,scope_write_json,base_tree_hash,status,created_at_ms,updated_at_ms,base_commit,plan_hash) VALUES(?1,?2,'agent',?3,?4,?5,'active',?6,?6,?7,?8)",params![l,name,work.path.to_str(),serde_json::to_string(&t.scope.write)?,hash,ts,head,plan_hash])?;
        let result = json!({"lease_id":l,"target_id":name,"worktree_path":work.path,"base_tree_hash":hash,"base_commit":head,"status":"active"});
        audit(&tx, "lease.acquired", name, &result)?;
        tx.commit()?;
        work.keep();
        Ok(result)
    }
}

fn admit(db: &Connection, t: &Target) -> Result<()> {
    let name = &t.id;
    deps(db, t)?;
    let mut q=db.prepare("SELECT target_id,scope_write_json FROM leases WHERE status IN ('active','verifying','pending_human','suspended_spin_loop')")?;
    for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (other, scope) = row?;
        ensure!(
            &other != name
                && !overlaps(
                    &serde_json::from_str::<Vec<String>>(&scope)?,
                    &t.scope.write
                ),
            "LeaseConflict: {name} overlaps {other}"
        );
    }
    Ok(())
}

/// Only called with the daemon lifetime lock, after journal reconciliation.
/// Retain every lease worktree. Remove private verification worktrees left
/// registered in Git when the previous process could not run destructors.
pub(super) fn recover_scratch(root: &Path) -> Result<()> {
    fn unseal(dir: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            if ty.is_dir() {
                unseal(&entry.path())?;
            }
            #[cfg(windows)]
            if ty.is_file() {
                let mut perm = entry.metadata()?.permissions();
                perm.set_readonly(false);
                fs::set_permissions(entry.path(), perm)?;
            }
        }
        Ok(())
    }
    let runs = root.join(".warden/runs");
    if !runs.try_exists()? {
        return Ok(());
    }
    for entry in fs::read_dir(runs)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("verify-")
            || !entry.file_type()?.is_dir()
        {
            continue;
        }
        let path = entry.path();
        let integration = path.join("integration");
        if integration.join(".git").is_file() {
            git::run(
                root,
                &[
                    "worktree",
                    "remove",
                    "--force",
                    integration.to_str().context("worktree path")?,
                ],
            )?;
        }
        unseal(&path)?;
        fs::remove_dir_all(path)?;
    }
    Ok(())
}
