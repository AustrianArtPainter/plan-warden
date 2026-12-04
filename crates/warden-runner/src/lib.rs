mod cache;
mod cdp_endpoint;
pub mod chromium;
pub mod process;

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;
use warden_core::plan::{Gate, gate_order};
use warden_sandbox::{
    gate::{self, GateInput, Proof},
    snapshot::Manifest,
};

pub struct Evidence {
    pub root: PathBuf,
    pub tree: Arc<Manifest>,
    pub packages: Option<Arc<warden_sandbox::dependencies::Packages>>,
    pub db: PathBuf,
    pub target: String,
    pub lease: String,
    pub objects: PathBuf,
    pub scope: Vec<String>,
    pub pool: chromium::Pool,
    pub changes: watch::Sender<i64>,
}
type Hashes = BTreeMap<String, String>;
#[derive(Default, serde::Serialize)]
struct Inputs {
    files: Hashes,
    modes: BTreeMap<String, bool>,
    // Ordering-only edges bind the cache identity without injecting undeclared files.
    parents: BTreeMap<String, BTreeMap<String, (String, bool)>>,
}
impl Inputs {
    fn gather(g: &Gate, done: &BTreeMap<String, Proof>) -> Result<Self> {
        let mut inputs = Self::default();
        for id in g.depends_on.iter().chain(&g.inputs_from) {
            let parent = done.get(id).context("missing upstream proof")?;
            let mut artifacts = BTreeMap::new();
            for (p, h) in &parent.artifact_hashes {
                let mode = *parent
                    .artifact_executable
                    .get(p)
                    .context("missing producer mode")?;
                artifacts.insert(p.clone(), (h.clone(), mode));
                if g.inputs_from.contains(id) {
                    let old = inputs.files.insert(p.clone(), h.clone());
                    let old_mode = inputs.modes.insert(p.clone(), mode);
                    ensure!(
                        old.as_ref().is_none_or(|v| v == h) && old_mode.is_none_or(|m| m == mode),
                        "conflicting upstream outputs {p}"
                    );
                }
            }
            inputs.parents.insert(id.clone(), artifacts);
        }
        Ok(inputs)
    }
}
impl Evidence {
    fn audit(&self, db: &Connection, kind: &str, gate: &str, mut event: Value) -> Result<()> {
        event["gate_id"] = json!(gate);
        event["lease_id"] = json!(self.lease);
        db.execute("INSERT INTO events(ts_ms,event_type,target_id,actor,payload_json) VALUES (?,?,?,'wardend',?)",params![warden_store::now_ms()?,kind,self.target,event.to_string()])?;
        self.changes
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        Ok(())
    }
    fn run(
        &self,
        g: &Gate,
        upstream: Inputs,
        cancel: &CancellationToken,
        cache_enabled: bool,
    ) -> Result<Proof> {
        let db = Connection::open(&self.db)?;
        db.busy_timeout(Duration::from_secs(5))?;
        let start = Instant::now();
        let deadline = start
            .checked_add(Duration::from_millis(g.timeout_ms.unwrap_or(300000)))
            .context("timeout exceeds clock range")?;
        self.audit(&db, "gate.dispatched", &g.id, json!({}))?;
        let mut diagnostic = json!({});
        let result = (|| {
            ensure!(!cancel.is_cancelled(), "gate cancelled");
            let browser = g.runtime.as_deref() == Some("chromium-pool");
            let action = if cache_enabled && g.deterministic && !g.network {
                Some(cache::identity(
                    self,
                    g,
                    &upstream,
                    &self.pool.identity(browser, g.network)?,
                )?)
            } else {
                None
            };
            let lookup_started = Instant::now();
            let hit = if let Some(action) = &action {
                cache::lookup(&db, self, action, g, &upstream)?
            } else {
                None
            };
            let lookup_us = lookup_started.elapsed().as_micros();
            let mut proof = match hit {
                Some(mut proof) => {
                    proof.duration_ms = start.elapsed().as_millis();
                    proof
                }
                None => {
                    let mut session = self.pool.checkout(browser, g.network, cancel, deadline)?;
                    let started = |tmp: &std::path::Path, level: &str, reason: Option<&str>| {
                        if let Some(packages) = &self.packages {
                            packages.check_driver(level)?;
                        }
                        self.audit(&db,"gate.started",&g.id,json!({
                            "scratch":tmp,"isolation_level":level,"isolation_reason":reason,"cdp_port":session.endpoint().map(|e|e.port)
                        }))
                    };
                    let result = gate::execute_with(
                        GateInput {
                            root: &self.root,
                            tree: &self.tree,
                            scope: &self.scope,
                            packages: self.packages.as_ref().map(|p| p.path()),
                            artifacts: &self.objects,
                            upstream: upstream.files,
                            upstream_executable: upstream.modes,
                            started: &started,
                        },
                        g,
                        session.endpoint(),
                        |cmd| {
                            session.configure(cmd);
                            let output = process::output(cmd, cancel, deadline)?;
                            if !output.status.success() {
                                diagnostic["stdout_hash"] =
                                    json!(gate::store_log(&self.objects, &output.stdout)?);
                                diagnostic["stderr_hash"] =
                                    json!(gate::store_log(&self.objects, &output.stderr)?);
                            }
                            Ok(output)
                        },
                    );
                    let mut proof = result.map_err(|err| {
                        let log = session.diagnostics();
                        if log.is_empty() {
                            err
                        } else {
                            anyhow::anyhow!("{err:#}\n{log}")
                        }
                    })?;
                    session.reusable = !cancel.is_cancelled() && Instant::now() < deadline;
                    proof.runtime_mode = session.mode.into();
                    proof.runtime_reason = session.reason.clone();
                    if browser {
                        proof.runtime_version =
                            format!("{} / {}", proof.runtime_version, session.version());
                    }
                    proof
                }
            };
            ensure!(Instant::now() < deadline, "gate {} timed out", g.id);
            ensure!(!cancel.is_cancelled(), "gate cancelled");
            if let Some(packages) = &self.packages {
                packages.validate()?;
            }
            proof.cache_lookup_us = Some(lookup_us.try_into()?);
            if !proof.cache_hit
                && let Some(action) = action
                && (self.packages.is_none()
                    || (gate::node_command(&g.cmd) && proof.readset_mode == "dynamic"))
            {
                cache::insert(&db, &action, &mut proof)?;
            }
            self.audit(&db,"gate.finished",&g.id,json!({"cache_lookup_us":lookup_us,"cache_hit":proof.cache_hit,"isolation_level":proof.isolation_level,"isolation_reason":proof.isolation_reason,"readset_mode":proof.readset_mode,"runtime_mode":proof.runtime_mode,"elapsed_us":start.elapsed().as_micros(),"stdout_hash":proof.stdout_hash,"stderr_hash":proof.stderr_hash}))?;
            Ok(proof)
        })();
        if let Err(ref err) = result {
            diagnostic["error"] = json!(format!("{err:#}"));
            self.audit(
                &db,
                if cancel.is_cancelled() {
                    "gate.cancelled"
                } else {
                    "gate.failed"
                },
                &g.id,
                diagnostic,
            )?;
        }
        result
    }
}
pub async fn execute(
    evidence: Evidence,
    gates: &[Gate],
    cache_enabled: bool,
) -> Result<Vec<Proof>> {
    execute_until_cancelled(evidence, gates, cache_enabled, &CancellationToken::new()).await
}
pub async fn execute_until_cancelled(
    evidence: Evidence,
    gates: &[Gate],
    cache_enabled: bool,
    shutdown: &CancellationToken,
) -> Result<Vec<Proof>> {
    let order = gate_order(gates)?;
    let e = Arc::new(evidence);
    let token = shutdown.child_token();
    let guard = token.clone().drop_guard();
    let mut pending = order.clone();
    let mut done: BTreeMap<String, Proof> = BTreeMap::new();
    let mut running = JoinSet::new();
    let mut failure = None;
    while (failure.is_none() && !pending.is_empty()) || !running.is_empty() {
        if failure.is_none() {
            let mut i = 0;
            while i < pending.len() {
                let g = pending[i];
                if !g
                    .depends_on
                    .iter()
                    .chain(&g.inputs_from)
                    .all(|dep| done.contains_key(dep))
                {
                    i += 1;
                    continue;
                }
                pending.remove(i);
                let e = e.clone();
                let cancel = token.clone();
                let upstream = Inputs::gather(g, &done);
                let gate = g.clone();
                running.spawn_blocking(move || {
                    let upstream = upstream?;
                    e.run(&gate, upstream, &cancel, cache_enabled)
                });
            }
        }
        if let Some(result) = running.join_next().await {
            match result.map_err(anyhow::Error::from).and_then(|r| r) {
                Ok(p) => {
                    done.insert(p.gate_id.clone(), p);
                }
                Err(err) if failure.is_none() => {
                    token.cancel();
                    failure = Some(err);
                }
                Err(_) => (),
            }
        }
    }
    drop(guard);
    if let Some(e) = failure {
        return Err(e);
    }
    order
        .into_iter()
        .map(|g| {
            done.remove(&g.id)
                .with_context(|| format!("missing completed gate {}", g.id))
        })
        .collect()
}
