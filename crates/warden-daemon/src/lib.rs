pub mod advisory;
mod engine;
pub mod global;
#[cfg(unix)]
pub mod limits;
pub mod passkey;
mod rpc;
pub use rpc::unmanaged;
mod web;
pub use web::{CONSOLE, assets};

use anyhow::{Context, Result, anyhow};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::BufReader,
    sync::{mpsc, oneshot, watch},
};
use warden_core::{read_frame, transport, write_frame};
use warden_store::Store;

// The one database connection lives exclusively on its own thread. Backpressure
// is asynchronous and a committed event wakes every SSE cursor.
type Job = Box<dyn FnOnce(&mut Store) + Send>;
#[derive(Clone)]
struct Database {
    jobs: mpsc::Sender<Job>,
    changes: watch::Sender<i64>,
}
impl Database {
    fn start(mut store: Store, changes: watch::Sender<i64>) -> Result<Self> {
        let (jobs, mut queue) = mpsc::channel::<Job>(256);
        std::thread::Builder::new()
            .name("warden-sqlite".into())
            .spawn(move || {
                while let Some(job) = queue.blocking_recv() {
                    job(&mut store);
                }
            })?;
        Ok(Self { jobs, changes })
    }
    async fn query<T: Send + 'static>(
        &self,
        op: impl FnOnce(&mut Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.jobs
            .send(Box::new(move |store| {
                if let Err(Err(e)) = tx.send(op(store)) {
                    eprintln!("database request failed after disconnect: {e}");
                }
            }))
            .await
            .map_err(|_| anyhow!("database worker stopped"))?;
        rx.await.context("database worker disconnected")?
    }
    async fn append(
        &self,
        kind: &'static str,
        actor: &'static str,
        payload: serde_json::Value,
    ) -> Result<i64> {
        let changes = self.changes.clone();
        self.query(move |s| {
            let id = s.append(kind, actor, &payload)?;
            changes.send_replace(id);
            Ok(id)
        })
        .await
    }
}

#[derive(Clone)]
struct State {
    db: Database,
    shutdown: tokio_util::sync::CancellationToken,
    web_verifications: Arc<tokio::sync::Mutex<std::collections::HashSet<String>>>,
    actions: Arc<tokio::sync::RwLock<()>>,
    root: Arc<PathBuf>,
    web: web::Endpoints,
    pool: warden_runner::chromium::Pool,
    advisory: advisory::Advisories,
    engine: Arc<std::sync::Mutex<engine::Engine>>,
}
impl State {
    async fn action(&self, action: engine::Action) -> Result<serde_json::Value> {
        let submission = match &action {
            engine::Action::Verify(id) => Some(serde_json::json!({"lease_id":id})),
            engine::Action::Decide(id, _, _) => Some(serde_json::json!({"proposal_id":id})),
            _ => None,
        };
        let root = self.root.clone();
        let engine = self.engine.clone();
        // Blueprint replacement must also exclude the fast, independent lease
        // acquisition path while retiring leases bound to the previous hash.
        let guard: Box<dyn Send> = if matches!(
            action,
            engine::Action::SavePlan { .. }
                | engine::Action::Decide(..)
                | engine::Action::Manage
                | engine::Action::Propose(..)
        ) {
            Box::new(self.actions.clone().write_owned().await)
        } else {
            Box::new(self.actions.clone().read_owned().await)
        };
        let shutdown = self.shutdown.clone();
        let mut result = tokio::task::spawn_blocking(move || {
            let _action = guard;
            anyhow::ensure!(!shutdown.is_cancelled(), "daemon shutting down");
            if let engine::Action::Lease(name) = action {
                return engine::Engine::acquire(&root, &name);
            }
            let mut engine = engine
                .lock()
                .map_err(|_| anyhow!("publication coordinator failed"))?;
            anyhow::ensure!(!shutdown.is_cancelled(), "daemon shutting down");
            engine.act(action)
        })
        .await?;
        self.db
            .changes
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        if let Ok(v) = &mut result
            && v["status"] == "pending_human"
            && let Some(id) = v["proposal_id"].as_str()
        {
            v["approval_url"] = serde_json::json!(global::approval_link(&self.root, id)?);
        }
        if let Some(mut context) = submission {
            let blocked = match &result {
                Err(err) => Some(serde_json::json!({"error":err.to_string()})),
                Ok(v) if v["status"] == "pending_human" => Some(v.clone()),
                _ => None,
            };
            if let Some(reason) = blocked {
                context["blocked"] = reason;
                self.advisory.enqueue(context);
            }
        }
        result
    }
    async fn status(&self) -> Result<serde_json::Value> {
        let mut s = self.db.query(|db| db.status()).await?;
        s["chromium_pool"] = self.pool.status()?;
        Ok(s)
    }
}

fn claim_workspace(dir: &Path) -> Result<Option<File>> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    anyhow::ensure!(
        fs::symlink_metadata(dir)?.is_dir(),
        ".warden must be a directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("wardend.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

pub async fn serve(root: PathBuf) -> Result<()> {
    serve_with_advisory(root, None).await
}
pub async fn serve_with_advisory(
    root: PathBuf,
    hook: Option<Arc<dyn advisory::AdvisoryHook>>,
) -> Result<()> {
    let dir = root.join(".warden");
    let Some(_owner) = claim_workspace(&dir)? else {
        return Ok(());
    };
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let signal = async {
        #[cfg(unix)]
        tokio::select! { _ = term.recv() => (), _ = interrupt.recv() => () }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await?;
        Ok::<_, std::io::Error>(())
    };
    tokio::pin!(signal);
    let shutdown = tokio_util::sync::CancellationToken::new();
    let mut store = Store::open(&dir.join("warden.db"))?;
    let pool = warden_runner::chromium::Pool::default();
    let changes = watch::channel(0).0;
    let engine = engine::Engine::open(&root, pool.clone(), changes.clone(), shutdown.clone())?;
    store.recover()?;
    let db = Database::start(store, changes)?;
    let advisory = match hook {
        Some(hook) => advisory::Advisories::start(db.clone(), hook),
        None => advisory::Advisories::configured(db.clone())?,
    };
    let state = Arc::new(State {
        db,
        shutdown,
        web_verifications: Default::default(),
        actions: Default::default(),
        pool,
        advisory,
        root: Arc::new(root),
        web: Default::default(),
        engine: Arc::new(std::sync::Mutex::new(engine)),
    });
    let mut listener = transport::bind(&state.root)?;
    #[cfg(unix)]
    let capacity = limits::ipc_capacity();
    #[cfg(not(unix))]
    let capacity = usize::MAX;
    let mut peers = tokio::task::JoinSet::new();
    let result = loop {
        let peer = tokio::select! {
            biased;
            stopped = &mut signal => break stopped,
            completed = peers.join_next(), if !peers.is_empty() => {
                if let Some(Err(err)) = completed {
                    eprintln!("warden IPC task: {err}");
                }
                continue;
            }
            accepted = transport::accept(&mut listener), if peers.len() < capacity => match accepted {
                Ok(peer) => peer,
                #[cfg(unix)]
                Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    // Other daemon work or system-wide pressure can still exhaust descriptors.
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    continue;
                }
                Err(e) => break Err(e),
            },
        };
        let state = Arc::clone(&state);
        peers.spawn(async move {
            if let Err(err) = serve_peer(peer, state).await {
                eprintln!("warden IPC: {err}");
            }
        });
    };
    state.shutdown.cancel();
    drop(listener);
    peers.shutdown().await;
    let _drained = state.actions.write().await;
    state.pool.shutdown();
    // A gate may have left non-writable directories in its scratch. TempDir
    // destructors cannot report that failure. Sweep under the lifetime lock.
    let scratch = engine::recover_scratch(&state.root);
    #[cfg(unix)]
    fs::remove_file(dir.join("wardend.sock"))?;
    scratch?;
    Ok(result?)
}

async fn serve_peer(peer: transport::Peer, state: Arc<State>) -> Result<()> {
    let mut peer = BufReader::new(peer);
    while let Some(frame) = read_frame(&mut peer).await? {
        if let Some(response) = rpc::handle(&state, &frame).await {
            write_frame(peer.get_mut(), serde_json::to_vec(&response)?).await?;
        }
    }
    Ok(())
}
