//! The registry contains routing metadata only. Requests and event cursors stay
//! with their workspace owner, including while a browser holds an SSE stream.
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    body::Body,
    extract::{Path as Route, Request, State},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    future::IntoFuture,
    io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use warden_core::{read_frame, transport, write_frame};
use warden_daemon::global;

#[derive(Clone)]
struct Registry(PathBuf);
#[derive(PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum ProjectStatus {
    Online,
    Offline,
    Missing,
}

#[derive(Serialize)]
struct Project {
    repo_id: String,
    root_path: PathBuf,
    socket_path: PathBuf,
    last_seen_ms: i64,
    pending_count: i64,
    online: bool,
    status: ProjectStatus,
}

const MISSING: &str = "项目路径已缺失或已不再是有效仓库。请恢复原路径，或从 Hub 移除登记。";
const ACTIVE: &str = "守护进程仍在运行。请先停止该项目的守护进程，再移除登记。";
const UNREGISTERED: &str = "Hub 中没有此项目的登记。";

fn absent_path(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn valid_root(root: &Path) -> Result<bool> {
    match root.canonicalize() {
        Ok(path) if path != root => return Ok(false),
        Err(e) if absent_path(&e) => return Ok(false),
        Err(e) => return Err(e.into()),
        Ok(_) => (),
    }
    match fs::metadata(root.join(".git")) {
        Ok(_) => Ok(git_root(root)?.as_deref() == Some(root)),
        Err(e) if absent_path(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

// A passive connect never calls ensure_daemon. Long Unix addresses are
// resolved relative to a child process's cwd, just like workspace_call.
pub(super) fn daemon_reachable(root: &Path) -> Result<bool> {
    #[cfg(unix)]
    let connected = {
        let path = root.join(".warden/wardend.sock");
        if path.as_os_str().len() >= 104 {
            match fs::metadata(&path) {
                Ok(_) => (),
                Err(e) if absent_path(&e) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
            let out = std::process::Command::new(std::env::current_exe()?)
                .arg("__hub-probe")
                .current_dir(root)
                .output()?;
            ensure!(out.status.success(), "无法探测项目守护进程");
            return Ok(serde_json::from_slice(&out.stdout)?);
        }
        transport::connect_sync(root)
    };
    #[cfg(windows)]
    let connected = fs::File::options()
        .read(true)
        .write(true)
        .open(transport::address(root));
    match connected {
        Ok(_) => Ok(true),
        Err(e) if transport::absent(&e) || absent_path(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn project_status(root: &Path) -> Result<ProjectStatus> {
    if !valid_root(root)? {
        Ok(ProjectStatus::Missing)
    } else if daemon_reachable(root)? {
        Ok(ProjectStatus::Online)
    } else {
        Ok(ProjectStatus::Offline)
    }
}

enum Removal {
    Removed,
    Active,
    Unregistered,
}

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
impl Registry {
    fn db(&self) -> Result<Connection> {
        Ok(Connection::open(self.0.join("registry.sqlite"))?)
    }
    fn register(&self, root: &Path) -> Result<()> {
        let db = self.db()?;
        db.execute("INSERT INTO projects(repo_id,root_path,socket_path,last_seen_ms,pending_count) VALUES(?,?,?,?,0) ON CONFLICT(repo_id) DO UPDATE SET last_seen_ms=excluded.last_seen_ms",
        params![global::repo_id(root),root.to_str(),root.join(".warden/wardend.sock").to_str(),now()?])?;
        Ok(())
    }
    fn projects(&self) -> Result<Vec<Project>> {
        let registry = self.db()?;
        let mut query=registry.prepare(
            "SELECT repo_id,root_path,socket_path,last_seen_ms,pending_count FROM projects ORDER BY root_path"
        )?;
        let mut projects = query
            .query_map([], |row| {
                Ok(Project {
                    repo_id: row.get(0)?,
                    root_path: PathBuf::from(row.get::<_, String>(1)?),
                    socket_path: PathBuf::from(row.get::<_, String>(2)?),
                    last_seen_ms: row.get(3)?,
                    pending_count: row.get(4)?,
                    online: false,
                    status: ProjectStatus::Offline,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(query);
        for p in &mut projects {
            // A permissions or probe error is not evidence of a missing path.
            p.status = project_status(&p.root_path).unwrap_or(ProjectStatus::Offline);
            p.online = p.status == ProjectStatus::Online;
            if p.status == ProjectStatus::Missing {
                continue;
            }
            // Read only the per-project aggregate, including for sleeping
            // projects. Polling the switcher must never wake a daemon.
            let db = Connection::open_with_flags(
                p.root_path.join(".warden/warden.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            );
            if let Ok(db)=db && let Ok(count)=db.query_row(
                "SELECT (SELECT count(*) FROM contract_proposals WHERE status='pending_human') +
                        (SELECT count(*) FROM plan_proposals WHERE status='pending_human')",
                [],|row|row.get(0)
            ){p.pending_count=count;}
            if p.online {
                p.last_seen_ms = now()?;
            }
            registry.execute(
                "UPDATE projects SET pending_count=?,last_seen_ms=? WHERE repo_id=?",
                params![p.pending_count, p.last_seen_ms, p.repo_id],
            )?;
        }
        Ok(projects)
    }
    fn root(db: &Connection, id: &str) -> Result<Option<PathBuf>> {
        Ok(db
            .query_row(
                "SELECT root_path FROM projects WHERE repo_id=?",
                [id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(Into::into))
    }
    fn remove(&self, id: &str) -> Result<Removal> {
        let path = self.0.join("registry.sqlite");
        if !path.try_exists()? {
            return Ok(Removal::Unregistered);
        }
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(root) = Self::root(&tx, id)? else {
            return Ok(Removal::Unregistered);
        };
        // Hold the existing lifetime lock through commit. This also protects
        // a daemon that has claimed its workspace but hasn't bound IPC yet.
        let _owner = match fs::File::open(root.join(".warden/wardend.lock")) {
            Ok(file) => match file.try_lock() {
                Ok(()) => Some(file),
                Err(fs::TryLockError::WouldBlock) => return Ok(Removal::Active),
                Err(fs::TryLockError::Error(e)) => return Err(e.into()),
            },
            Err(e) if absent_path(&e) => None,
            Err(e) => return Err(e.into()),
        };
        if daemon_reachable(&root)? {
            return Ok(Removal::Active);
        }
        tx.execute("DELETE FROM projects WHERE repo_id=?", [id])?;
        tx.commit()?;
        Ok(Removal::Removed)
    }
}

pub fn remove(id: &str) -> Result<()> {
    match Registry(global::directory()?).remove(id)? {
        Removal::Removed => {
            println!("已从 Hub 移除项目登记 {id}");
            Ok(())
        }
        Removal::Active => anyhow::bail!(ACTIVE),
        Removal::Unregistered => anyhow::bail!(UNREGISTERED),
    }
}
pub fn git_root(dir: &Path) -> Result<Option<PathBuf>> {
    let mut cmd = std::process::Command::new("git");
    for k in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
    ] {
        cmd.env_remove(k);
    }
    let result = cmd
        .current_dir(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    if !result.status.success() {
        return Ok(None);
    }
    Ok(Some(
        PathBuf::from(std::str::from_utf8(&result.stdout)?.trim_end_matches(['\r', '\n']))
            .canonicalize()?,
    ))
}
#[cfg(unix)]
async fn connect(dir: &Path) -> std::io::Result<transport::Client> {
    tokio::net::UnixStream::connect(dir.join("hub.sock")).await
}
#[cfg(windows)]
async fn connect(dir: &Path) -> std::io::Result<transport::Client> {
    transport::connect(dir).await
}
async fn ensure_hub(dir: &Path) -> Result<transport::Client> {
    Ok(match connect(dir).await {
        Ok(p) => p,
        Err(e) if transport::absent(&e) => {
            let mut child = super::client::spawn_service(dir, "hub")?;
            timeout(Duration::from_secs(5), async {
                loop {
                    match connect(dir).await {
                        Ok(p) => break Ok::<_, anyhow::Error>(p),
                        Err(e) if transport::absent(&e) => (),
                        Err(e) => return Err(e.into()),
                    }
                    if let Some(s) = child.try_wait()? {
                        ensure!(
                            s.success(),
                            "Hub startup failed ({s}), run warden hub for diagnostics"
                        );
                    }
                    sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .context("Hub startup timed out")??
        }
        Err(e) => return Err(e.into()),
    })
}

pub async fn register(root: &Path) -> Result<()> {
    let dir = global::private_directory()?;
    ensure!(
        !dir.canonicalize()?.starts_with(root),
        "Warden user configuration must be outside the repository"
    );
    let mut peer = ensure_hub(&dir).await?;
    write_frame(&mut peer, serde_json::to_vec(&json!({"root_path":root}))?).await?;
    let frame = timeout(
        Duration::from_secs(8),
        read_frame(&mut BufReader::new(peer)),
    )
    .await??
    .context("Hub disconnected")?;
    let result: Value = serde_json::from_slice(&frame)?;
    ensure!(
        result["registered"] == true,
        "Hub registration: {}",
        result["error"]
    );
    Ok(())
}
async fn ipc(mut peer: transport::Peer, r: Registry) -> Result<()> {
    let bytes = timeout(
        Duration::from_secs(5),
        read_frame(&mut BufReader::new(&mut peer)),
    )
    .await??
    .context("no registration")?;
    let result = async {
        #[derive(Deserialize)]
        struct Registration {
            root_path: PathBuf,
        }
        let msg: Registration = serde_json::from_slice(&bytes)?;
        let root = msg.root_path.canonicalize()?;
        ensure!(
            git_root(&root)?.as_ref() == Some(&root),
            "expected Git worktree root"
        );
        ensure!(
            !r.0.canonicalize()?.starts_with(&root),
            "user configuration must be outside repository"
        );
        workspace_call(&root, "warden.manage").await?;
        r.register(&root)?;
        Ok::<_, anyhow::Error>(json!({"registered":true,"repo_id":global::repo_id(&root)}))
    }
    .await
    .unwrap_or_else(|e| json!({"error":format!("{e:#}")}));
    write_frame(&mut peer, serde_json::to_vec(&result)?).await?;
    Ok(())
}
async fn workspace_call(root: &Path, method: &str) -> Result<Value> {
    // Long Unix socket addresses require entering the repo, which is only
    // safe in a child. Normal requests use the direct IPC client.
    #[cfg(unix)]
    if root.join(".warden/wardend.sock").as_os_str().len() >= 104 {
        let mut cmd = tokio::process::Command::new(std::env::current_exe()?);
        cmd.current_dir(root);
        match method {
            "warden.manage" => cmd.arg("__manage"),
            "warden.web" => cmd.args(["web", "--port", "0"]),
            _ => cmd.arg("status"),
        };
        let out = cmd.output().await?;
        ensure!(
            out.status.success(),
            "repository daemon unavailable: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok(serde_json::from_slice(&out.stdout)?);
    }
    super::client::call(root, method, json!({"port":0})).await
}
pub async fn serve(port: u16) -> Result<()> {
    let dir = global::private_directory()?;
    let mut owner = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("hub.lock"))?;
    match owner.try_lock() {
        Ok(()) => (),
        Err(std::fs::TryLockError::WouldBlock) => return Ok(()),
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    };
    use std::io::Write;
    owner.set_len(0)?;
    writeln!(owner, "{}", std::process::id())?;
    let http = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .context("bind localhost Hub")?;
    let port = http.local_addr()?.port();
    let r = Registry(dir.clone());
    {
        let db = r.db()?;
        db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS hub(port INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS projects(repo_id TEXT PRIMARY KEY,root_path TEXT NOT NULL,socket_path TEXT NOT NULL,last_seen_ms INTEGER NOT NULL,pending_count INTEGER NOT NULL);")?;
        db.execute("INSERT OR REPLACE INTO hub(rowid,port) VALUES(1,?)", [port])?;
    }
    #[cfg(unix)]
    let mut socket = {
        use std::os::unix::fs::FileTypeExt;
        let path = dir.join("hub.sock");
        if let Ok(m) = fs::symlink_metadata(&path) {
            ensure!(m.file_type().is_socket(), "invalid hub.sock");
            fs::remove_file(&path)?;
        }
        tokio::net::UnixListener::bind(path)?
    };
    #[cfg(windows)]
    let mut socket = transport::bind(&dir)?;
    let app = warden_daemon::assets()
        .route(
            "/",
            get(async || axum::response::Html(include_str!("../web/hub.html"))),
        )
        .route(
            "/hub.js",
            get(async || {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!("../web/hub.js"),
                )
            }),
        )
        .route(
            "/projects/{id}/console",
            get(async || axum::response::Html(warden_daemon::CONSOLE)),
        )
        .route("/api/hub/projects", get(projects))
        .route("/api/hub/projects/{id}", delete(remove_project))
        .route("/projects/{id}/api/{*path}", get(proxy).post(proxy))
        .layer(middleware::from_fn_with_state(port, localhost))
        .with_state(r.clone());
    let web = axum::serve(http, app).into_future();
    tokio::pin!(web);
    loop {
        tokio::select! {
            result=&mut web=>return Ok(result?),
            peer=transport::accept(&mut socket)=>{
                let peer=peer?;let registry=r.clone();tokio::spawn(async move{let _=ipc(peer,registry).await;});
            }
        }
    }
}
pub async fn localhost(State(port): State<u16>, req: Request, next: Next) -> Response {
    if !trusted(port, &req) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let embedded = req.uri().path().starts_with("/projects/")
        && req.uri().path().ends_with("/console")
        && !req.uri().path().contains("/api/");
    let policy = if embedded {
        "default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
    } else {
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    };
    let mut res = next.run(req).await;
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CONTENT_SECURITY_POLICY, policy),
    ] {
        res.headers_mut().insert(name, value.parse().unwrap());
    }
    res
}
async fn projects(State(registry): State<Registry>) -> Response {
    match tokio::task::spawn_blocking(move || registry.projects()).await {
        Ok(Ok(projects)) => Json(json!({"projects":projects})).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
fn project_error(code: StatusCode, message: &str) -> Response {
    (code, Json(json!({"error":message}))).into_response()
}
async fn remove_project(State(r): State<Registry>, Route(id): Route<String>) -> Response {
    match tokio::task::spawn_blocking(move || r.remove(&id)).await {
        Ok(Ok(Removal::Removed)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Ok(Removal::Active)) => project_error(StatusCode::CONFLICT, ACTIVE),
        Ok(Ok(Removal::Unregistered)) => project_error(StatusCode::NOT_FOUND, UNREGISTERED),
        _ => project_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "无法确认可以安全移除。请检查项目和登记库的访问权限后重试。",
        ),
    }
}
async fn proxy(
    State(r): State<Registry>,
    Route((id, _)): Route<(String, String)>,
    req: Request,
) -> Response {
    let result = async {
        let Some(root) = Registry::root(&r.db()?, &id)? else {
            return Ok(project_error(StatusCode::NOT_FOUND, UNREGISTERED));
        };
        let root = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok(valid_root(&root)?.then_some(root))
        })
        .await??;
        let Some(root) = root else {
            return Ok(project_error(StatusCode::GONE, MISSING));
        };
        let url = workspace_call(&root, "warden.web").await?;
        let addr: SocketAddr = url["url"]
            .as_str()
            .and_then(|s| s.strip_prefix("http://"))
            .context("invalid daemon endpoint")?
            .parse()?;
        ensure!(addr.ip() == Ipv4Addr::LOCALHOST, "expected local daemon");
        let stream = TcpStream::connect(addr).await?;
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let path = req
            .uri()
            .path_and_query()
            .context("missing path")?
            .as_str()
            .strip_prefix(&format!("/projects/{id}"))
            .context("invalid project path")?;
        let mut builder = hyper::Request::builder()
            .method(req.method())
            .uri(path)
            .header(header::HOST, addr.to_string());
        if req.method() == Method::POST {
            builder = builder.header(header::ORIGIN, format!("http://{addr}"));
        }
        for name in [
            header::CONTENT_TYPE,
            header::HeaderName::from_static("last-event-id"),
        ] {
            if let Some(v) = req.headers().get(&name) {
                builder = builder.header(name, v);
            }
        }
        let response = send.send_request(builder.body(req.into_body())?).await?;
        let mut out = Response::builder().status(response.status());
        if let Some(v) = response.headers().get(header::CONTENT_TYPE) {
            let mime = v.to_str()?.split(';').next().unwrap_or("");
            ensure!(
                matches!(
                    mime,
                    "application/json" | "text/plain" | "text/event-stream"
                ),
                "unexpected project response type"
            );
            out = out.header(header::CONTENT_TYPE, v);
        }
        Ok::<_, anyhow::Error>(out.body(Body::new(response.into_body()))?)
    }
    .await;
    result.unwrap_or_else(|e| {
        eprintln!("Hub project proxy: {e:#}");
        project_error(
            StatusCode::BAD_GATEWAY,
            "暂时无法连接项目守护进程。请检查仓库路径，并在项目目录运行 warden daemon 后重试。",
        )
    })
}

fn trusted(port: u16, req: &Request) -> bool {
    let origin = global::origin(port);
    let single = |name| {
        let mut values = req.headers().get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(value)
    };
    single(header::HOST) == origin.strip_prefix("http://")
        && (req.method() == Method::GET || single(header::ORIGIN) == Some(&origin))
}
