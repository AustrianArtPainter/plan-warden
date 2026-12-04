use super::{
    State,
    engine::{self, Action},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State as AppState},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{
        Html, IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    convert::Infallible,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::{net::TcpListener, sync::Mutex};
use warden_sandbox::snapshot;

#[derive(Clone, Default)]
pub(super) struct Endpoints(Arc<Mutex<HashMap<u16, SocketAddr>>>);

pub(super) async fn listen(state: &State, port: u16) -> Result<Value> {
    let mut endpoints = state.web.0.lock().await;
    if let Some(addr) = endpoints.get(&port) {
        return Ok(json!({"url":format!("http://{addr}")}));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let addr = listener.local_addr()?;
    endpoints.insert(port, addr);
    endpoints.insert(addr.port(), addr);
    let app = assets()
        .route("/", get(async || Html(CONSOLE)))
        .route(
            "/api/proposals/{id}/{decision}/{ceremony}",
            post(passkey_decision),
        )
        .route(
            "/api/passkeys",
            get(async || {
                reply(crate::passkey::list().map(|v| json!({"configured":!v.is_empty()})))
            }),
        )
        .route("/api/targets/{id}/lease", post(acquire))
        .route("/api/leases/{id}/verify", post(verify))
        .route("/api/leases/{id}/release", post(release))
        .route("/api/targets/{id}/rollback", post(rollback))
        .route("/api/tags", post(tag))
        .route("/api/plan", get(read_plan).post(write_plan))
        .route("/api/contracts", get(contracts))
        .route("/api/attestations/{id}/logs/{index}/{stream}", get(log))
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/events/{id}/logs/{stream}", get(event_log))
        .route("/api/leases/{id}/advisories", get(lease_advisories))
        .route("/api/dashboard", get(dashboard))
        .route("/api/proposals/{id}/{decision}", post(decide))
        .route("/api/attestations/{id}", get(receipt))
        .layer(middleware::from_fn_with_state(addr, same_origin))
        .with_state(state.clone());
    let endpoints = state.web.clone();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("warden web: {e}");
        }
        endpoints.0.lock().await.retain(|_, v| *v != addr);
    });
    Ok(json!({"url":format!("http://{addr}")}))
}

const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
pub const CONSOLE: &str = include_str!("../web/index.html");
pub fn assets<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route(
            "/app.css",
            get(async || ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)),
        )
        .route(
            "/app.js",
            get(async || {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    APP_JS,
                )
            }),
        )
}

async fn passkey_decision(
    AppState(s): AppState<State>,
    Path((id, decision, ceremony)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let proof = match ceremony.as_str() {
        "challenge" => engine::Proof::Challenge,
        "assertion" => match serde_json::from_value(body) {
            Ok(v) => engine::Proof::Passkey(v),
            Err(e) => return reply(Err(e.into())),
        },
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    reply(s.action(Action::Decide(id, decision, proof)).await)
}
// Match this listener, including the ephemeral port. Never trust forwarded headers.
fn trusted_request(addr: SocketAddr, req: &Request) -> bool {
    let authority = addr.to_string();
    let localhost = format!("localhost:{}", addr.port());
    let single = |name| {
        let mut all = req.headers().get_all(name).iter();
        let value = all.next()?.to_str().ok()?;
        all.next().is_none().then_some(value)
    };
    let host = single(header::HOST);
    let trusted = host.is_some_and(|h| {
        h == authority
            || h == localhost
            || (addr.port() == 80 && matches!(h, "localhost" | "127.0.0.1"))
    });
    trusted
        && (req.method() != Method::POST
            || single(header::ORIGIN)
                == Some(format!("http://{}", host.unwrap_or_default()).as_str()))
}
async fn same_origin(AppState(addr): AppState<SocketAddr>, req: Request, next: Next) -> Response {
    if !trusted_request(addr, &req) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"expected loopback Host and matching Origin"})),
        )
            .into_response();
    }
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res
}

async fn status(AppState(state): AppState<State>) -> Response {
    match state.status().await {
        Ok(value) => Json(value).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct Cursor {
    after: Option<u64>,
}

async fn events(
    AppState(state): AppState<State>,
    Query(query): Query<Cursor>,
    headers: HeaderMap,
) -> Response {
    let db = state.db;
    let cursor = match headers.get("last-event-id") {
        Some(h) => h.to_str().ok().and_then(|v| v.parse::<u64>().ok()),
        None => Some(query.after.unwrap_or(0)),
    };
    let Some(mut after) = cursor.and_then(|v| i64::try_from(v).ok()) else {
        return (StatusCode::BAD_REQUEST, "invalid event cursor").into_response();
    };
    let mut changed = db.changes.subscribe();
    let stream = async_stream::stream! {
        loop {
            match db.query(move |s| s.events_after(after)).await {
                Ok(rows) if rows.is_empty() => {
                    if changed.changed().await.is_err() { break; }
                }
                Ok(rows) => for row in rows {
                    after = row.id;
                    let data = match serde_json::to_string(&row) {
                        Ok(data) => data,
                        Err(e) => { eprintln!("encode event {after}: {e}"); return; }
                    };
                    yield Ok::<_,Infallible>(Event::default().id(after.to_string()).data(data));
                },
                Err(e) => {
                    eprintln!("warden event stream: {e}");
                    break;
                }
            }
        }
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::default().event(Event::default().event("heartbeat").data("live")))
        .into_response()
}

fn reply(result: anyhow::Result<Value>) -> Response {
    match result {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            if e.downcast_ref::<rusqlite::Error>()
                .is_some_and(|err| matches!(err, rusqlite::Error::QueryReturnedNoRows))
            {
                StatusCode::NOT_FOUND
            } else if e.to_string().contains("Conflict:") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            },
            Json(json!({"error":format!("{e:#}")})),
        )
            .into_response(),
    }
}
#[derive(Deserialize)]
struct Signature {
    signature: String,
}
async fn decide(
    AppState(state): AppState<State>,
    Path((id, decision)): Path<(String, String)>,
    Json(signed): Json<Signature>,
) -> Response {
    if signed.signature.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "missing signature").into_response();
    }
    let action = Action::Decide(id, decision, engine::Proof::Ssh(signed.signature));
    reply(state.action(action).await)
}
async fn acquire(AppState(s): AppState<State>, Path(id): Path<String>) -> Response {
    reply(s.action(Action::Lease(id)).await)
}
async fn rollback(AppState(s): AppState<State>, Path(id): Path<String>) -> Response {
    reply(s.action(Action::Rollback(id)).await)
}
#[derive(Deserialize)]
struct Release {
    #[serde(default = "yes")]
    keep_worktree: bool,
    #[serde(default)]
    resume: bool,
}
fn yes() -> bool {
    true
}
async fn release(
    AppState(s): AppState<State>,
    Path(id): Path<String>,
    Json(options): Json<Release>,
) -> Response {
    reply(
        s.action(Action::Release {
            id,
            keep_worktree: options.keep_worktree,
            resume: options.resume,
        })
        .await,
    )
}
#[derive(Deserialize)]
struct Tag {
    name: String,
}
async fn tag(AppState(s): AppState<State>, Json(tag): Json<Tag>) -> Response {
    reply(s.action(Action::Tag(tag.name)).await)
}

async fn verify(AppState(s): AppState<State>, Path(id): Path<String>) -> Response {
    match s.schedule_verification(id).await {
        Ok(accepted) => (StatusCode::ACCEPTED, Json(accepted)).into_response(),
        Err(e) => reply(Err(e)),
    }
}

#[derive(Deserialize)]
struct Blueprint {
    yaml: String,
    #[serde(default)]
    dry_run: bool,
    revision: Option<String>,
}
async fn read_plan(AppState(s): AppState<State>) -> Response {
    let result = tokio::fs::read_to_string(s.root.join(".warden/plan.yaml")).await;
    match result {
        Ok(yaml) => {
            Json(json!({"revision":blake3::hash(yaml.as_bytes()).to_hex().as_str(),"yaml":yaml}))
                .into_response()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Json(json!({"revision":"","yaml":""})).into_response()
        }
        Err(e) => reply(Err(e.into())),
    }
}
async fn write_plan(AppState(s): AppState<State>, Json(b): Json<Blueprint>) -> Response {
    if b.dry_run {
        return reply(
            tokio::task::spawn_blocking(move || {
                let (plan, hash) = engine::parse_plan(b.yaml.as_bytes())?;
                Ok(json!({"valid":true,"targets":plan.targets.len(),"revision":hash}))
            })
            .await
            .unwrap_or_else(|e| Err(e.into())),
        );
    }
    if s.db
        .query(|store| {
            Ok(store
                .connection()
                .prepare("SELECT 1 FROM plan_authority")?
                .exists([])?)
        })
        .await
        .unwrap_or(true)
    {
        return reply(
            s.action(Action::Propose(b.yaml, "Web 控制台提交的蓝图".into()))
                .await,
        );
    }
    reply(
        s.action(Action::SavePlan {
            yaml: b.yaml,
            revision: b.revision,
        })
        .await,
    )
}
async fn contracts(AppState(s): AppState<State>) -> Response {
    let result = async {
        let bytes = match tokio::fs::read(s.root.join(".warden/contracts.lock")).await {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(json!({"contracts":warden_analyzer::contracts::decode(bytes.as_deref())?.into_values().collect::<Vec<_>>()}))
    }.await;
    reply(result)
}

#[derive(Deserialize)]
struct Inspect {
    #[serde(default = "yes")]
    notify: bool,
}
async fn receipt(
    AppState(s): AppState<State>,
    Path(id): Path<String>,
    Query(query): Query<Inspect>,
) -> Response {
    let result =
        s.db.query(move |store| {
            let mut r = store.receipt(&id)?;
            let advice = store.advisories(r["attestation_id"].as_str(), r["lease_id"].as_str())?;
            if query.notify {
                s.advisory.enqueue(json!({"viewed_attestation":r}));
            }
            r["advisories"] = json!(advice);
            Ok(r)
        })
        .await;
    reply(result)
}

async fn log(
    AppState(s): AppState<State>,
    Path((id, index, stream)): Path<(String, usize, String)>,
) -> Response {
    let result =
        s.db.query(move |store| {
            let receipt = store.receipt(&id)?;
            let proof = &receipt["gate_proofs"][index];
            ensure!(
                proof["stderr_hash"].is_string(),
                "log not recorded for this receipt"
            );
            log_hash(proof, &stream)
        })
        .await;
    stream_log(&s, result).await
}

fn log_hash(record: &Value, stream: &str) -> Result<String> {
    let key = match stream {
        "stdout" => "stdout_hash",
        "stderr" => "stderr_hash",
        _ => anyhow::bail!("unknown output stream"),
    };
    Ok(record[key]
        .as_str()
        .context("missing log digest")?
        .to_owned())
}

async fn event_log(
    AppState(s): AppState<State>,
    Path((id, stream)): Path<(i64, String)>,
) -> Response {
    let result = s.db.query(move |db| {
        let raw: String = db.connection().query_row("SELECT payload_json FROM events WHERE id=? AND actor='wardend' AND event_type IN ('gate.finished','gate.failed','gate.cancelled')",[id],|r| r.get(0))?;
        log_hash(&serde_json::from_str(&raw)?, &stream)
    }).await;
    stream_log(&s, result).await
}

async fn lease_advisories(AppState(s): AppState<State>, Path(id): Path<String>) -> Response {
    reply(
        s.db.query(move |db| Ok(json!(db.advisories(None, Some(&id))?)))
            .await,
    )
}

async fn stream_log(s: &State, result: Result<String>) -> Response {
    let root = s.root.clone();
    let data = async {
        let hash = result?;
        tokio::task::spawn_blocking(move || snapshot::read_object(&root.join(".warden/cas"), &hash))
            .await?
    }
    .await;
    match data {
        Ok(bytes) => ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bytes).into_response(),
        Err(e) => reply(Err(e)),
    }
}

async fn dashboard(AppState(state): AppState<State>) -> Response {
    let root = state.root.clone();
    let result = state
        .db
        .query(move |s| {
            let mut data = s.dashboard()?;
            for p in data["proposals"].as_array_mut().into_iter().flatten() {
                if let Some(yaml) = p["yaml"].as_str() {
                    p["targets"] = serde_yaml_ng::from_str::<Value>(yaml)?["targets"].take();
                }
            }
            data["project"] = json!(root.file_name().unwrap_or_default().to_string_lossy());
            data["targets"] = json!([]);
            match std::fs::read(root.join(".warden/plan.yaml")) {
                Ok(bytes) => match engine::parse_plan(&bytes) {
                    Ok(_) => {
                        data["targets"] =
                            serde_yaml_ng::from_slice::<Value>(&bytes)?["targets"].take()
                    }
                    Err(e) => data["plan_error"] = json!(e.to_string()),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            Ok(data)
        })
        .await;
    reply(result)
}
