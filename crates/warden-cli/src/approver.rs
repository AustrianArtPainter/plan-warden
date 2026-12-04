use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;
use std::{io::IsTerminal, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Mutex};
use warden_daemon::{global, passkey};
#[derive(clap::Subcommand)]
pub enum Approver {
    Enroll {
        #[arg(long, default_value = "个人 Passkey")]
        note: String,
    },
    List,
    Revoke {
        id: String,
    },
}
struct Window {
    token: String,
    challenge: String,
    origin: String,
    note: String,
    done: tokio::sync::oneshot::Sender<bool>,
}
type Session = Arc<Mutex<Option<Window>>>;
fn authorized(h: &HeaderMap, w: &Window) -> bool {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        == Some(&w.token)
}
async fn options(State(s): State<Session>, h: HeaderMap) -> Response {
    let session = s.lock().await;
    let Some(w) = session.as_ref().filter(|w| authorized(&h, w)) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    Json(
        json!({"challenge":w.challenge,"rp":{"name":"Plan Warden","id":"localhost"},
        "user":{"id":"d2FyZGVuLWh1bWFu","name":"warden-human","displayName":"Plan Warden 审批人"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}],"timeout":90000,"attestation":"none",
        "authenticatorSelection":{"userVerification":"required"}}),
    )
    .into_response()
}
async fn finish(
    State(s): State<Session>,
    h: HeaderMap,
    Json(data): Json<passkey::Registration>,
) -> Response {
    let mut session = s.lock().await;
    if !session.as_ref().is_some_and(|w| authorized(&h, w)) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let w = session.take().unwrap();
    let result = passkey::enroll(data, &w.challenge, &w.origin, w.note);
    let _ = w.done.send(result.is_ok());
    match result {
        Ok(()) => Json(json!({"enrolled":true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}
pub async fn run(cmd: Approver) -> Result<()> {
    match cmd {
        Approver::List => {
            println!("{}", serde_json::to_string_pretty(&passkey::list()?)?);
            Ok(())
        }
        Approver::Revoke { id } => passkey::revoke(&id),
        Approver::Enroll { note } => {
            ensure!(
                std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
                "run enrollment interactively in a native terminal"
            );
            if let Some(root) = super::hub::git_root(&std::env::current_dir()?)? {
                ensure!(
                    !global::private_directory()?
                        .canonicalize()?
                        .starts_with(root),
                    "approver keys must be stored outside the repository"
                );
            }
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let origin = global::origin(port);
            let token = passkey::token()?;
            let url = format!("{origin}/#{token}");
            let (done, finished) = tokio::sync::oneshot::channel();
            let session = Arc::new(Mutex::new(Some(Window {
                token,
                challenge: passkey::token()?,
                origin,
                note,
                done,
            })));
            let app = Router::new()
                .route("/", get(async || Html(include_str!("../web/enroll.html"))))
                .route(
                    "/enroll.js",
                    get(async || {
                        (
                            [(header::CONTENT_TYPE, "text/javascript")],
                            include_str!("../web/enroll.js"),
                        )
                    }),
                )
                .route("/options", post(options))
                .route("/finish", post(finish))
                .layer(middleware::from_fn_with_state(port, super::hub::localhost))
                .with_state(session);
            #[cfg(target_os = "macos")]
            let mut open = std::process::Command::new("/usr/bin/open");
            #[cfg(target_os = "windows")]
            let mut open = {
                let mut c = std::process::Command::new("rundll32");
                c.arg("url.dll,FileProtocolHandler");
                c
            };
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let mut open = std::process::Command::new("xdg-open");
            let mut child = open.arg(url).spawn().context("open enrollment browser")?;
            tokio::task::spawn_blocking(move || child.wait());
            println!("请在浏览器中确认注册。注册窗口将在两分钟后关闭。");
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = stopped.await;
                    })
                    .await
            });
            let outcome = tokio::time::timeout(Duration::from_secs(120), finished).await;
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(2), server).await???;
            ensure!(
                outcome.context("enrollment expired")??,
                "credential registration failed"
            );
            println!("审批凭证已注册。");
            Ok(())
        }
    }
}
