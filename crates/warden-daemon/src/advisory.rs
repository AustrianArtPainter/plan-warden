//! Operator-configured L2 callbacks receive a copy of the blocked submission.
//! Their only output is text in the audit stream.
use super::Database;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{future::Future, path::PathBuf, pin::Pin, sync::Arc};
use tokio::sync::mpsc;
pub trait AdvisoryHook: Send + Sync + 'static {
    fn advise(&self, context: Value) -> Pin<Box<dyn Future<Output = Result<String>> + Send + '_>>;
}
struct CommandHook(PathBuf);
impl AdvisoryHook for CommandHook {
    fn advise(&self, context: Value) -> Pin<Box<dyn Future<Output = Result<String>> + Send + '_>> {
        Box::pin(async move {
            use std::process::Stdio;
            use tokio::io::AsyncWriteExt;
            let mut child = tokio::process::Command::new(&self.0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()?;
            let mut input = child.stdin.take().context("missing advisory stdin")?;
            let send = async move {
                input.write_all(&serde_json::to_vec(&context)?).await?;
                drop(input);
                Ok::<_, anyhow::Error>(())
            };
            let (_, out) = tokio::try_join!(send, async { Ok(child.wait_with_output().await?) })?;
            ensure!(
                out.status.success(),
                "advisory plugin exited {}",
                out.status
            );
            Ok(String::from_utf8(out.stdout)?)
        })
    }
}
#[derive(Clone, Default)]
pub(super) struct Advisories(Option<mpsc::Sender<Value>>);
impl Advisories {
    pub(super) fn configured(db: Database) -> Result<Self> {
        let Some(path) = std::env::var_os("WARDEN_ADVISORY_HOOK") else {
            return Ok(Self::default());
        };
        let path = std::fs::canonicalize(path)?;
        Ok(Self::start(db, Arc::new(CommandHook(path))))
    }
    pub(super) fn start(db: Database, hook: Arc<dyn AdvisoryHook>) -> Self {
        let (tx, mut rx) = mpsc::channel::<Value>(32);
        tokio::spawn(async move {
            while let Some(context) = rx.recv().await {
                let outcome = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    hook.advise(context.clone()),
                )
                .await;
                let (kind, text) = match outcome {
                    Ok(Ok(s)) => ("advisory.suggestion", s),
                    Ok(Err(e)) => ("advisory.error", e.to_string()),
                    Err(_) => ("advisory.error", "plugin timed out".into()),
                };
                if let Err(e) = db
                    .append(
                        kind,
                        "advisory",
                        serde_json::json!({"context":context,"text":text}),
                    )
                    .await
                {
                    eprintln!("record advisory: {e}");
                }
            }
        });
        Self(Some(tx))
    }
    pub(super) fn enqueue(&self, context: Value) {
        if let Some(queue) = &self.0
            && let Err(e) = queue.try_send(context)
        {
            eprintln!("advisory queue unavailable: {e}");
        }
    }
}
