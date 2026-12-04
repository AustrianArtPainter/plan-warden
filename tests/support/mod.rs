//! Drive the shipped CLI, detached-worktree Git plumbing, Node, SSH signatures,
//! IPC and on-disk SQLite. Every workspace and daemon belongs to one test.
mod hub;
use anyhow::{Context, Result, ensure};
use hub::TestHub;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

pub const BIN: &str = env!("CARGO_BIN_EXE_warden");
pub fn output(cmd: &mut Command) -> Result<Vec<u8>> {
    let o = cmd.output()?;
    ensure!(
        o.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    Ok(o.stdout)
}
pub fn write(root: &Path, p: &str, b: impl AsRef<[u8]>) -> Result<()> {
    let path = root.join(p);
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(path, b)?;
    Ok(())
}
pub fn g(id: &str, cmd: &str) -> Value {
    json!({"id":id,"cmd":cmd,"network":false,"deterministic":true})
}
pub fn target(id: &str, scope: &[&str], gates: Vec<Value>) -> Value {
    json!({"id":id,"scope":{"write":scope},"gates":gates})
}
pub struct Ws {
    hub: TestHub,
    _dir: TempDir,
    pub root: PathBuf,
    pub daemon: Child,
}
impl Drop for Ws {
    fn drop(&mut self) {
        #[cfg(unix)]
        if matches!(self.daemon.try_wait(), Ok(None)) {
            unsafe {
                libc::kill(self.daemon.id() as i32, libc::SIGTERM);
            }
        }
        #[cfg(not(unix))]
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}
impl Ws {
    pub fn new(
        targets: Vec<Value>,
        files: &[(&str, &str)],
        signers: Option<&Path>,
    ) -> Result<Self> {
        Self::configured(targets, files, signers, &[])
    }
    pub fn configured(
        targets: Vec<Value>,
        files: &[(&str, &str)],
        signers: Option<&Path>,
        settings: &[(&str, &str)],
    ) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?.join("repo");
        fs::create_dir(&root)?;
        let git = |args: &[&str]| output(Command::new("git").current_dir(&root).args(args));
        git(&["init", "-q"])?;
        git(&["config", "user.name", "Integration test"])?;
        git(&["config", "user.email", "test@localhost"])?;
        write(
            &root,
            ".warden/plan.yaml",
            json!({"version":2,"targets":targets}).to_string(),
        )?;
        for (p, b) in files {
            write(&root, p, b)?;
        }
        git(&["add", "-f", "."])?;
        git(&["commit", "-qm", "fixture"])?;
        let mut cmd = Command::new(BIN);
        let hub = TestHub(dir.path().join("user-config"));
        hub.configure(&mut cmd)
            .arg("daemon")
            .current_dir(&root)
            .env_remove("WARDEN_ALLOWED_SIGNERS")
            .stderr(Stdio::inherit());
        if let Some(allowed) = signers {
            cmd.env("WARDEN_ALLOWED_SIGNERS", allowed);
        }
        cmd.envs(settings.iter().copied());
        let daemon = cmd.spawn()?;
        let mut ws = Self {
            hub,
            _dir: dir,
            root,
            daemon,
        };
        let start = Instant::now();
        while !ws.root.join(".warden/wardend.sock").exists() {
            #[cfg(windows)]
            {
                if ws.root.join(".warden/warden.db").exists() {
                    break;
                }
            }
            ensure!(ws.daemon.try_wait()?.is_none(), "daemon exited");
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "daemon never bound socket"
            );
            thread::sleep(Duration::from_millis(5));
        }
        Ok(ws)
    }
    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        self.hub
            .configure(&mut c)
            .current_dir(&self.root)
            .args(args);
        c
    }
    pub fn cli(&self, args: &[&str]) -> Result<Value> {
        Ok(serde_json::from_slice(&output(&mut self.command(args))?)?)
    }
    pub fn refuse(&self, args: &[&str], why: &str) -> Result<Output> {
        let o = self.command(args).output()?;
        ensure!(
            !o.status.success() && String::from_utf8_lossy(&o.stderr).contains(why),
            "expected {why}, got {o:?}"
        );
        Ok(o)
    }
    pub fn db(&self) -> Result<Connection> {
        Ok(Connection::open(self.root.join(".warden/warden.db"))?)
    }
    pub fn lease(&self, name: &str) -> Result<(String, PathBuf)> {
        let l = self.cli(&["lease", name])?;
        let work = PathBuf::from(l["worktree_path"].as_str().context("worktree")?);
        assert!(work.join(".git").is_file());
        assert_ne!(work, self.root);
        Ok((l["lease_id"].as_str().context("lease")?.into(), work))
    }
    pub fn pending(&self, l: &str) -> Result<Value> {
        Ok(serde_json::from_slice(
            &self.refuse(&["verify", l], "pending_human")?.stdout,
        )?)
    }
    pub fn rpc(&self, method: &str, p: Value) -> Result<Value> {
        let mut child = self
            .command(&["mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        writeln!(
            child.stdin.take().unwrap(),
            "{}",
            warden_core::request(method, p)
        )?;
        let o = child.wait_with_output()?;
        ensure!(o.status.success(), "MCP proxy failed");
        Ok(serde_json::from_slice(&o.stdout)?)
    }
    pub fn synchronized_verify(
        &self,
        l: &str,
        on_gate: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Value> {
        let mut child = self
            .command(&["verify", l])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let start = Instant::now();
        let marker = loop {
            use rusqlite::OptionalExtension;
            let scratch:Option<String>=self.db()?.query_row("SELECT json_extract(payload_json,'$.scratch') FROM events WHERE event_type='gate.started' ORDER BY id DESC LIMIT 1",[],|r|r.get(0)).optional()?;
            let marker = scratch
                .map(|s| PathBuf::from(s).join("entered"))
                .filter(|p| p.is_file());
            if let Some(path) = marker {
                break path;
            }
            if child.try_wait()?.is_some() {
                anyhow::bail!(
                    "gate exited before barrier: {:?}",
                    child.wait_with_output()?
                );
            }
            ensure!(
                start.elapsed() < Duration::from_secs(15),
                "gate barrier timeout"
            );
            thread::sleep(Duration::from_millis(5));
        };
        on_gate(marker.parent().unwrap())?;
        fs::write(marker.with_file_name("release"), "go")?;
        let o = child.wait_with_output()?;
        ensure!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        Ok(serde_json::from_slice(&o.stdout)?)
    }
}
