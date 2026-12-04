//! Each test owns a real hub, trust store, repositories and daemon processes.
pub mod support;
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use support::{BIN, output};
const PLAN: &str = "version: 2\ntargets:\n- id: T\n  scope: {write: [result]}\n  require_human: true\n  gates: [{id: unit, cmd: 'node --version', network: false, deterministic: true}]\n";

struct Fixture {
    hub: Child,
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    config: PathBuf,
    port: u16,
    repos: Vec<PathBuf>,
}
impl Fixture {
    fn new() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?;
        let config = dir.join("config");
        fs::create_dir(&config)?;
        let key = dir.join("key");
        output(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key),
        )?;
        fs::write(
            dir.join("allowed"),
            format!(
                "warden-human {}",
                fs::read_to_string(key.with_extension("pub"))?
            ),
        )?;
        let hub = Command::new(BIN)
            .current_dir(&dir)
            .args(["hub", "--port", "0"])
            .env("WARDEN_CONFIG_DIR", &config)
            .env("WARDEN_ALLOWED_SIGNERS", dir.join("allowed"))
            .env("WARDEN_DISABLE_NOTIFICATIONS", "1")
            .spawn()?;
        let mut f = Self {
            hub,
            _tmp: tmp,
            dir,
            config,
            port: 0,
            repos: vec![],
        };
        let start = Instant::now();
        loop {
            ensure!(f.hub.try_wait()?.is_none(), "hub failed");
            if let Ok(conn) = Connection::open_with_flags(
                f.config.join("registry.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) && let Ok(port) = conn.query_row("SELECT port FROM hub", [], |r| r.get(0))
            {
                f.port = port;
                break;
            }
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "Hub did not start"
            );
            thread::sleep(Duration::from_millis(5));
        }
        Ok(f)
    }
    fn cmd(&self, root: &Path) -> Command {
        let mut c = Command::new(BIN);
        c.current_dir(root)
            .env("WARDEN_CONFIG_DIR", &self.config)
            .env("WARDEN_HUB_PORT", self.port.to_string())
            .env("WARDEN_ALLOWED_SIGNERS", self.dir.join("allowed"))
            .env("WARDEN_DISABLE_NOTIFICATIONS", "1");
        c
    }
    fn repo(&mut self, name: &str) -> Result<PathBuf> {
        let root = self.dir.join(name);
        fs::create_dir(&root)?;
        output(Command::new("git").current_dir(&root).args(["init", "-q"]))?;
        self.repos.push(root.clone());
        Ok(root)
    }
    fn rpc(&self, root: &Path, method: &str, args: Value) -> Result<Value> {
        let mut child = self
            .cmd(root)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        writeln!(
            child.stdin.take().unwrap(),
            "{}",
            warden_core::request(method, args)
        )?;
        let out = child.wait_with_output()?;
        ensure!(out.status.success(), "MCP failed");
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    fn tool(&self, root: &Path, name: &str, args: Value) -> Result<Value> {
        let reply = self.rpc(root, "tools/call", json!({"name":name,"arguments":args}))?;
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .with_context(|| reply.to_string())?;
        Ok(serde_json::from_str(text).unwrap_or_else(|_| json!({"error":text})))
    }
    fn propose(&self, root: &Path, yaml: &str) -> Result<Value> {
        let p = self.tool(
            root,
            "warden_propose_plan",
            json!({"yaml":yaml,"rationale":"review target T"}),
        )?;
        ensure!(p["status"] == "pending_human", "{p}");
        ensure!(
            p["approval_url"]
                == format!(
                    "http://localhost:{}/?repo={}&proposal={}",
                    self.port,
                    warden_daemon::global::repo_id(root),
                    p["proposal_id"].as_str().unwrap()
                ),
            "wrong deep link"
        );
        Ok(p)
    }
    fn path(&self, root: &Path, api: &str) -> String {
        format!(
            "/projects/{}/api/{api}",
            warden_daemon::global::repo_id(root)
        )
    }
    fn http(&self, path: &str, body: Option<Value>) -> Result<(u16, BufReader<TcpStream>)> {
        self.request(if body.is_some() { "POST" } else { "GET" }, path, body)
    }
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, BufReader<TcpStream>)> {
        let mut sock = TcpStream::connect(("127.0.0.1", self.port))?;
        sock.set_read_timeout(Some(Duration::from_secs(25)))?;
        let body = body.map(|v| v.to_string()).unwrap_or_default();
        write!(
            sock,
            "{method} {path} HTTP/1.0\r\nHost: localhost:{0}\r\nOrigin: http://localhost:{0}\r\nContent-Type: application/json\r\nContent-Length: {1}\r\n\r\n{body}",
            self.port,
            body.len()
        )?;
        let mut reader = BufReader::new(sock);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let status = line
            .split_whitespace()
            .nth(1)
            .context("HTTP status")?
            .parse()?;
        loop {
            line.clear();
            ensure!(reader.read_line(&mut line)? > 0, "truncated HTTP response");
            if line == "\r\n" {
                break;
            }
        }
        Ok((status, reader))
    }
    fn json(&self, path: &str, body: Option<Value>, expected: u16) -> Result<Value> {
        let (code, mut reader) = self.http(path, body)?;
        let mut data = String::new();
        reader.read_to_string(&mut data)?;
        ensure!(
            code == expected,
            "{path} {code} expected {expected}: {data}"
        );
        Ok(serde_json::from_str(&data)?)
    }
    fn ssh(&self, root: &Path, p: &Value) -> Result<Value> {
        let file = self.dir.join(p["proposal_id"].as_str().unwrap());
        fs::write(&file, p["challenge"].as_str().unwrap())?;
        output(
            Command::new("ssh-keygen")
                .args(["-Y", "sign", "-n", "warden-approve", "-f"])
                .arg(self.dir.join("key"))
                .arg(&file),
        )?;
        self.json(
            &self.path(
                root,
                &format!("proposals/{}/approve", p["proposal_id"].as_str().unwrap()),
            ),
            Some(json!({"signature":fs::read_to_string(file.with_extension("sig"))?})),
            200,
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for root in &self.repos {
            if !root.join(".warden/wardend.sock").exists() {
                continue;
            }
            if let Ok(out) = self.cmd(root).arg("status").output()
                && let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
                && let Some(pid) = v["pid"].as_u64()
            {
                #[cfg(unix)]
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                }
                #[cfg(windows)]
                let _ = Command::new("taskkill")
                    .args(["/F", "/PID", &pid.to_string()])
                    .status();
                for _ in 0..200 {
                    if !root.join(".warden/wardend.sock").exists() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(3));
                }
            }
        }
        let _ = self.hub.kill();
        let _ = self.hub.wait();
    }
}

#[test]
fn hub_project_states_and_registry_only_removal() -> Result<()> {
    let mut f = Fixture::new()?;
    // Exercise long Unix socket paths, which require a passive, relative probe.
    let online = f.repo(&"online".repeat(18))?;
    f.tool(&online, "warden_plan_overview", json!({}))?;
    let offline = f.repo("sleeping")?;
    let missing = f.repo("old-name")?;
    let replaced = f.repo("not-a-directory")?;
    let db = Connection::open(f.config.join("registry.sqlite"))?;
    let id = warden_daemon::global::repo_id;
    for path in [&offline, &missing, &replaced] {
        db.execute(
            "INSERT INTO projects VALUES (?,?,?,0,0)",
            rusqlite::params![
                id(path),
                path.to_str(),
                path.join(".warden/wardend.sock").to_str()
            ],
        )?;
    }
    let renamed = f.dir.join("new-name");
    fs::write(missing.join("keep.txt"), b"renamed contents")?;
    fs::rename(&missing, &renamed)?;
    fs::rename(&replaced, f.dir.join("former-repo"))?;
    fs::write(&replaced, b"replacement file")?;
    fs::write(offline.join("keep.txt"), b"offline contents")?;
    let list = || f.json("/api/hub/projects", None, 200);
    let data = list()?;
    for (root, expected) in [
        (&online, "online"),
        (&offline, "offline"),
        (&missing, "missing"),
        (&replaced, "missing"),
    ] {
        let row = data["projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["repo_id"] == id(root))
            .unwrap();
        assert_eq!(row["status"], expected);
        assert_eq!(row["online"], expected == "online");
    }
    assert!(
        !offline.join(".warden").exists(),
        "polling woke a sleeping project"
    );
    for endpoint in ["dashboard", "status", "events?after=0"] {
        let reply = f.json(&f.path(&missing, endpoint), None, 410)?;
        assert!(reply["error"].as_str().unwrap().contains("项目路径"));
        assert!(!reply.to_string().contains("os error"));
    }
    let delete = |root: &Path| -> Result<u16> {
        Ok(
            f.request("DELETE", &format!("/api/hub/projects/{}", id(root)), None)?
                .0,
        )
    };
    let registered = |root: &Path| -> rusqlite::Result<bool> {
        db.prepare("SELECT 1 FROM projects WHERE repo_id=?")?
            .exists([id(root)])
    };
    assert_eq!(delete(&online)?, 409);
    assert!(
        !f.cmd(&f.dir)
            .args(["hub", "remove", &id(&online)])
            .output()?
            .status
            .success()
    );
    assert_eq!(delete(&missing)?, 204);
    assert_eq!(delete(&missing)?, 404);
    assert!(!registered(&missing)? && registered(&offline)? && registered(&online)?);
    assert_eq!(fs::read(renamed.join("keep.txt"))?, b"renamed contents");
    assert!(!missing.exists());
    assert_eq!(delete(&replaced)?, 204);
    assert_eq!(fs::read(&replaced)?, b"replacement file");

    let local = offline.join(".warden");
    fs::create_dir(&local)?;
    let lock = fs::File::create(local.join("wardend.lock"))?;
    lock.try_lock()?;
    assert_eq!(
        delete(&offline)?,
        409,
        "owner has the lock before binding IPC"
    );
    assert!(registered(&offline)?);
    drop(lock);
    #[cfg(unix)]
    {
        // A live socket also protects the row independently of a lock or a
        // valid Git marker. A stale socket alone must not prevent removal.
        let socket = local.join("wardend.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket)?;
        fs::rename(offline.join(".git"), offline.join("saved-git"))?;
        let rows = list()?;
        assert!(
            rows["projects"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["repo_id"] == id(&offline) && row["status"] == "missing")
        );
        assert_eq!(delete(&offline)?, 409);
        drop(listener);
        fs::rename(offline.join("saved-git"), offline.join(".git"))?;
    }
    output(f.cmd(&f.dir).args(["hub", "remove", &id(&offline)]))?;
    assert!(!registered(&offline)? && registered(&online)?);
    assert!(local.join("wardend.lock").is_file() && offline.join(".git").is_dir());
    assert_eq!(fs::read(offline.join("keep.txt"))?, b"offline contents");
    #[cfg(unix)]
    {
        assert!(local.join("wardend.sock").exists());
        fs::remove_file(local.join("wardend.sock"))?; // fixture-owned stale socket
    }
    assert_eq!(list()?["projects"].as_array().unwrap().len(), 1);
    Ok(())
}

#[test]
fn phase6_hub_multi_repo_routing_and_unmanaged_fast_exit() -> Result<()> {
    let mut f = Fixture::new()?;
    let a = f.repo("alpha")?;
    let b = f.repo("beta")?;
    let mut pids = vec![];
    for root in [&a, &b] {
        let nested = root.join("src");
        fs::create_dir(&nested)?;
        f.tool(
            &nested,
            "warden_report_conflict",
            json!({"message":root.file_name().unwrap().to_str()}),
        )?;
        let dash = f.json(&f.path(root, "dashboard"), None, 200)?;
        assert_eq!(dash["project"], root.file_name().unwrap().to_str().unwrap());
        pids.push(
            f.json(&f.path(root, "status"), None, 200)?["pid"]
                .as_u64()
                .unwrap(),
        );
        let (code, reader) = f.http(&f.path(root, "events?after=0"), None)?;
        assert_eq!(code, 200);
        let mut seen = false;
        for line in reader.lines() {
            let line = line?;
            if let Some(data) = line.strip_prefix("data: ") {
                let event: Value = serde_json::from_str(data)?;
                if event["event_type"] == "conflict.reported" {
                    assert_eq!(event["payload"]["message"], dash["project"]);
                    seen = true;
                    break;
                }
            }
        }
        assert!(seen);
    }
    assert_ne!(pids[0], pids[1]);
    f.propose(&a, PLAN)?;
    let projects = f.json("/api/hub/projects", None, 200)?;
    let rows = projects["projects"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["pending_count"], 1);
    assert_eq!(rows[1]["pending_count"], 0);
    assert!(rows.iter().all(|p| p["online"] == true));
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(pids[1] as i32, libc::SIGTERM);
        }
        for _ in 0..300 {
            if !b.join(".warden/wardend.sock").exists() {
                break;
            }
            thread::sleep(Duration::from_millis(4));
        }
        assert_eq!(
            f.json("/api/hub/projects", None, 200)?["projects"][1]["online"],
            false
        );
        assert_ne!(f.json(&f.path(&b, "status"), None, 200)?["pid"], pids[1]);
    }
    assert_eq!(
        f.tool(&f.dir, "warden_plan_overview", json!({}))?["status"],
        "unmanaged_non_git"
    );
    #[cfg(unix)]
    {
        let mut times = vec![];
        for _ in 0..50 {
            let start = Instant::now();
            assert!(warden_core::hook_workspace(&f.dir).is_none());
            times.push(start.elapsed());
        }
        times.sort();
        eprintln!(
            "unmanaged in-process lookup p50={:?} p95={:?}",
            times[25], times[47]
        );
        assert!(times[47] < Duration::from_millis(1));
    }
    let mut samples = vec![];
    for _ in 0..25 {
        let mut cmd = f.cmd(&f.dir);
        cmd.arg("hook").stdin(Stdio::piped());
        let start = Instant::now();
        let out = cmd.output()?;
        samples.push(start.elapsed());
        assert!(out.status.success() && out.stdout.is_empty() && out.stderr.is_empty());
    }
    samples.sort();
    eprintln!(
        "unmanaged hook process p50={:?}, p95={:?}",
        samples[12], samples[23]
    );
    assert!(samples[12] < Duration::from_millis(5));
    assert!(!f.dir.join(".warden").exists());
    Ok(())
}

#[test]
fn phase6_plan_proposal_blocks_agent_self_activation() -> Result<()> {
    let mut f = Fixture::new()?;
    let root = f.repo("new")?;
    let acquire = || f.tool(&root, "warden_acquire_lease", json!({"target_id":"T"}));
    assert!(
        acquire()?["error"]
            .as_str()
            .unwrap()
            .contains("warden_propose_plan")
    );
    assert!(
        f.tool(
            &root,
            "warden_propose_plan",
            json!({"yaml":"version: [","rationale":"invalid"})
        )?["error"]
            .is_string()
    );
    let p = f.propose(&root, PLAN)?;
    assert!(!root.join(".warden/plan.yaml").exists());
    assert_eq!(p["yaml_blake3"], blake3::hash(PLAN.as_bytes()).to_string());
    assert!(acquire()?["error"].is_string());
    f.json(
        &f.path(
            &root,
            &format!("proposals/{}/approve", p["proposal_id"].as_str().unwrap()),
        ),
        Some(json!({"signature":"unsigned"})),
        400,
    )?;
    let direct = f.json(&f.path(&root, "plan"), Some(json!({"yaml":PLAN})), 200)?;
    assert_eq!(direct["status"], "pending_human");
    assert!(!root.join(".warden/plan.yaml").exists());
    assert_eq!(f.ssh(&root, &p)?["status"], "approved");
    assert_eq!(fs::read(root.join(".warden/plan.yaml"))?, PLAN.as_bytes());
    assert_eq!(acquire()?["status"], "active");
    Ok(())
}

fn assertion(key: &SigningKey, challenge: &Value, origin: &str, flags: u8, count: u32) -> Value {
    let client =
        json!({"type":"webauthn.get","challenge":challenge,"origin":origin,"crossOrigin":false})
            .to_string();
    let mut auth = Sha256::digest(b"localhost").to_vec();
    auth.push(flags);
    auth.extend(count.to_be_bytes());
    let mut message = auth.clone();
    message.extend(Sha256::digest(client.as_bytes()));
    let sig: Signature = key.sign(&message);
    json!({"challenge":challenge,"credentialId":"a2V5","authenticatorData":B64.encode(auth),"clientDataJson":B64.encode(client),"signature":B64.encode(sig.to_der())})
}
#[test]
fn phase6_webauthn_es256_verification_and_anti_spoofing() -> Result<()> {
    let mut f = Fixture::new()?;
    let root = f.repo("account")?;
    let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let keys = f.config.join("allowed_webauthn.json");
    fs::write(&keys,json!([{"credential_id":"a2V5","public_key":B64.encode(key.verifying_key().to_encoded_point(false).as_bytes()),"note":"test authenticator","sign_count":3}]).to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o600))?;
    }
    let a = f.propose(&root, PLAN)?;
    let b = f.propose(&root, &format!("# second\n{PLAN}"))?;
    let path = |p: &Value, action: &str| {
        f.path(
            &root,
            &format!("proposals/{}/{action}", p["proposal_id"].as_str().unwrap()),
        )
    };
    let challenge = |path: &str| -> Result<Value> {
        Ok(f.json(&format!("{path}/challenge"), Some(json!({})), 200)?["challenge"].clone())
    };
    let send =
        |path: &str, v: Value, code: u16| f.json(&format!("{path}/assertion"), Some(v), code);
    let aa = path(&a, "approve");
    let origin = format!("http://localhost:{}", f.port);
    for (o, flags, n) in [
        (&origin[..], 1, 4),
        ("http://127.0.0.1:3456", 5, 4),
        ("https://invalid.example", 5, 4),
        (&origin, 5, 3),
    ] {
        let c = challenge(&aa)?;
        send(&aa, assertion(&key, &c, o, flags, n), 400)?;
    }
    for other in [path(&b, "approve"), path(&a, "reject")] {
        let c = challenge(&aa)?;
        let sig = assertion(&key, &c, &origin, 5, 4);
        send(&other, sig.clone(), 400)?;
        send(&aa, sig, 400)?;
    }
    let c = challenge(&aa)?;
    let unrelated = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    send(&aa, assertion(&unrelated, &c, &origin, 5, 4), 400)?;
    assert!(!root.join(".warden/plan.yaml").exists());
    let c = challenge(&aa)?;
    let valid = assertion(&key, &c, &origin, 5, 4);
    assert_eq!(send(&aa, valid.clone(), 200)?["status"], "approved");
    send(&aa, valid, 400)?;
    let lease = f.tool(&root, "warden_acquire_lease", json!({"target_id":"T"}))?;
    let contract = f.tool(
        &root,
        "warden_submit_verify",
        json!({"lease_id":lease["lease_id"]}),
    )?;
    ensure!(contract["status"] == "pending_human", "{contract}");
    let decision = path(&contract, "approve");
    let c = challenge(&decision)?;
    assert_eq!(
        send(&decision, assertion(&key, &c, &origin, 5, 5), 200)?["status"],
        "verified"
    );
    assert_eq!(
        f.json(&f.path(&root, "status"), None, 200)?["valid_attestations"],
        1
    );
    for url in [
        "/finish",
        "/api/webauthn/register",
        &f.path(&root, "webauthn/register"),
    ] {
        let (status, _) = f.http(url, Some(json!({"credentialId":"new"})))?;
        assert!(matches!(status, 403 | 404), "{url}: {status}");
    }
    output(f.cmd(&root).args(["approver", "revoke", "a2V5"]))?;
    assert_eq!(
        serde_json::from_slice::<Value>(&output(f.cmd(&root).args(["approver", "list"]))?)?,
        json!([])
    );
    Ok(())
}
#[test]
fn phase6_install_and_uninstall_host_codex_idempotent() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let config = "# user config\nmodel = 'example' # keep\n\n[mcp_servers.other]\ncommand = '/bin/other'\nargs = ['--flag']\n\n[hooks.state.'some:key']\nenabled = true\n";
    let agents = "# Existing global rules\n\nKeep this paragraph.";
    fs::write(root.join("config.toml"), config)?;
    fs::write(root.join("AGENTS.md"), agents)?;
    let install = |args: &[&str]| {
        output(
            Command::new(BIN)
                .args(["install-host", "codex", "--codex-home"])
                .arg(root)
                .args(["--bin", "/usr/local/bin/warden"])
                .args(args),
        )
    };
    let count = || fs::read_dir(root).unwrap().count();
    install(&["--dry-run"])?;
    assert_eq!(count(), 2);
    assert_eq!(fs::read_to_string(root.join("config.toml"))?, config);
    let out = String::from_utf8(install(&[])?)?;
    assert!(out.contains("已跳过 Hooks 写入"));
    assert_eq!(count(), 4);
    let installed = fs::read_to_string(root.join("config.toml"))?;
    assert!(installed.contains("# keep") && installed.contains("[mcp_servers.other]"));
    let doc = installed.parse::<toml_edit::DocumentMut>()?;
    assert_eq!(
        doc["mcp_servers"]["plan_warden"]["args"][0].as_str(),
        Some("mcp")
    );
    let rules = fs::read_to_string(root.join("AGENTS.md"))?;
    assert_eq!(rules.matches("<!-- plan-warden:begin -->").count(), 1);
    install(&[])?;
    assert_eq!(count(), 4);
    assert_eq!(fs::read_to_string(root.join("config.toml"))?, installed);
    assert_eq!(fs::read_to_string(root.join("AGENTS.md"))?, rules);
    let uninstall = || {
        output(
            Command::new(BIN)
                .args(["uninstall-host", "codex", "--codex-home"])
                .arg(root),
        )
    };
    uninstall()?;
    assert_eq!(fs::read_to_string(root.join("config.toml"))?, config);
    assert_eq!(fs::read_to_string(root.join("AGENTS.md"))?, agents);
    let files = count();
    uninstall()?;
    assert_eq!(count(), files);
    // Existing documented hooks keep their original bytes and unrelated matchers.
    let hooks = "{\n  \"hooks\": {\"PostToolUse\": [ {\"matcher\":\"Bash\",\"hooks\":[{\"type\":\"command\",\"command\":\"true\"}]} ]}\n}\n";
    fs::write(root.join("hooks.json"), hooks)?;
    for original in [
        "[mcp_servers.other]\r\ncommand='user'\r\n",
        "model = 'local'",
    ] {
        fs::write(root.join("config.toml"), original)?;
        install(&[])?;
        let with_hook = fs::read_to_string(root.join("hooks.json"))?;
        assert_eq!(with_hook.matches("# plan-warden").count(), 1);
        install(&[])?;
        assert_eq!(fs::read_to_string(root.join("hooks.json"))?, with_hook);
        uninstall()?;
        assert_eq!(fs::read_to_string(root.join("hooks.json"))?, hooks);
        assert_eq!(fs::read_to_string(root.join("config.toml"))?, original);
    }
    let new_home = root.join("fresh");
    for op in ["install-host", "uninstall-host"] {
        output(
            Command::new(BIN)
                .args([op, "codex", "--codex-home"])
                .arg(&new_home),
        )?;
    }
    assert!(!new_home.join("AGENTS.md").exists() && !new_home.join("config.toml").exists());
    Ok(())
}
