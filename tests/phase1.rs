//! End-to-end tests use the Cargo-built executable, private temporary workspaces,
//! real IPC and a loopback HTTP listener.
#[path = "support/hub.rs"]
mod hub;
use anyhow::{Context, Result, bail, ensure};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use warden_core::{read_frame, request, transport, write_frame};

const BIN: &str = env!("CARGO_BIN_EXE_warden");
const LIMIT: Duration = Duration::from_secs(10);

fn invoke(dir: &Path, args: &[&str], input: &[u8]) -> Result<Output> {
    let child = Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    finish(child, input)
}

fn finish(mut child: Child, input: &[u8]) -> Result<Output> {
    // Close stdin before waiting, and reap the process even on a broken pipe.
    let written = child
        .stdin
        .take()
        .map(|mut pipe| pipe.write_all(input))
        .transpose();
    let output = child.wait_with_output()?;
    written?;
    Ok(output)
}
fn success(dir: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let out = invoke(dir, args, input)?;
    ensure!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(out.stdout)
}
fn cli(dir: &Path, args: &[&str]) -> Result<Value> {
    Ok(serde_json::from_slice(&success(dir, args, b"")?)?)
}

struct Workspace {
    dir: TempDir,
    pid: Option<u32>,
}
impl Workspace {
    fn new() -> Result<Self> {
        let mut ws = Self {
            dir: tempfile::tempdir()?,
            pid: None,
        };
        ws.start()?;
        Ok(ws)
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
    fn db(&self) -> Result<Connection> {
        Ok(Connection::open(self.path().join(".warden/warden.db"))?)
    }
    fn start(&mut self) -> Result<()> {
        self.pid = Some(
            cli(self.path(), &["init"])?["pid"]
                .as_u64()
                .context("daemon pid")?
                .try_into()?,
        );
        Ok(())
    }
    fn stop(&mut self) -> Result<()> {
        let Some(pid) = self.pid.take() else {
            return Ok(());
        };
        #[cfg(unix)]
        {
            // SAFETY: signal the daemon started in this test's private workspace.
            if unsafe { libc::kill(i32::try_from(pid)?, libc::SIGKILL) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[cfg(windows)]
        ensure!(
            Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .output()?
                .status
                .success(),
            "taskkill failed"
        );
        let lock = File::options()
            .read(true)
            .write(true)
            .open(self.path().join(".warden/wardend.lock"))?;
        let start = Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(()),
                Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < LIMIT => {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(e) => bail!("daemon lifetime lock: {e}"),
            }
        }
    }
    fn web(&self) -> Result<String> {
        let web = cli(self.path(), &["web", "--port", "0"])?;
        Ok(web["url"]
            .as_str()
            .and_then(|v| v.strip_prefix("http://"))
            .context("web url")?
            .to_owned())
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        if let Err(e) = self.stop() {
            eprintln!("test daemon cleanup: {e}");
        }
    }
}

fn http(addr: &str, path: &str, last_id: Option<i64>) -> Result<BufReader<TcpStream>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(LIMIT))?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: {addr}\r\n")?;
    if let Some(id) = last_id {
        write!(stream, "Last-Event-ID: {id}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    ensure!(line.contains(" 200 "), "HTTP response: {line}");
    loop {
        line.clear();
        ensure!(reader.read_line(&mut line)? != 0, "EOF in HTTP headers");
        if line == "\r\n" {
            break;
        }
    }
    Ok(reader)
}
fn sse(reader: &mut impl BufRead) -> Result<Value> {
    let mut id = None;
    let mut data = None;
    for line in reader.lines() {
        let line = line?;
        if let Some(v) = line.strip_prefix("id:") {
            id = Some(v.trim().parse::<i64>()?);
        }
        if let Some(v) = line.strip_prefix("data:") {
            data = Some(serde_json::from_str::<Value>(v.trim())?);
        }
        if line.is_empty()
            && let Some(event) = data.take()
        {
            ensure!(
                id.is_some() && event["id"].as_i64() == id,
                "SSE id mismatch"
            );
            return Ok(event);
        }
    }
    bail!("EOF in event stream")
}

#[test]
fn cli_mcp_web_and_protocol_errors() -> Result<()> {
    let ws = Workspace::new()?;
    let nested = ws.path().join("src/nested");
    fs::create_dir_all(&nested)?;
    assert_eq!(
        cli(&nested, &["cli", "status"])?["pid"].as_u64(),
        ws.pid.map(u64::from)
    );
    assert_eq!(cli(ws.path(), &["proposal", "list"])?, json!([]));
    fs::write(
        ws.path().join(".warden/plan.yaml"),
        "version: 2\ntargets: [{id: N1}]\n",
    )?;
    let mut input = b"bad json\n{}\n".to_vec();
    for req in [
        json!({"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        request("tools/list", json!({})),
        request("tools/call", json!({"name":"warden_plan_overview"})),
        request(
            "tools/call",
            json!({"name":"warden_acquire_lease","arguments":{"target_id":"N1"}}),
        ),
        request(
            "tools/call",
            json!({"name":"warden_submit_verify","arguments":{"lease_id":"l"}}),
        ),
        request(
            "tools/call",
            json!({"name":"warden_report_conflict","arguments":{}}),
        ),
        request("tools/call", json!({"name":"warden_check_status"})),
        request("missing", json!({})),
    ] {
        input.extend(serde_json::to_vec(&req)?);
        input.push(b'\n');
    }
    let replies: Vec<Value> = success(ws.path(), &["mcp"], &input)?
        .lines()
        .map(|line| -> Result<_> { Ok(serde_json::from_str(&line?)?) })
        .collect::<Result<_>>()?;
    assert_eq!(replies.len(), 10);
    assert_eq!(replies[0]["error"]["code"], -32700);
    assert_eq!(replies[1]["error"]["code"], -32600);
    assert_eq!(replies[2]["id"], "init");
    assert_eq!(replies[2]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(replies[3]["result"]["tools"].as_array().unwrap().len(), 5);
    let plan: Value =
        serde_json::from_str(replies[4]["result"]["content"][0]["text"].as_str().unwrap())?;
    assert_eq!(plan["plan"]["targets"][0]["id"], "N1");
    for reply in &replies[5..7] {
        assert_eq!(reply["result"]["isError"], true);
    }
    assert_eq!(replies[7]["error"]["code"], -32602);
    assert_eq!(replies[8]["result"]["isError"], false);
    assert_eq!(replies[9]["error"]["code"], -32601);
    assert!(
        !invoke(ws.path(), &["verify", "unknown"], b"")?
            .status
            .success()
    );
    assert!(!invoke(ws.path(), &["hook"], b"[]")?.status.success());
    assert_eq!(cli(ws.path(), &["status"])?["event_count"], 1);
    let addr = ws.web()?;
    assert_eq!(ws.web()?, addr);
    let status: Value = serde_json::from_reader(http(&addr, "/api/status", None)?)?;
    assert_eq!(status, cli(ws.path(), &["status"])?);
    let mut page = String::new();
    http(&addr, "/", None)?.read_to_string(&mut page)?;
    assert!(page.contains("Warden status"));
    Ok(())
}

#[test]
fn simultaneous_cold_start_elects_one_daemon() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let barrier = Barrier::new(12);
    let results = thread::scope(|scope| {
        let workers: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    cli(dir.path(), &["status"])
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Result<Vec<_>>>()
    })?;
    let pid = results[0]["pid"].as_u64().unwrap() as u32;
    let ws = Workspace {
        dir,
        pid: Some(pid),
    };
    assert!(
        results
            .iter()
            .all(|r| r["pid"] == pid && r["event_count"] == 1)
    );
    assert_eq!(cli(ws.path(), &["init"])?["event_count"], 1);
    Ok(())
}

#[test]
fn durable_lease_state_recovery() -> Result<()> {
    let mut ws = Workspace::new()?;
    success(
        ws.path(),
        &["hook"],
        br#"{"token":"committed-before-kill"}"#,
    )?;
    // Phase 1 has no runner. Seed durable lease states at the boundary from
    // which a later verification engine would resume after process death.
    ws.db()?.execute_batch("INSERT INTO leases(lease_id,target_id,holder,worktree_path,scope_write_json,base_tree_hash,status,created_at_ms,updated_at_ms)
        VALUES ('l1','t1','a','w1','[]','h','verifying',1,1),('l2','t2','b','w2','[]','h','active',1,1),
               ('l3','t3','c','w3','[]','h','suspended_spin_loop',1,1)")?;
    ws.stop()?;
    // Exercise automatic recovery through a client, including the stale socket.
    ws.start()?;
    let db = ws.db()?;
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    assert_eq!(integrity, "ok");
    let status = cli(ws.path(), &["status"])?;
    assert_eq!(status["active_leases"], 0);
    assert_eq!(status["interrupted_leases"], 2);
    assert_eq!(
        db.query_row("SELECT count(*) FROM attestations", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        db.query_row("SELECT status FROM leases WHERE lease_id='l3'", [], |r| {
            r.get::<_, String>(0)
        })?,
        "suspended_spin_loop"
    );
    assert_eq!(db.query_row("SELECT count(*) FROM events WHERE json_extract(payload_json,'$.token')='committed-before-kill'",[],|r|r.get::<_,i64>(0))?,1);
    ws.stop()?;
    ws.start()?;
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM events WHERE event_type='lease.interrupted'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        2
    );
    println!(
        "SIGKILL recovery: integrity_check=ok, 2 interrupted, 1 suspended preserved, 0 attestations"
    );
    Ok(())
}

#[test]
fn one_hundred_simultaneous_ipc_writes() -> Result<()> {
    let ws = Workspace::new()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        tokio::time::timeout(LIMIT, async {
            let barrier = Arc::new(tokio::sync::Barrier::new(101));
            let mut clients = tokio::task::JoinSet::new();
            for i in 0..100 {
                let peer = transport::connect(ws.path()).await?;
                let barrier = barrier.clone();
                clients.spawn(async move {
                    let mut peer = tokio::io::BufReader::new(peer);
                    let frame =
                        serde_json::to_vec(&request("warden.hook", json!({"event":{"i":i}})))?;
                    barrier.wait().await;
                    write_frame(peer.get_mut(), frame).await?;
                    let reply: Value = serde_json::from_slice(
                        &read_frame(&mut peer).await?.context("missing reply")?,
                    )?;
                    ensure!(reply.get("error").is_none(), "RPC error: {reply}");
                    reply["result"]["event_id"].as_i64().context("missing id")
                });
            }
            barrier.wait().await;
            let mut ids = Vec::new();
            while let Some(next) = clients.join_next().await {
                ids.push(next??);
            }
            ids.sort_unstable();
            assert_eq!(ids, (2..=101).collect::<Vec<_>>());
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("100 IPC writes deadlocked")?
    })?;
    assert_eq!(ws.db()?.query_row("SELECT COUNT(DISTINCT json_extract(payload_json,'$.i')) FROM events WHERE event_type='hook'",[],|r|r.get::<_,i64>(0))?,100);
    println!("100 concurrent IPC writes: 100 committed, 100 distinct payloads, 0 BUSY, 0 timeouts");
    Ok(())
}

#[test]
fn adversarial_01_concurrency_storm() -> Result<()> {
    let ws = Workspace::new()?;
    let dir = ws.path();
    let git = |args: &[&str]| -> Result<()> {
        let o = Command::new("git").current_dir(dir).args(args).output()?;
        ensure!(o.status.success(), "{o:?}");
        Ok(())
    };
    git(&["init", "-q"])?;
    fs::write(
        dir.join(".warden/plan.yaml"),
        r#"{"version":2,"targets":[{"id":"storm","scope":{"write":["probe"]},"gates":[{"id":"gate","cmd":"node --version"}]}]}"#,
    )?;
    git(&["add", "-f", ".warden/plan.yaml"])?;
    git(&[
        "-c",
        "user.email=test@localhost",
        "-c",
        "user.name=Test",
        "commit",
        "-qm",
        "fixture",
    ])?;
    let lease = cli(dir, &["lease", "storm"])?;
    assert!(
        Path::new(lease["worktree_path"].as_str().unwrap())
            .join(".git")
            .is_file()
    );
    let base = cli(dir, &["status"])?["last_event_id"].as_i64().unwrap();
    let addr = ws.web()?;
    let mut live = http(&addr, &format!("/api/events?after={base}"), None)?;
    let replies = tempfile::tempdir()?;
    let test_hub = hub::TestHub(replies.path().join("user-config"));
    let barrier = Barrier::new(100);
    thread::scope(|scope| -> Result<()> {
        let reader = scope.spawn(move || -> Result<_> {
            let mut hooks = HashSet::new();
            let mut conflicts = HashSet::new();
            for id in base + 1..=base + 75 {
                let event = sse(&mut live)?;
                ensure!(event["id"] == id, "unexpected event {event}");
                match event["event_type"].as_str() {
                    Some("hook") => {
                        hooks.insert(event["payload"]["i"].as_i64().unwrap());
                    }
                    Some("conflict.reported") => {
                        conflicts.insert(event["payload"]["message"].as_str().unwrap().to_string());
                    }
                    _ => bail!("unexpected event {event}"),
                }
            }
            Ok((hooks, conflicts))
        });
        let barrier = &barrier;
        let mut workers = Vec::with_capacity(100);
        for i in 0..100 {
            let reply_path = replies.path().join(i.to_string());
            // Prestart all 75 writers. Each waits for its request on one pipe.
            // Replies go directly to files; stderr goes to the test terminal.
            let writer = (i < 75).then(|| -> Result<Child> {
                Ok(test_hub
                    .configure(&mut Command::new(BIN))
                    .arg(if i < 50 { "hook" } else { "mcp" })
                    .current_dir(dir)
                    .stdin(Stdio::piped())
                    .stdout(File::create(&reply_path)?)
                    .spawn()?)
            });
            workers.push(scope.spawn(move || -> Result<()> {
                barrier.wait();
                let status = if let Some(child) = writer {
                    let input = if i < 50 {
                        json!({"i":i})
                    } else {
                        request(
                            "tools/call",
                            json!({"name":"warden_report_conflict","arguments":{"message":i.to_string()}}),
                        )
                    };
                    let mut frame = input.to_string().into_bytes();
                    frame.push(b'\n');
                    finish(child?, &frame)?.status
                } else {
                    let mut child = Command::new(BIN)
                        .arg("status")
                        .current_dir(dir)
                        .stdout(File::create(reply_path)?)
                        .spawn()?;
                    child.wait()?
                };
                ensure!(status.success(), "storm client {i}: {status}");
                Ok(())
            }));
        }
        for w in workers {
            w.join().unwrap()?;
        }
        for i in 50..100 {
            let reply: Value =
                serde_json::from_slice(&fs::read(replies.path().join(i.to_string()))?)?;
            if i < 75 {
                ensure!(reply["result"]["isError"] == false, "{reply}");
            } else {
                ensure!(reply["pid"].as_u64() == ws.pid.map(u64::from), "{reply}");
            }
        }
        let (hooks, conflicts) = reader.join().unwrap()?;
        assert_eq!(hooks, (0..50).collect());
        assert_eq!(conflicts, (50..75).map(|i| i.to_string()).collect());
        Ok(())
    })?;
    let mut replay = http(&addr, "/api/events?after=0", Some(base + 4))?;
    for id in base + 5..=base + 75 {
        assert_eq!(sse(&mut replay)?["id"], id);
    }
    assert_eq!(cli(ws.path(), &["status"])?["event_count"], base + 75);
    println!(
        "50 hook + 25 MCP writes + 25 CLI reads: 100/100 successful, SSE 75/75 live and 71/71 replay"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn detached_daemon_releases_inherited_host_pipes() -> Result<()> {
    use std::os::{
        fd::AsRawFd,
        unix::{net::UnixStream, process::CommandExt},
    };
    let dir = tempfile::tempdir()?;
    let (mut reader, writer) = UnixStream::pair()?;
    reader.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut cmd = Command::new(BIN);
    cmd.args(["cli", "hook"])
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let fd = writer.as_raw_fd();
    // SAFETY: writer lives through spawn, and fcntl only changes the child's
    // descriptor table. Model a host with an extra inheritable pipe.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = finish(cmd.spawn()?, br#"{"token":"cold-hook"}"#)?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let pid = cli(dir.path(), &["status"])?["pid"]
        .as_u64()
        .context("pid")? as u32;
    let ws = Workspace {
        dir,
        pid: Some(pid),
    };
    drop(writer);
    assert_eq!(reader.read(&mut [0])?, 0);
    let committed: i64 = ws.db()?.query_row(
        "SELECT count(*) FROM events WHERE event_type='hook' AND json_extract(payload_json,'$.token')='cold-hook'",
        [], |row| row.get(0),
    )?;
    assert_eq!(committed, 1);
    Ok(())
}
