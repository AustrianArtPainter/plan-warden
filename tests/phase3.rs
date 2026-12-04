pub mod support;
use anyhow::{Context, Result, ensure};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use support::*;

const TREE: &str = r#"import fs from 'node:fs';import {spawn} from 'node:child_process';
const dir=process.env.TMPDIR;
const child=spawn(process.execPath,['-e',"const fs=require('fs'),p=process.env.TMPDIR+'/grandchild';fs.writeFileSync(p+'.tmp',String(process.pid));fs.renameSync(p+'.tmp',p);setInterval(()=>{},10000)"],{stdio:'ignore'});
fs.writeFileSync(dir+'/pids',JSON.stringify([process.pid,child.pid]));
if(process.argv[2]==='fail'){while(!fs.existsSync(dir+'/release'))await new Promise(r=>setTimeout(r,5));await new Promise(r=>setTimeout(r,200));throw Error('controlled failure')}
setInterval(()=>{},10000);
"#;
fn start_verify(ws: &Ws, l: &str) -> Result<Child> {
    Ok(ws
        .command(&["verify", l])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?)
}
fn scratch(ws: &Ws, id: &str) -> Result<PathBuf> {
    let start = Instant::now();
    loop {
        let dir:Option<String>=ws.db()?.query_row("SELECT json_extract(payload_json,'$.scratch') FROM events WHERE event_type='gate.started' AND json_extract(payload_json,'$.gate_id')=? ORDER BY id DESC LIMIT 1",[id],|r|r.get(0)).optional()?;
        if let Some(dir) = dir
            && Path::new(&dir).join("grandchild").is_file()
        {
            return Ok(dir.into());
        }
        ensure!(
            start.elapsed() < Duration::from_secs(12),
            "gate {id} did not spawn grandchild"
        );
        thread::sleep(Duration::from_millis(3));
    }
}
fn alive(pid: i32) -> bool {
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(pid, 0) == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        }
    }
    #[cfg(windows)]
    {
        String::from_utf8_lossy(
            &Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
                .output()
                .unwrap()
                .stdout,
        )
        .contains(&format!("\"{pid}\""))
    }
}
fn await_exit(pids: &[i32], start: Instant) -> Result<()> {
    while pids.iter().copied().any(alive) {
        ensure!(
            start.elapsed() < Duration::from_millis(500),
            "surviving PIDs: {:?}",
            pids.iter().filter(|p| alive(**p)).collect::<Vec<_>>()
        );
        thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}
#[test]
fn adversarial_08_fail_fast_zero_zombies() -> Result<()> {
    let mut downstream = g("downstream", "node --version");
    downstream["depends_on"] = json!(["long-a"]);
    let ws = Ws::new(
        vec![
            target(
                "T",
                &["x"],
                vec![
                    g("long-a", "node tree.mjs"),
                    g("long-b", "node tree.mjs"),
                    g("broken", "node tree.mjs fail"),
                    downstream,
                ],
            ),
            target(
                "timeout",
                &["y"],
                vec![json!({"id":"timer","cmd":"node tree.mjs","timeout_ms":500})],
            ),
        ],
        &[("tree.mjs", TREE)],
        None,
    )?;
    let (l, _) = ws.lease("T")?;
    let client = start_verify(&ws, &l)?;
    let mut pids = vec![];
    let mut trigger = PathBuf::new();
    for id in ["long-a", "long-b", "broken"] {
        let tmp = scratch(&ws, id)?;
        let pair: Vec<i32> = serde_json::from_slice(&fs::read(tmp.join("pids"))?)?;
        assert_eq!(
            pair[1].to_string(),
            fs::read_to_string(tmp.join("grandchild"))?
        );
        pids.extend(pair);
        if id == "broken" {
            trigger = tmp.join("release");
        }
    }
    assert!(pids.iter().copied().all(alive));
    let start = Instant::now();
    fs::write(trigger, "go")?;
    await_exit(&pids, start)?;
    println!(
        "200 ms failure, six gate/descendant PIDs gone in {:.3} ms",
        start.elapsed().as_secs_f64() * 1000.
    );
    let o = client.wait_with_output()?;
    ensure!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("controlled failure"),
        "{o:?}"
    );
    assert_eq!(ws.db()?.query_row("SELECT count(*) FROM events WHERE event_type='gate.dispatched' AND json_extract(payload_json,'$.gate_id')='downstream'",[],|r|r.get::<_,usize>(0))?,0);
    let (l, _) = ws.lease("timeout")?;
    let client = start_verify(&ws, &l)?;
    let tmp = scratch(&ws, "timer")?;
    let pids: Vec<i32> = serde_json::from_slice(&fs::read(tmp.join("pids"))?)?;
    let o = client.wait_with_output()?;
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("timed out"));
    await_exit(&pids, Instant::now())?;
    Ok(())
}
fn proof<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["gate_proofs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["gate_id"] == id)
        .unwrap()
}
#[test]
fn adversarial_09_cas_cache_and_nondeterminism() -> Result<()> {
    let mut random = g("random", "node fresh.mjs");
    random["deterministic"] = json!(false);
    let mut online = g("online", "node fresh.mjs");
    online["network"] = json!(true);
    let ws = Ws::new(
        vec![target(
            "T",
            &["helper.mjs"],
            vec![g("stable", "node test.mjs"), random, online],
        )],
        &[
            (
                "test.mjs",
                "import './middle.mjs';if(process.env.TZ!=='UTC'||process.env.LC_ALL!=='C')throw Error('env')",
            ),
            (
                "middle.mjs",
                "import {v} from './helper.mjs';if(!v)throw Error('transitive cache miss')",
            ),
            ("helper.mjs", "export const v=true"),
            (
                "fresh.mjs",
                "console.log(requireRandom());function requireRandom(){return Math.random()}",
            ),
            (".warden/contracts.lock", "[]"),
        ],
        None,
    )?;
    let verify = || -> Result<Value> {
        let (l, _) = ws.lease("T")?;
        ws.cli(&["verify", &l])
    };
    let first = verify()?;
    let second = verify()?;
    assert_eq!(proof(&second, "stable")["cache_hit"], true);
    assert_eq!(
        proof(&first, "stable")["cache_key"],
        proof(&second, "stable")["cache_key"]
    );
    let hit_us:i64=ws.db()?.query_row("SELECT json_extract(payload_json,'$.elapsed_us') FROM events WHERE event_type='gate.finished' AND json_extract(payload_json,'$.cache_hit')=1 ORDER BY id DESC LIMIT 1",[],|r|r.get(0))?;
    assert!(hit_us < 20000, "gate CAS took {hit_us} us");
    for id in ["random", "online"] {
        assert_eq!(proof(&second, id)["cache_hit"], false);
        assert!(proof(&second, id)["cache_key"].is_null());
        assert_ne!(
            proof(&first, id)["stdout_hash"],
            proof(&second, id)["stdout_hash"]
        );
    }
    let (l, w) = ws.lease("T")?;
    write(&w, "helper.mjs", "export const v=false")?;
    // Scoped contract change must physically rerun and surface the failing assertion before review.
    ws.pending(&l)?;
    let db = ws.db()?;
    assert_eq!(db.query_row("SELECT count(*) FROM events WHERE event_type='gate.failed' AND json_extract(payload_json,'$.lease_id')=? AND payload_json LIKE '%transitive cache miss%'",[&l],|r|r.get::<_,i64>(0))?,1);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM action_cache WHERE gate_id IN ('random','online')",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        0
    );
    println!(
        "verified CAS hit {:.3} ms; changed transitive input re-executed",
        hit_us as f64 / 1000.
    );
    Ok(())
}
#[test]
fn adversarial_10_daemon_sigkill_recovery() -> Result<()> {
    let mut ws = Ws::new(
        vec![target("T", &["input"], vec![g("crash", "node tree.mjs")])],
        &[("tree.mjs", TREE)],
        None,
    )?;
    let (l, _) = ws.lease("T")?;
    let client = start_verify(&ws, &l)?;
    let tmp = scratch(&ws, "crash")?;
    let pids: Vec<i32> = serde_json::from_slice(&fs::read(tmp.join("pids"))?)?;
    assert_eq!(
        ws.db()?
            .query_row("SELECT status FROM leases WHERE lease_id=?", [&l], |r| {
                r.get::<_, String>(0)
            })?,
        "verifying"
    );
    ws.daemon.kill()?;
    ws.daemon.wait()?;
    await_exit(&pids, Instant::now())?;
    assert!(!client.wait_with_output()?.status.success());
    ws.daemon = ws.command(&["daemon"]).spawn()?;
    let start = Instant::now();
    let db = ws.db()?;
    while db.query_row("SELECT status FROM leases WHERE lease_id=?", [&l], |r| {
        r.get::<_, String>(0)
    })? != "interrupted"
    {
        ensure!(
            start.elapsed() < Duration::from_secs(3),
            "recovery timed out"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?,
        "ok"
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM attestations", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    assert_eq!(ws.cli(&["status"])?["interrupted_leases"], 1);
    assert!(!tmp.exists(), "interrupted gate scratch survived recovery");
    let registrations = output(Command::new("git").current_dir(&ws.root).args([
        "worktree",
        "list",
        "--porcelain",
    ]))?;
    assert!(!String::from_utf8(registrations)?.contains(".warden/runs/verify-"));
    ws.lease("T")?;
    Ok(())
}
fn timing(ws: &Ws, lease: &str) -> Result<(Value, f64)> {
    let start = Instant::now();
    let value = ws.cli(&["verify", lease])?;
    Ok((value, start.elapsed().as_secs_f64() * 1000.))
}
#[test]
fn adversarial_12_e2e_benchmark() -> Result<()> {
    let a = target(
        "N1",
        &["audio.mjs"],
        vec![g("pause", "node audio-test.mjs")],
    );
    let mut pack = g("pack", "node pack.mjs");
    pack["outputs"] = json!(["World-1-1.html"]);
    let mut gates = vec![pack, g("unit-all", "node --test unit.test.mjs")];
    let routes = ["pcm", "ground", "bonus"];
    for route in routes {
        let mut gate = g(route, &format!("node route.mjs {route}"));
        gate["runtime"] = json!("chromium-pool");
        gate["timeout_ms"] = json!(20000);
        gate["depends_on"] = json!(["pack"]);
        gate["inputs_from"] = json!(["pack"]);
        gates.push(gate);
    }
    let mut b = target("N2", &["World-1-1.html"], gates);
    b["depends_on"] = json!(["N1"]);
    let traces = tempfile::tempdir()?;
    let git_trace = traces.path().join("git-trace.json");
    let ws = Ws::configured(
        vec![a, b],
        &[
            (
                "audio.mjs",
                "export function amplitude(paused){return paused ? 0 : 1}",
            ),
            (
                "audio-test.mjs",
                "import assert from 'node:assert/strict';import {amplitude} from './audio.mjs';assert.equal(amplitude(true),0);assert.equal(amplitude(false),1)",
            ),
            ("world.mjs", include_str!("fixtures/mario/world.mjs")),
            ("pack.mjs", include_str!("fixtures/mario/pack.mjs")),
            (
                "unit.test.mjs",
                include_str!("fixtures/mario/unit.test.mjs"),
            ),
            ("cdp.mjs", include_str!("fixtures/cdp.mjs")),
            ("route.mjs", include_str!("fixtures/mario/route.mjs")),
            ("bonus.json", r#"{"enabled":true}"#),
            ("World-1-1.html", "old cartridge"),
            (".gitignore", "node_modules/\nWorld-1-1.html\n"),
        ],
        None,
        &[
            ("WARDEN_CHROMIUM_IDLE_MS", "2500"),
            (
                "GIT_TRACE2_EVENT",
                git_trace.to_str().context("trace path")?,
            ),
        ],
    )?;
    // A large, sparse, unread package exercises the real package-volume path.
    let pkg = ws.root.join("node_modules/unused");
    fs::create_dir_all(&pkg)?;
    fs::File::create(pkg.join("payload"))?.set_len(512 * 1024 * 1024)?;
    let (l, _) = ws.lease("N1")?;
    ws.cli(&["verify", &l])?;
    let mut hooks = vec![];
    for _ in 0..20 {
        let now = Instant::now();
        let mut child = ws.command(&["hook"]).stdin(Stdio::piped()).spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(br#"{"benchmark":"hook"}"#)?;
        assert!(child.wait()?.success());
        hooks.push(now.elapsed());
    }
    hooks.sort();
    let (l, _) = ws.lease("N2")?;
    let (cold, cold_ms) = timing(&ws, &l)?;
    let db = ws.db()?;
    let stamps = |kind: &str| -> Result<BTreeMap<String, i64>> {
        let mut stmt=db.prepare("SELECT json_extract(payload_json,'$.gate_id'),ts_ms FROM events WHERE event_type=? AND json_extract(payload_json,'$.lease_id')=?")?;
        Ok(stmt
            .query_map([kind, &l], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    };
    let started = stamps("gate.started")?;
    let ended = stamps("gate.finished")?;
    let dispatched = stamps("gate.dispatched")?;
    assert!(started["unit-all"] < ended["pack"] && started["pack"] < ended["unit-all"]);
    assert!(
        routes
            .iter()
            .all(|&r| dispatched[r] >= ended["pack"] && dispatched[r] < ended["unit-all"])
    );
    assert!(
        routes.iter().map(|&r| started[r]).max() < routes.iter().map(|&r| ended[r]).min(),
        "fanout commands did not overlap: {started:?} {ended:?}"
    );
    for r in routes {
        assert_eq!(proof(&cold, r)["runtime_mode"], "chromium-pool");
        assert_eq!(
            proof(&cold, r)["upstream_artifact_hashes"],
            cold["artifact_hashes"]
        );
        assert!(
            proof(&cold, r)["read_set"]
                .get("node_modules/unused/payload")
                .is_none()
        );
    }
    {
        let mut stmt=db.prepare("SELECT DISTINCT json_extract(payload_json,'$.cdp_port') FROM events WHERE event_type='gate.started' AND json_extract(payload_json,'$.lease_id')=? AND json_extract(payload_json,'$.cdp_port') IS NOT NULL")?;
        let ports = stmt
            .query_map([&l], |r| r.get::<_, u16>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            ports.len(),
            3,
            "each concurrent gate needs an exclusive CDP endpoint"
        );
        for port in ports {
            assert!(
                std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_err(),
                "expired gate still accepts CDP connections"
            );
        }
    }
    let freeze:i64=db.query_row("SELECT json_extract(payload_json,'$.elapsed_us') FROM events WHERE event_type='snapshot.frozen' AND json_extract(payload_json,'$.lease_id')=?",[&l],|r|r.get(0))?;
    let mode:String=db.query_row("SELECT json_extract(payload_json,'$.mode') FROM events WHERE event_type='snapshot.packages' AND json_extract(payload_json,'$.lease_id')=?",[&l],|r|r.get(0))?;
    assert!(matches!(
        mode.as_str(),
        "apfs_directory_clone" | "readonly_volume" | "guarded_readonly_binding"
    ));
    // Adopt a new upstream fixture commit; only the bonus route reads it.
    write(&ws.root, "bonus.json", "{ \"enabled\": true }")?;
    output(Command::new("git").current_dir(&ws.root).args([
        "commit",
        "-qam",
        "update bonus fixture",
    ]))?;
    let (l, _) = ws.lease("N2")?;
    let (incremental, inc_ms) = timing(&ws, &l)?;
    for id in ["pack", "unit-all", "pcm", "ground", "bonus"] {
        assert_eq!(proof(&incremental, id)["cache_hit"], id != "bonus", "{id}");
    }
    let (l, _) = ws.lease("N2")?;
    let offset = fs::metadata(&git_trace)?.len();
    let empty_start = std::time::SystemTime::now();
    let (empty, empty_ms) = timing(&ws, &l)?;
    let empty_end = std::time::SystemTime::now();
    let trace = fs::read(&git_trace)?;
    let mut git_commands = Vec::new();
    for line in std::str::from_utf8(&trace[usize::try_from(offset)?..])?.lines() {
        let event: Value = serde_json::from_str(line)?;
        if event["event"] == "cmd_name"
            && !event["sid"].as_str().context("git session")?.contains('/')
        {
            git_commands.push(
                event["name"]
                    .as_str()
                    .context("git command name")?
                    .to_owned(),
            );
        }
    }
    assert!(git_commands.iter().any(|s| s == "commit-tree"));
    assert!(
        !git_commands
            .iter()
            .any(|s| matches!(s.as_str(), "worktree" | "update-index" | "write-tree"))
    );
    let empty_freeze:f64 = db.query_row("SELECT json_extract(payload_json,'$.elapsed_us')/1000.0 FROM events WHERE event_type='snapshot.frozen' AND json_extract(payload_json,'$.lease_id')=?", [&l], |r|r.get(0))?;
    let (count, lookup_sum, lookup_max):(usize,f64,f64) = db.query_row("SELECT count(*),sum(json_extract(payload_json,'$.cache_lookup_us'))/1000.0,max(json_extract(payload_json,'$.cache_lookup_us'))/1000.0 FROM events WHERE event_type='gate.finished' AND json_extract(payload_json,'$.lease_id')=?", [&l], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    assert_eq!(count, 5);
    let mut startup = Vec::new();
    for _ in 0..15 {
        let start = Instant::now();
        output(&mut ws.command(&["--version"]))?;
        startup.push(start.elapsed());
    }
    startup.sort();
    println!(
        "empty verify: unix_us={}..{}, CLI --version p50={:.3} ms, freeze={empty_freeze:.3} ms, {count} parallel cache lookups sum={lookup_sum:.3} ms max={lookup_max:.3} ms, {} top-level Git calls: {git_commands:?}",
        empty_start
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros(),
        empty_end.duration_since(std::time::UNIX_EPOCH)?.as_micros(),
        startup[7].as_secs_f64() * 1000.,
        git_commands.len()
    );

    assert!(
        empty["gate_proofs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["cache_hit"] == true)
    );
    let status = ws.cli(&["status"])?;
    println!(
        "N2 bench (ms): hook_p50={:.3} snapshot={:.3} cold={cold_ms:.3} incremental={inc_ms:.3} empty={empty_ms:.3}; packages={mode}; isolation={} readset={} chromium={}",
        hooks[9].as_secs_f64() * 1000.,
        freeze as f64 / 1000.,
        status["isolation_level"],
        status["readset_mode"],
        status["chromium_pool"]
    );
    {
        assert!(status["chromium_pool"]["reused"].as_u64().unwrap() >= 1);
        let until = Instant::now() + Duration::from_secs(5);
        while ws.cli(&["status"])?["chromium_pool"]["idle"] != 0 {
            ensure!(Instant::now() < until, "idle Chromium retained");
            thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(())
}
fn http(base: &str, route: &str, post: Option<Value>) -> Result<(u16, String)> {
    use std::{io::Read, net::TcpStream};
    let addr = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    let method = if post.is_some() { "POST" } else { "GET" };
    let body = post.map(|v| v.to_string()).unwrap_or_default();
    write!(
        stream,
        "{method} {route} HTTP/1.0\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw.split_once("\r\n\r\n").context("HTTP response")?;
    Ok((
        head.split_whitespace().nth(1).unwrap().parse()?,
        body.into(),
    ))
}
#[test]
fn web_requires_signed_challenge_and_runs_bound_regressions() -> Result<()> {
    let keys = tempfile::tempdir()?;
    let key = keys.path().join("key");
    output(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key),
    )?;
    let allowed = keys.path().join("allowed");
    fs::write(
        &allowed,
        format!(
            "warden-human {}",
            fs::read_to_string(key.with_extension("pub"))?
        ),
    )?;
    let ledger=json!([{"id":"prior","source_target":"other","protected_files":["input"],"protected_symbols":[],"regression_gates":["node regression.mjs"],"version":1,"active":true}]).to_string();
    let ws = Ws::new(
        vec![target("T", &["input"], vec![g("basic", "node --version")])],
        &[
            ("input", "old"),
            (".warden/contracts.lock", &ledger),
            (
                "regression.mjs",
                "import fs from 'node:fs';import assert from 'node:assert/strict';assert.equal(fs.readFileSync('input','utf8'),'candidate')",
            ),
        ],
        Some(&allowed),
    )?;
    let (l, w) = ws.lease("T")?;
    write(&w, "input", "candidate")?;
    let p = ws.pending(&l)?;
    let addr = ws.cli(&["web", "--port", "0"])?["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, raw) = http(&addr, "/api/dashboard", None)?;
    let dashboard: Value = serde_json::from_str(&raw)?;
    assert_eq!(dashboard["proposals"][0]["challenge"], p["challenge"]);
    assert_eq!(dashboard["leases"][0]["lease_id"], l);
    assert_eq!(dashboard["targets"][0]["gates"][0]["id"], "basic");
    let route = format!(
        "/api/proposals/{}/approve",
        p["proposal_id"].as_str().unwrap()
    );
    let msg = keys.path().join("message");
    let sign = |namespace: &str, bytes: &[u8]| -> Result<String> {
        fs::write(&msg, bytes)?;
        let sig = msg.with_extension("sig");
        if sig.exists() {
            fs::remove_file(&sig)?;
        }
        output(
            Command::new("ssh-keygen")
                .args(["-Y", "sign", "-n", namespace, "-f"])
                .arg(&key)
                .arg(&msg),
        )?;
        Ok(fs::read_to_string(sig)?)
    };
    let challenge = p["challenge"].as_str().unwrap().as_bytes();
    for body in [
        json!({"approved_by":"human"}),
        json!({"signature":"invalid"}),
        json!({"signature":sign("warden-reject",challenge)?}),
        json!({"signature":sign("warden-approve",b"different candidate")?}),
    ] {
        assert!(http(&addr, &route, Some(body))?.0 >= 400);
        assert_eq!(ws.cli(&["proposal", "list"])?[0]["status"], "pending_human");
    }
    let sig = sign("warden-approve", challenge)?;
    let (code, raw) = http(&addr, &route, Some(json!({"signature":sig})))?;
    assert_eq!(code, 200, "{raw}");
    let v: Value = serde_json::from_str(&raw)?;
    assert_eq!(v["status"], "verified");
    assert_eq!(proof(&v, "contract/prior/regression-0")["cache_hit"], false);
    assert_eq!(http(&addr, &route, Some(json!({"signature":sig})))?.0, 400);
    let (_, raw) = http(
        &addr,
        &format!(
            "/api/attestations/{}",
            v["attestation_id"].as_str().unwrap()
        ),
        None,
    )?;
    assert_eq!(
        serde_json::from_str::<Value>(&raw)?["gate_proofs"],
        v["gate_proofs"]
    );
    Ok(())
}
#[cfg(unix)]
#[test]
fn advisory_delay_has_no_authority_or_verify_backpressure() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let plugin = tmp.path().join("plugin");
    fs::write(
        &plugin,
        r#"#!/bin/sh
cd "$(dirname "$0")" || exit 1
cat > incoming && mv incoming context || exit 1
for n in $(seq 1 500); do test -f release && break; sleep 0.02; done
echo verified
"#,
    )?;
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o700))?;
    let ws = Ws::configured(
        vec![target(
            "T",
            &["src"],
            vec![g("broken", "node -e 'process.exit(1)'")],
        )],
        &[],
        None,
        &[("WARDEN_ADVISORY_HOOK", plugin.to_str().unwrap())],
    )?;
    let (l, _) = ws.lease("T")?;
    let mut client = start_verify(&ws, &l)?;
    let start = Instant::now();
    while client.try_wait()?.is_none() || !tmp.path().join("context").is_file() {
        ensure!(
            start.elapsed() < Duration::from_secs(3),
            "blocked by advisory plugin"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!client.wait_with_output()?.status.success());
    let context: Value = serde_json::from_slice(&fs::read(tmp.path().join("context"))?)?;
    assert_eq!(context["lease_id"], l);
    fs::write(tmp.path().join("release"), "ok")?;
    loop {
        let count:i64=ws.db()?.query_row("SELECT count(*) FROM events WHERE event_type='advisory.suggestion' AND json_extract(payload_json,'$.text') LIKE 'verified%'",[],|r|r.get(0))?;
        if count == 1 {
            break;
        }
        ensure!(
            start.elapsed() < Duration::from_secs(5),
            "missing suggestion"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ws.cli(&["status"])?["valid_attestations"], 0);
    Ok(())
}
#[test]
fn missing_chromium_reports_self_start() -> Result<()> {
    let mut gate = g("browser", "node mode.mjs");
    gate["runtime"] = json!("chromium-pool");
    let ws = Ws::configured(
        vec![target("T", &["src"], vec![gate])],
        &[(
            "mode.mjs",
            "if(process.env.WARDEN_RUNTIME_MODE!=='self_start'||process.env.WARDEN_CDP_WS_URL)throw Error('false pool claim')",
        )],
        None,
        &[("WARDEN_CHROMIUM", "/unavailable/warden-browser")],
    )?;
    let (l, _) = ws.lease("T")?;
    let v = ws.cli(&["verify", &l])?;
    assert_eq!(proof(&v, "browser")["runtime_mode"], "self_start");
    assert!(
        proof(&v, "browser")["runtime_reason"]
            .as_str()
            .unwrap()
            .contains("unavailable")
    );
    assert_eq!(ws.cli(&["status"])?["chromium_pool"]["started"], 0);
    Ok(())
}

#[cfg(target_os = "macos")]
fn seatbelt_workspace(port: u16, browser_in_use: bool) -> Result<Ws> {
    let gate = json!({"id":"browser","cmd":format!("node seatbelt.mjs {port}"),
        "runtime":"chromium-pool","outputs":["processes.json"],"network":false,"timeout_ms":20000});
    let mut hold = g("hold", "node tree.mjs");
    if browser_in_use {
        hold["runtime"] = json!("chromium-pool");
    }
    Ws::new(
        vec![
            target("browser", &["processes.json"], vec![gate]),
            target("running", &["input"], vec![hold]),
        ],
        &[
            ("seatbelt.mjs", include_str!("fixtures/seatbelt.mjs")),
            ("cdp.mjs", include_str!("fixtures/cdp.mjs")),
            ("tree.mjs", TREE),
        ],
        None,
    )
}

#[cfg(target_os = "macos")]
fn verify_offline(ws: &Ws) -> Result<Value> {
    let (lease, _) = ws.lease("browser")?;
    let receipt = ws.cli(&["verify", &lease])?;
    assert_eq!(receipt["isolation_level"], "os_profile");
    assert_eq!(proof(&receipt, "browser")["runtime_mode"], "chromium-pool");
    assert_eq!(proof(&receipt, "browser")["cache_hit"], false);
    let evidence: Value = serde_json::from_slice(&fs::read(ws.root.join("processes.json"))?)?;
    println!(
        "os_profile / chromium-pool: public IP {}, public name {}",
        evidence["ip"], evidence["domain"]
    );
    Ok(evidence)
}

#[cfg(target_os = "macos")]
#[test]
fn macos_offline_chromium_denies_external_navigation() -> Result<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let ws = seatbelt_workspace(listener.local_addr()?.port(), false)?;
    verify_offline(&ws)?;
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_daemon_signals_release_owned_resources() -> Result<()> {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let mut ws = seatbelt_workspace(listener.local_addr()?.port(), signal == libc::SIGINT)?;
        let evidence = verify_offline(&ws)?;
        let processes = evidence["processInfo"]
            .as_array()
            .context("Chromium process list")?;
        let browser = processes
            .iter()
            .find(|p| p["type"] == "browser")
            .context("browser PID")?;
        let pid = browser["id"].as_i64().context("numeric PID")?.to_string();
        let args = String::from_utf8(output(
            Command::new("ps").args(["-ww", "-p", &pid, "-o", "command="]),
        )?)?;
        for flag in [
            "--use-mock-keychain",
            "--password-store=basic",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-proxy-server",
        ] {
            ensure!(
                args.split_whitespace().any(|arg| arg == flag),
                "live offline Chrome is missing {flag}"
            );
        }
        let profile = Path::new(
            args.split_whitespace()
                .find_map(|w| w.strip_prefix("--user-data-dir="))
                .context("live browser profile")?,
        )
        .parent()
        .context("profile parent")?
        .to_owned();
        assert!(profile.is_dir());
        assert_eq!(ws.cli(&["status"])?["chromium_pool"]["idle"], 1);
        let (lease, _) = ws.lease("running")?;
        let client = start_verify(&ws, &lease)?;
        let tmp = scratch(&ws, "hold")?;
        let status = ws.cli(&["status"])?;
        assert_eq!(
            status["chromium_pool"]["active"],
            usize::from(signal == libc::SIGINT)
        );
        assert_eq!(
            status["chromium_pool"]["idle"],
            usize::from(signal == libc::SIGTERM)
        );
        // TempDir alone cannot unlink a file in a read-only directory on Unix.
        let sealed = tmp.join("readonly-scratch");
        fs::create_dir(&sealed)?;
        fs::write(sealed.join("payload"), "must be reclaimed")?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o500))?;
        let mut pids: Vec<i32> = serde_json::from_slice(&fs::read(tmp.join("pids"))?)?;
        // Include supervisors and helpers outside CDP's inventory as well.
        let daemon = i32::try_from(ws.daemon.id())?;
        let listing = String::from_utf8(output(Command::new("ps").args(["-axo", "pid=,ppid="]))?)?;
        let mut parents = BTreeMap::new();
        for line in listing.lines() {
            let mut ids = line.split_whitespace();
            let child = ids.next().context("missing process id")?.parse::<i32>()?;
            parents.insert(
                child,
                ids.next().context("missing parent id")?.parse::<i32>()?,
            );
        }
        for &child in parents.keys() {
            let mut id = child;
            while let Some(&parent) = parents.get(&id) {
                if parent == daemon {
                    pids.push(child);
                    break;
                }
                id = parent;
            }
        }
        for p in processes {
            if let Some(id) = p["id"].as_i64() {
                let id = i32::try_from(id)?;
                if id > 0 && alive(id) {
                    pids.push(id);
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        assert!(pids.contains(&pid.parse()?));
        ensure!(
            unsafe { libc::kill(ws.daemon.id().try_into()?, signal) } == 0,
            "signal failed"
        );
        let start = Instant::now();
        while ws.daemon.try_wait()?.is_none() {
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "daemon shutdown timed out"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(ws.daemon.wait()?.success());
        assert!(!client.wait_with_output()?.status.success());
        await_exit(&pids, Instant::now())?;
        assert!(
            !profile.exists() && !tmp.exists() && !ws.root.join(".warden/wardend.sock").exists()
        );
        assert_eq!(fs::read_dir(ws.root.join(".warden/runs"))?.count(), 0);
        let trees = output(Command::new("git").current_dir(&ws.root).args([
            "worktree",
            "list",
            "--porcelain",
        ]))?;
        assert!(!String::from_utf8(trees)?.contains(".warden/runs/"));
        let db = ws.db()?;
        let status: String = db.query_row(
            "SELECT status FROM leases WHERE lease_id=?",
            [&lease],
            |r| r.get(0),
        )?;
        assert_eq!(status, "interrupted");
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM attestations WHERE lease_id=?",
                [&lease],
                |r| r.get::<_, i64>(0)
            )?,
            0
        );
        println!(
            "signal {signal}: {} observed processes gone, socket and scratch removed",
            pids.len()
        );
    }
    Ok(())
}
