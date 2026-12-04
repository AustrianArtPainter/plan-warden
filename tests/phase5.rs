//! Exercise the embedded console against the shipped daemon and its loopback listener.
pub mod support;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};
use support::*;

struct HttpResponse {
    code: u16,
    length: Option<usize>,
    body: BufReader<TcpStream>,
}
struct Web(String);
impl Web {
    fn start(ws: &Ws) -> Result<Self> {
        Ok(Self(
            ws.cli(&["web", "--port", "0"])?["url"]
                .as_str()
                .and_then(|url| url.strip_prefix("http://"))
                .context("HTTP listener")?
                .into(),
        ))
    }
    fn request(&self, method: &str, path: &str, headers: &str, body: &str) -> Result<HttpResponse> {
        let mut socket = TcpStream::connect(&self.0)?;
        socket.set_read_timeout(Some(Duration::from_secs(20)))?;
        let request = format!(
            "{method} {path} HTTP/1.0\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket
            .write_all(request.as_bytes())
            .with_context(|| format!("send {path}"))?;
        let mut reader = BufReader::new(socket);
        let mut head = String::new();
        ensure!(reader.read_line(&mut head)? > 0, "missing HTTP status");
        let code = head.split_whitespace().nth(1).context("status")?.parse()?;
        let mut length = None;
        loop {
            head.clear();
            ensure!(reader.read_line(&mut head)? > 0, "truncated headers");
            if head == "\r\n" {
                break;
            }
            if let Some((key, value)) = head.split_once(':')
                && key.eq_ignore_ascii_case("Content-Length")
            {
                length = Some(value.trim().parse()?);
            }
        }
        Ok(HttpResponse {
            code,
            length,
            body: reader,
        })
    }
    fn headers(&self) -> String {
        format!("Host: {0}\r\nOrigin: http://{0}\r\n", self.0)
    }
    fn call(&self, path: &str, body: Option<Value>, expected: u16) -> Result<String> {
        let mut response = self.request(
            if body.is_some() { "POST" } else { "GET" },
            path,
            &self.headers(),
            &body.map(|v| v.to_string()).unwrap_or_default(),
        )?;
        let code = response.code;
        let mut bytes = vec![
            0;
            response
                .length
                .with_context(|| format!("missing Content-Length for {path}"))?
        ];
        response
            .body
            .read_exact(&mut bytes)
            .with_context(|| format!("read {path}"))?;
        let raw = String::from_utf8(bytes)?;
        ensure!(
            code == expected,
            "{path} returned {code}, expected {expected}: {raw}"
        );
        Ok(raw)
    }
    fn get(&self, path: &str) -> Result<Value> {
        Ok(serde_json::from_str(&self.call(path, None, 200)?)?)
    }
    fn post(&self, path: &str, body: Value, code: u16) -> Result<Value> {
        Ok(serde_json::from_str(&self.call(path, Some(body), code)?)?)
    }
    fn acquire(&self, target: &str) -> Result<Value> {
        self.post(&format!("/api/targets/{target}/lease"), json!({}), 200)
    }
    fn submit(&self, lease: &Value) -> Result<Vec<Value>> {
        let cursor = self.get("/api/status")?["last_event_id"]
            .as_i64()
            .context("cursor")?;
        let response = self.request(
            "GET",
            &format!("/api/events?after={cursor}"),
            &self.headers(),
            "",
        )?;
        assert_eq!(response.code, 200);
        let mut events = response.body;
        let id = lease["lease_id"].as_str().context("lease")?;
        assert_eq!(
            self.post(&format!("/api/leases/{id}/verify"), json!({}), 202)?["lease_id"],
            id
        );
        let start = Instant::now();
        let mut seen = Vec::new();
        loop {
            let mut line = String::new();
            ensure!(
                start.elapsed() < Duration::from_secs(25) && events.read_line(&mut line)? > 0,
                "missing terminal SSE event"
            );
            let Some(raw) = line.strip_prefix("data:") else {
                continue;
            };
            if raw.trim() == "live" {
                continue;
            }
            let e: Value = serde_json::from_str(raw.trim())?;
            let last = e["event_type"] == "verify.completed" && e["payload"]["lease_id"] == id;
            seen.push(e);
            if last {
                return Ok(seen);
            }
        }
    }
    fn verify(&self, target: &str) -> Result<Value> {
        let events = self.submit(&self.acquire(target)?)?;
        let result = &events.last().unwrap()["payload"];
        ensure!(
            result["status"] == "verified",
            "verification failed: {result}"
        );
        Ok(result.clone())
    }
}

#[test]
fn web_plan_to_attestation_rollback_and_tag() -> Result<()> {
    let a = target("N1", &["input"], vec![g("check", "node check.mjs")]);
    let mut b = target("N2", &["out"], vec![g("unit", "node --version")]);
    b["depends_on"] = json!(["N1"]);
    let ws = Ws::new(
        vec![a, b],
        &[
            ("input", "sample"),
            (
                "check.mjs",
                "import fs from 'node:fs';console.log(fs.readFileSync('input','utf8'));console.error('stderr sample')",
            ),
        ],
        None,
    )?;
    let web = Web::start(&ws)?;
    let blueprint = web.get("/api/plan")?;
    let yaml = blueprint["yaml"].as_str().unwrap();
    for bad in [
        "targets: [",
        "version: 2\ntargets:\n- {id: A, scope: {write: []}, depends_on: [B], gates: [{id: q, cmd: exit}]}\n- {id: B, scope: {write: []}, depends_on: [A], gates: [{id: q, cmd: exit}]}",
        "version: 2\ntargets:\n- {id: T, scope: {write: []}, gates: [{id: g, cmd: exit, inputs_from: [g]}]}",
    ] {
        for dry in [true, false] {
            assert!(
                web.post("/api/plan", json!({"yaml":bad,"dry_run":dry}), 400)?["error"].is_string()
            );
        }
    }
    let edited = format!("# control plane\n{yaml}\n");
    assert_eq!(
        web.post("/api/plan", json!({"yaml":edited,"dry_run":true}), 200)?["valid"],
        true
    );
    assert_eq!(web.get("/api/plan")?, blueprint);
    web.post(
        "/api/plan",
        json!({"yaml":edited,"revision":blueprint["revision"]}),
        200,
    )?;
    assert_eq!(web.get("/api/plan")?["yaml"], edited);
    web.post(
        "/api/plan",
        json!({"yaml":yaml,"revision":blueprint["revision"]}),
        409,
    )?;
    let l = web.acquire("N1")?;
    assert!(
        Path::new(l["worktree_path"].as_str().unwrap())
            .join(".git")
            .is_file()
    );
    assert!(
        web.post("/api/targets/N1/lease", json!({}), 409)?["error"]
            .as_str()
            .unwrap()
            .contains("N1 overlaps N1")
    );
    let events = web.submit(&l)?;
    for kind in [
        "gate.started",
        "gate.finished",
        "publication.finished",
        "verify.completed",
    ] {
        assert!(events.iter().any(|e| e["event_type"] == kind), "{events:?}");
    }
    let r = web.get("/api/attestations/N1")?;
    assert_eq!(r["valid"], 1);
    let p = &r["gate_proofs"][0];
    assert!(p["read_set"]["input"].is_string() && p["cache_lookup_us"].is_number());
    assert!(
        r["source_tree_hash"].is_string()
            && r["isolation_level"].is_string()
            && r["advisories"].is_array()
    );
    assert_eq!(
        web.call("/api/attestations/N1/logs/0/stdout", None, 200)?,
        "sample\n"
    );
    assert_eq!(
        web.call("/api/attestations/N1/logs/0/stderr", None, 200)?,
        "stderr sample\n"
    );
    web.verify("N2")?;
    let reverted = web.post("/api/targets/N1/rollback", json!({}), 200)?;
    assert_eq!(reverted["invalidated"], json!(["N1", "N2"]));
    assert_eq!(web.get("/api/attestations/N2")?["valid"], 0);
    web.post("/api/targets/N2/lease", json!({}), 400)?;
    web.post("/api/tags", json!({"name":"v-web"}), 400)?;
    web.verify("N1")?;
    let latest = web.get("/api/attestations/N1")?;
    assert_ne!(latest["attestation_id"], r["attestation_id"]);
    assert_eq!(latest["gate_proofs"][0]["cache_hit"], true);
    web.verify("N2")?;
    let tag = web.post("/api/tags", json!({"name":"v-web"}), 200)?;
    let description = String::from_utf8(output(
        Command::new("git")
            .current_dir(&ws.root)
            .args(["cat-file", "-p", "v-web"]),
    )?)?;
    assert!(description.contains(tag["contract_lock_hash"].as_str().unwrap()));
    let replacement = edited.replace("node check.mjs", "node --version");
    web.post("/api/plan", json!({"yaml":replacement}), 200)?;
    assert_eq!(web.get("/api/attestations/N1")?["valid"], 0);
    assert_eq!(web.get("/api/attestations/N2")?["valid"], 0);
    Ok(())
}

#[test]
fn every_write_requires_matching_loopback_host_and_origin() -> Result<()> {
    let ws = Ws::new(vec![], &[], None)?;
    let web = Web::start(&ws)?;
    for path in [
        "/api/targets/T/lease",
        "/api/leases/L/verify",
        "/api/leases/L/release",
        "/api/targets/T/rollback",
        "/api/proposals/P/approve",
        "/api/proposals/P/reject",
        "/api/plan",
        "/api/tags",
    ] {
        for headers in [
            format!("Host: {}\r\nOrigin: https://example.org\r\n", web.0),
            format!("Host: {}\r\n", web.0),
            String::from("Host: other.test\r\nOrigin: http://other.test\r\n"),
            format!("Host: {}\r\nOrigin: http://127.0.0.1:1\r\n", web.0),
            web.headers() + "Origin: null\r\n",
        ] {
            assert_eq!(
                web.request("POST", path, &headers, "{}")?.code,
                403,
                "{path}"
            );
        }
    }
    Ok(())
}

#[test]
fn signed_web_rejection_preserves_human_approval_boundary() -> Result<()> {
    let keys = tempfile::tempdir()?;
    let key = keys.path().join("id");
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
    let mut t = target("review", &["src"], vec![g("check", "node --version")]);
    t["require_human"] = json!(true);
    let ws = Ws::new(vec![t], &[], Some(&allowed))?;
    let web = Web::start(&ws)?;
    let lease = web.acquire("review")?;
    let events = web.submit(&lease)?;
    assert_eq!(events.last().unwrap()["payload"]["status"], "pending_human");
    let proposal = web.get("/api/dashboard")?["proposals"][0].clone();
    let id = proposal["proposal_id"].as_str().unwrap();
    let approve = format!("/api/proposals/{id}/approve");
    web.call(&approve, Some(json!({})), 422)?;
    web.call(&approve, Some(json!({"signature":""})), 400)?;
    web.call(&approve, Some(json!({"signature":"forged"})), 400)?;
    let file = keys.path().join("challenge");
    fs::write(&file, proposal["challenge"].as_str().unwrap())?;
    output(
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "warden-reject", "-f"])
            .arg(key)
            .arg(&file),
    )?;
    let body = json!({"signature":fs::read_to_string(file.with_extension("sig"))?});
    web.call(&approve, Some(body.clone()), 400)?;
    let reject = format!("/api/proposals/{id}/reject");
    assert_eq!(web.post(&reject, body.clone(), 200)?["status"], "rejected");
    web.call(&reject, Some(body), 400)?;
    assert_eq!(web.get("/api/dashboard")?["leases"][0]["status"], "active");
    assert_eq!(web.get("/api/status")?["valid_attestations"], 0);
    Ok(())
}

#[test]
fn web_recovers_spin_loop_and_releases_with_explicit_cleanup() -> Result<()> {
    let t = target(
        "T",
        &["src"],
        vec![g("fail", "echo gate-error >&2; exit 1")],
    );
    let ws = Ws::new(vec![t], &[], None)?;
    let web = Web::start(&ws)?;
    let lease = web.acquire("T")?;
    let route = format!(
        "/api/leases/{}/release",
        lease["lease_id"].as_str().unwrap()
    );
    let work = Path::new(lease["worktree_path"].as_str().unwrap());
    for _ in 0..3 {
        assert_eq!(
            web.submit(&lease)?.last().unwrap()["payload"]["status"],
            "failed"
        );
    }
    let dashboard = web.get("/api/dashboard")?;
    let event = dashboard["gate_states"][0]["event_id"]
        .as_i64()
        .context("failed gate event")?;
    assert_eq!(
        web.call(&format!("/api/events/{event}/logs/stderr"), None, 200)?,
        "gate-error\n"
    );
    let suspended = &dashboard["leases"][0];
    assert_eq!(suspended["status"], "suspended_spin_loop");
    assert_eq!(suspended["spin_count"], 3);
    assert_eq!(
        web.post(&route, json!({"resume":true}), 200)?["status"],
        "active"
    );
    web.post(&route, json!({}), 200)?;
    assert!(work.join(".git").exists());
    let next = web.acquire("T")?;
    let cleanup = format!("/api/leases/{}/release", next["lease_id"].as_str().unwrap());
    web.post(&cleanup, json!({"keep_worktree":false}), 200)?;
    assert!(!Path::new(next["worktree_path"].as_str().unwrap()).exists());
    assert!(work.join(".git").is_file());
    Ok(())
}

#[cfg(unix)]
#[test]
fn web_receipt_returns_its_asynchronous_advisory() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let hook = tmp.path().join("suggest.sh");
    fs::write(
        &hook,
        "#!/bin/sh\ncat >/dev/null\nprintf 'inspect gate evidence'\n",
    )?;
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o700))?;
    let ws = Ws::configured(
        vec![target("T", &["input"], vec![g("gate", "node --version")])],
        &[],
        None,
        &[("WARDEN_ADVISORY_HOOK", hook.to_str().unwrap())],
    )?;
    let web = Web::start(&ws)?;
    web.verify("T")?;
    let receipt = web.get("/api/attestations/T")?;
    let start = Instant::now();
    loop {
        let updated = web.get("/api/attestations/T?notify=false")?;
        if updated["advisories"][0]["text"] == "inspect gate evidence" {
            assert_eq!(updated["attestation_id"], receipt["attestation_id"]);
            assert_eq!(updated["valid"], 1);
            break;
        }
        ensure!(start.elapsed() < Duration::from_secs(5), "missing advisory");
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
