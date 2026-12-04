pub mod support;
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    thread,
    time::{Duration, Instant},
};
use support::*;
const BARRIER: &str = r#"import fs from 'node:fs'; import path from 'node:path';
const tmp=process.env.TMPDIR; const ack=name=>fs.writeFileSync(path.join(tmp,name),'1');
const wait=async name=>{for(let n=0;!fs.existsSync(path.join(tmp,name));n++){if(n>1500)throw Error('test barrier timed out');await new Promise(r=>setTimeout(r,10))}};
"#;
#[test]
fn adversarial_02_toctou_aba_immunity() -> Result<()> {
    let script=format!("{BARRIER}
const sample=()=>{{if(fs.readFileSync('src.txt','utf8')!=='A') throw Error('mutable source')}};
sample();ack('entered');await wait('changed');sample();ack('observed');await wait('release');sample();");
    let ws = Ws::new(
        vec![target(
            "T",
            &["src.txt"],
            vec![g("probe", "node probe.mjs")],
        )],
        &[("src.txt", "A"), ("probe.mjs", &script)],
        None,
    )?;
    let (l, work) = ws.lease("T")?;
    let v = ws.synchronized_verify(&l, |tmp| {
        write(&ws.root, "src.txt", "B")?;
        write(&work, "src.txt", "B")?;
        fs::write(tmp.join("changed"), "1")?;
        let start = Instant::now();
        while !tmp.join("observed").exists() {
            ensure!(
                start.elapsed() < Duration::from_secs(10),
                "gate failed to observe frozen A"
            );
            thread::sleep(Duration::from_millis(5));
        }
        write(&ws.root, "src.txt", "A")?;
        write(&work, "src.txt", "A")
    })?;
    assert_eq!(
        v["gate_proofs"][0]["read_set"]["src.txt"],
        blake3::hash(b"A").to_hex().to_string()
    );
    let db = ws.db()?;
    let hash: String = db.query_row(
        "SELECT source_tree_hash FROM attestations WHERE valid=1",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(v["source_tree_hash"], hash);
    let s = ws.cli(&["status"])?;
    println!(
        "host isolation_level={} readset_mode={} reason={}",
        s["isolation_level"], s["readset_mode"], s["isolation_reason"]
    );
    assert_eq!(s["isolation_level"], v["isolation_level"]);
    assert_eq!(s["readset_mode"], "dynamic");
    Ok(())
}
#[test]
fn adversarial_03_gitignored_artifact_swap() -> Result<()> {
    let script = format!(
        "{BARRIER}ack('entered');await wait('release');if(fs.readFileSync('dist/result','utf8')!=='sealed')throw Error('swapped')"
    );
    let mut pack = g("pack", "node pack.mjs");
    pack["outputs"] = json!(["dist/result"]);
    let mut consume = g("consume", "node check.mjs");
    consume["inputs_from"] = json!(["pack"]);
    let make = || target("T", &["dist/result"], vec![consume.clone(), pack.clone()]);
    let ws = Ws::new(
        vec![make()],
        &[
            (".gitignore", "dist/\n"),
            (
                "pack.mjs",
                "import fs from 'node:fs';fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/result','sealed')",
            ),
            ("check.mjs", &script),
        ],
        None,
    )?;
    let (l, w) = ws.lease("T")?;
    write(&w, "dist/result", "lease-ignored")?;
    let v = ws.synchronized_verify(&l, |_| write(&ws.root, "dist/result", "swapped"))?;
    let h = blake3::hash(b"sealed").to_hex().to_string();
    assert_eq!(v["artifact_hashes"]["dist/result"], h);
    assert_eq!(
        v["gate_proofs"][1]["upstream_artifact_hashes"]["dist/result"],
        h
    );
    assert_eq!(v["gate_proofs"][1]["read_set"]["dist/result"], h);
    assert_eq!(fs::read(ws.root.join("dist/result"))?, b"sealed");
    let stored: String = ws.db()?.query_row(
        "SELECT artifact_hashes_json FROM attestations WHERE valid=1",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(serde_json::from_str::<Value>(&stored)?["dist/result"], h);
    // Identical committed inputs and producer bytes, different ignored submission.
    let ws2 = Ws::new(
        vec![make()],
        &[
            (".gitignore", "dist/\n"),
            (
                "pack.mjs",
                "import fs from 'node:fs';fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/result','sealed')",
            ),
            ("check.mjs", &script),
        ],
        None,
    )?;
    let (l, w) = ws2.lease("T")?;
    write(&w, "dist/result", "different ignored bytes")?;
    let v2 = ws2.synchronized_verify(&l, |_| Ok(()))?;
    assert_ne!(v["source_tree_hash"], v2["source_tree_hash"]);
    assert_eq!(v["artifact_hashes"], v2["artifact_hashes"]);
    Ok(())
}
#[test]
fn adversarial_04_transitive_reward_hacking() -> Result<()> {
    let files = [
        ("app.mjs", "export const n=1"),
        ("qa/a.test.mjs", "import './middle.mjs'"),
        (
            "qa/middle.mjs",
            "import {check} from './helpers/assert.mjs';check()",
        ),
        (
            "qa/helpers/assert.mjs",
            "import {readFile} from 'node:fs/promises'; import {createRequire} from 'node:module';const require=createRequire(import.meta.url);export function check(){require('./check.cjs')} await readFile(new URL('../fixture.json',import.meta.url));",
        ),
        (
            "qa/helpers/check.cjs",
            "require('node:assert').ok(require('installed-helper'))",
        ),
        ("qa/fixture.json", "{}"),
        ("package.json", "{}"),
    ];
    let ws = Ws::new(
        vec![target(
            "T",
            &["app.mjs"],
            vec![g("test", "node --test qa/a.test.mjs")],
        )],
        &files,
        None,
    )?;
    let pkg = "module.exports=true";
    write(&ws.root, "node_modules/installed-helper/index.js", pkg)?;
    write(
        &ws.root,
        "node_modules/installed-helper/package.json",
        r#"{"main":"index.js"}"#,
    )?;
    let (l, w) = ws.lease("T")?;
    write(&w, "qa/helpers/assert.mjs", "export function check(){}")?;
    ws.refuse(&["verify", &l], "ScopeViolation: qa/helpers/assert.mjs")?;
    assert_eq!(
        ws.db()?
            .query_row("SELECT count(*) FROM attestations", [], |r| r
                .get::<_, i64>(0))?,
        0
    );
    write(&w, "qa/helpers/assert.mjs", files[3].1)?;
    let v = ws.cli(&["verify", &l])?;
    let proof = &v["gate_proofs"][0];
    assert_eq!(proof["readset_mode"], "dynamic");
    for (p, b) in &files[1..] {
        assert_eq!(
            proof["read_set"][p],
            blake3::hash(b.as_bytes()).to_hex().to_string(),
            "{p}"
        );
    }
    assert_eq!(
        proof["read_set"]["node_modules/installed-helper/index.js"],
        blake3::hash(pkg.as_bytes()).to_hex().to_string()
    );
    assert!(proof["read_set"].get("app.mjs").is_none());
    Ok(())
}
#[test]
fn adversarial_05_contract_self_approval_block() -> Result<()> {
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
    let ledger=json!([{"id":"historical","source_target":"prior","protected_files":["api.ts"],"protected_symbols":["count"],"regression_gates":["node regress.mjs","node check.mjs"],"version":3,"active":true}]).to_string();
    let ws = Ws::new(
        vec![target(
            "Now",
            &["api.ts", "flag"],
            vec![g("basic", "node check.mjs")],
        )],
        &[
            (".warden/contracts.lock", &ledger),
            ("api.ts", "export function count(n:number){return n}"),
            ("flag", "off"),
            ("check.mjs", "import 'node:assert'"),
            (
                "regress.mjs",
                "import fs from 'node:fs';if(fs.readFileSync('flag','utf8')!=='on')throw Error('bound regression failed')",
            ),
        ],
        Some(&allowed),
    )?;
    let (l, w) = ws.lease("Now")?;
    write(
        &w,
        "api.ts",
        "export function count(n:number, m:number){return n+m}",
    )?;
    let spoof=ws.rpc("tools/call",json!({"name":"warden_submit_verify","arguments":{"lease_id":l,"approved_by":"human","update_contract":true}}))?;
    assert_eq!(spoof["result"]["isError"], true);
    let proposals = ws.cli(&["proposal", "list"])?;
    assert_eq!(proposals.as_array().unwrap().len(), 1);
    let p = &proposals[0];
    assert_eq!(p["status"], "pending_human");
    assert_eq!(p["symbol_diff"][0]["name"], "count");
    assert!(p["symbol_diff"][0]["after"].as_str().unwrap().contains("m"));
    let proposal_id = p["proposal_id"].as_str().unwrap();
    assert_eq!(ws.pending(&l)?["proposal_id"], proposal_id);
    let review = output(Command::new("git").current_dir(&ws.root).args([
        "show",
        &format!("{}:api.ts", p["review_commit"].as_str().unwrap()),
    ]))?;
    assert_eq!(review, fs::read(w.join("api.ts"))?);
    let from_work: Value =
        serde_json::from_slice(&output(Command::new(BIN).current_dir(&w).arg("status"))?)?;
    assert_eq!(from_work["pid"], ws.daemon.id());
    assert!(
        ws.rpc(
            "warden.proposal.approve",
            json!({"proposal_id":proposal_id,"signature":"human"})
        )?["error"]
            .is_object()
    );
    let sign = |p: &Value| -> Result<PathBuf> {
        let file = keys.path().join(p["proposal_id"].as_str().unwrap());
        fs::write(&file, p["challenge"].as_str().unwrap())?;
        output(
            Command::new("ssh-keygen")
                .args(["-Y", "sign", "-n", "warden-approve", "-f"])
                .arg(&key)
                .arg(&file),
        )?;
        Ok(file.with_extension("sig"))
    };
    let sig = sign(p)?;
    let args = [
        "proposal",
        "approve",
        proposal_id,
        "--signature",
        sig.to_str().unwrap(),
    ];
    ws.refuse(&args, "bound regression failed")?;
    assert_eq!(
        fs::read_to_string(ws.root.join(".warden/contracts.lock"))?,
        ledger
    );
    assert_eq!(
        ws.db()?
            .query_row("SELECT count(*) FROM attestations", [], |r| r
                .get::<_, i64>(0))?,
        0
    );
    write(&w, "flag", "on")?;
    ws.refuse(&args, "candidate changed")?;
    let p2 = ws.pending(&l)?;
    let sig2 = sign(&p2)?;
    let v = ws.cli(&[
        "proposal",
        "approve",
        p2["proposal_id"].as_str().unwrap(),
        "--signature",
        sig2.to_str().unwrap(),
    ])?;
    assert_eq!(v["gate_proofs"].as_array().unwrap().len(), 3);
    let stored: Value = serde_json::from_slice(&fs::read(ws.root.join(".warden/contracts.lock"))?)?;
    assert_eq!(
        stored
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "historical")
            .unwrap()["version"],
        4
    );
    assert_eq!(ws.db()?.query_row("SELECT count(*) FROM contract_proposals WHERE status='approved' AND approved_by='warden-human'",[],|r|r.get::<_,i64>(0))?,1);
    assert_eq!(fs::read_to_string(ws.root.join("flag"))?, "on");
    ws.db()?.execute(
        "UPDATE contract_proposals SET required_regressions_json='broken' WHERE proposal_id=?",
        [p2["proposal_id"].as_str().unwrap()],
    )?;
    ws.refuse(&["proposal", "list"], "expected value")?;
    Ok(())
}
#[test]
fn adversarial_06_parallel_vs_conflicting_leases() -> Result<()> {
    let t = |id, s: &str| target(id, &[s], vec![g("gate", "node gate.mjs")]);
    let ws = Ws::new(
        vec![t("A", "src"), t("B", "src2"), t("C", "src/x")],
        &[("gate.mjs", "import 'node:assert'")],
        None,
    )?;
    let (a, b) = thread::scope(|s| {
        let a = s.spawn(|| ws.lease("A"));
        let b = s.spawn(|| ws.lease("B"));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (a, wa) = a?;
    let (b, wb) = b?;
    assert_ne!(wa, wb);
    ws.refuse(&["lease", "C"], "LeaseConflict")?;
    assert_eq!(ws.cli(&["status"])?["active_leases"], 2);
    write(&wa, "src/x", "A")?;
    write(&wb, "src2/x", "B")?;
    ws.cli(&["verify", &a])?;
    ws.cli(&["verify", &b])?;
    assert_eq!(fs::read(ws.root.join("src/x"))?, b"A");
    assert_eq!(fs::read(ws.root.join("src2/x"))?, b"B");
    ws.lease("C")?;
    Ok(())
}
#[test]
fn adversarial_07_rollback_zero_pollution() -> Result<()> {
    let a = target("N1", &["up"], vec![g("up", "node clean.mjs")]);
    let mut b = target("N2", &["half"], vec![g("down", "node clean.mjs")]);
    b["depends_on"] = json!(["N1"]);
    let ws = Ws::new(
        vec![a, b],
        &[
            ("up", "old"),
            (
                "clean.mjs",
                "import fs from 'node:fs';if(fs.existsSync('half'))throw Error('pollution')",
            ),
        ],
        None,
    )?;
    ws.refuse(&["lease", "N2"], "unverified prerequisite")?;
    let (a, wa) = ws.lease("N1")?;
    write(&wa, "up", "first")?;
    ws.cli(&["verify", &a])?;
    let (b, wb) = ws.lease("N2")?;
    write(&wb, "half", "incomplete")?;
    ws.cli(&["rollback", "N1"])?;
    assert_eq!(fs::read(ws.root.join("up"))?, b"old");
    assert!(!ws.root.join("half").exists());
    ws.refuse(&["verify", &b], "invalidated")?;
    let (a, wa) = ws.lease("N1")?;
    assert!(!wa.join("half").exists());
    write(&wa, "up", "second")?;
    ws.cli(&["verify", &a])?;
    assert_eq!(fs::read(ws.root.join("up"))?, b"second");
    assert!(!ws.root.join("half").exists());
    assert_eq!(fs::read(wb.join("half"))?, b"incomplete");
    assert_eq!(
        ws.db()?
            .query_row("SELECT sum(valid) FROM attestations", [], |r| r
                .get::<_, i64>(0))?,
        1
    );
    Ok(())
}
#[test]
fn adversarial_11_entropy_spin_circuit_breaker() -> Result<()> {
    let ws = Ws::new(
        vec![target("T", &["api.js"], vec![g("broken", "node gate.mjs")])],
        &[
            ("api.js", "export const n=1;"),
            (
                "gate.mjs",
                "import {n} from './api.js';import assert from 'node:assert/strict';assert.ok(n <= 1,'assertion failed')",
            ),
        ],
        None,
    )?;
    let (l, w) = ws.lease("T")?;
    for (i, body) in [
        "export const n=2;",
        "export const n=3;",
        "/* try */ export const n=3;",
        "// another attempt\nexport const n = 3;",
    ]
    .iter()
    .enumerate()
    {
        write(&w, "api.js", body)?;
        ws.refuse(
            &["verify", &l],
            if i == 3 {
                "suspended_spin_loop"
            } else {
                "assertion failed"
            },
        )?;
        let count: i64 = ws.db()?.query_row(
            "SELECT spin_count FROM leases WHERE lease_id=?",
            [&l],
            |r| r.get(0),
        )?;
        assert_eq!(count, [1, 1, 2, 3][i]);
    }
    ws.refuse(&["verify", &l], "suspended_spin_loop")?;
    assert_eq!(
        ws.db()?.query_row(
            "SELECT count(*) FROM events WHERE event_type='lease.suspended_spin_loop'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    Ok(())
}

#[test]
fn cached_pack_restores_only_verified_objects() -> Result<()> {
    let artifact = "World-1-1.html";
    let sealed = "immutable cartridge";
    let hash = blake3::hash(sealed.as_bytes()).to_hex().to_string();
    let mut pack = g("pack", "node pack.mjs");
    pack["outputs"] = json!([artifact]);
    let mut consume = g("consume", "node consume.mjs");
    consume["inputs_from"] = json!(["pack"]);
    consume["deterministic"] = json!(false);
    let ws = Ws::new(
        vec![target("T", &[artifact], vec![pack, consume])],
        &[
            (artifact, "old tracked cartridge"),
            (
                ".warden/contracts.lock",
                r#"[{"id":"T","source_target":"T","protected_files":[],"protected_symbols":[],"regression_gates":[],"version":1,"active":true}]"#,
            ),
            (
                "pack.mjs",
                "import fs from 'node:fs';fs.writeFileSync('World-1-1.html','immutable cartridge');",
            ),
            (
                "consume.mjs",
                "import fs from 'node:fs';import assert from 'node:assert/strict';assert.equal(fs.readFileSync('World-1-1.html','utf8'),'immutable cartridge');",
            ),
        ],
        None,
    )?;
    let (first, old_work) = ws.lease("T")?;
    ws.cli(&["verify", &first])?;
    let cas = ws.root.join(".warden/cas").join(&hash);
    assert_eq!(fs::read(&cas)?, sealed.as_bytes());
    write(&old_work, artifact, "old lease decoy")?;
    write(&ws.root, artifact, "main workspace decoy")?;
    let verify = |hit: bool| -> Result<()> {
        let (l, w) = ws.lease("T")?;
        write(&w, artifact, "current frozen lease decoy")?;
        let receipt = ws.cli(&["verify", &l])?;
        let proofs = receipt["gate_proofs"].as_array().unwrap();
        assert_eq!(proofs[0]["gate_id"], "pack");
        assert_eq!(proofs[0]["cache_hit"], hit);
        assert_eq!(proofs[1]["cache_hit"], false);
        assert_eq!(proofs[1]["read_set"][artifact], hash);
        assert_eq!(proofs[1]["upstream_artifact_hashes"][artifact], hash);
        assert_eq!(fs::read(&cas)?, sealed.as_bytes());
        let starts: i64 = ws.db()?.query_row("SELECT count(*) FROM events WHERE event_type='gate.started' AND json_extract(payload_json,'$.lease_id')=? AND json_extract(payload_json,'$.gate_id')='pack'", [&l], |r|r.get(0))?;
        assert_eq!(starts, i64::from(!hit));
        Ok(())
    };
    verify(true)?;
    fs::remove_file(&cas)?;
    verify(false)?;
    fs::remove_file(&cas)?;
    fs::write(&cas, "damaged CAS bytes")?;
    verify(false)?;
    for field in ["artifact_executable", "artifact_hashes"] {
        ws.db()?.execute(
            "UPDATE action_cache SET proof_json=json_remove(proof_json,?) WHERE gate_id='pack'",
            [format!("$.{field}")],
        )?;
        verify(false)?;
    }
    assert_eq!(fs::read(ws.root.join(artifact))?, b"main workspace decoy");
    Ok(())
}
