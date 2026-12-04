use crate::{Evidence, Inputs};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
    time::SystemTime,
};
use warden_core::plan::Gate;
use warden_sandbox::{
    gate::{INHERITED_ENV, Proof},
    snapshot::{self, Leaf, Manifest},
};
type Hashes = BTreeMap<String, String>;

// Resolve executable identities once per file revision. Include their bytes
// (including the verifier and the embedded loader), not merely the PATH string.
#[derive(PartialEq, Eq)]
struct ToolStamp {
    size: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}
type ToolMap = BTreeMap<PathBuf, (ToolStamp, String)>;
static TOOLS: LazyLock<Mutex<ToolMap>> = LazyLock::new(Default::default);
pub(super) fn tool_hash(path: &Path) -> Result<String> {
    let meta = path.metadata()?;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let stamp = ToolStamp {
        size: meta.len(),
        modified: meta.modified()?,
        #[cfg(unix)]
        identity: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
    };
    let mut tools = TOOLS
        .lock()
        .map_err(|_| anyhow::anyhow!("tool identity cache poisoned"))?;
    if let Some((old, hash)) = tools.get(path)
        && old == &stamp
    {
        return Ok(hash.clone());
    }
    let hash = snapshot::digest(path)?;
    tools.insert(path.to_owned(), (stamp, hash.clone()));
    Ok(hash)
}
fn digest(value: &impl serde::Serialize) -> Result<String> {
    Ok(blake3::hash(&serde_json::to_vec(value)?)
        .to_hex()
        .to_string())
}
pub fn identity(e: &Evidence, g: &Gate, upstream: &Inputs, version: &str) -> Result<String> {
    let env = INHERITED_ENV
        .iter()
        .map(|&k| {
            (
                k,
                std::env::var_os(k).map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut tools = Hashes::new();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let shell = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
    for word in [shell].into_iter().chain(
        g.cmd
            .split(|c: char| c.is_whitespace() || "|;&()".contains(c)),
    ) {
        let word = word.trim_matches(['\'', '"']);
        if word.is_empty() || word.starts_with('-') || tools.contains_key(word) {
            continue;
        }
        let found = if Path::new(word).is_absolute() {
            Some(PathBuf::from(word))
        } else if word.contains(['/', '\\']) {
            None
        } else {
            std::env::split_paths(&path).find_map(|dir| {
                let exe = dir.join(word);
                if exe.is_file() {
                    return Some(exe);
                }
                #[cfg(windows)]
                if exe.extension().is_none() {
                    let extensions =
                        std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
                    return extensions
                        .split(';')
                        .map(|ext| exe.with_extension(ext.trim_start_matches('.')))
                        .find(|p| p.is_file());
                }
                None
            })
        };
        if let Some(p) = found.filter(|p| p.is_file()) {
            tools.insert(word.into(), tool_hash(&p)?);
        }
    }
    // A newly introduced module, glob match or formerly missing optional file
    // can change module resolution without changing any previous read's bytes.
    let topology: Vec<_> = e.tree.keys().collect();
    digest(&json!([
        "warden-action-v3",
        g.cmd.trim(),
        g.id,
        g.runtime,
        version,
        g.outputs,
        g.timeout_ms,
        std::env::consts::OS,
        std::env::consts::ARCH,
        tool_hash(&std::env::current_exe()?)?,
        tools,
        env,
        ["TZ=UTC", "LC_ALL=C"],
        e.scope,
        upstream,
        topology,
        e.tree
            .iter()
            .filter(|(_, v)| v.executable)
            .collect::<Vec<_>>(),
        e.packages.as_ref().map(|v| &v.topology)
    ]))
}
fn read_leaf(e: &Evidence, p: &str, upstream: &Inputs) -> Result<Option<Leaf>> {
    if let Some(hash) = upstream.files.get(p) {
        return Ok(Some(Leaf {
            hash: hash.clone(),
            executable: *upstream.modes.get(p).context("missing upstream mode")?,
        }));
    }
    if let Some(rel) = p.strip_prefix("node_modules/") {
        let Some(volume) = &e.packages else {
            return Ok(None);
        };
        let volume = volume.path();
        let file = volume.join(rel);
        if !file.is_file() {
            return Ok(None);
        }
        let file = file.canonicalize()?;
        ensure!(
            file.starts_with(volume),
            "package read outside captured volume"
        );
        return Ok(Some(Leaf {
            hash: snapshot::digest(&file)?,
            executable: false,
        }));
    }
    Ok(e.tree.get(p).cloned())
}
// An action/read-set pair identifies the inputs. Bind the output manifest and
// its modes too, so a damaged SQLite proof cannot substitute a different blob.
fn proof_key(action: &str, proof: &Proof) -> Result<String> {
    digest(&(
        action,
        &proof.runtime_version,
        &proof.readset_hash,
        &proof.artifact_hashes,
        &proof.artifact_executable,
        &proof.stdout_hash,
        &proof.stderr_hash,
        &proof.isolation_level,
        &proof.isolation_reason,
        &proof.runtime_mode,
        &proof.runtime_reason,
        &proof.readset_mode,
    ))
}

pub fn lookup(
    db: &Connection,
    e: &Evidence,
    action: &str,
    gate: &Gate,
    upstream: &Inputs,
) -> Result<Option<Proof>> {
    let mut stmt=db.prepare("SELECT cache_key,proof_json FROM action_cache WHERE action_id=? AND exit_code=0 ORDER BY created_at_ms DESC")?;
    let mut rows = stmt.query([action])?;
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let raw: String = row.get(1)?;
        let Ok(mut proof) = serde_json::from_str::<Proof>(&raw) else {
            continue;
        };
        if proof.exit_code != 0
            || proof.gate_id != gate.id
            || proof.cmd != gate.cmd
            || proof.upstream_artifact_hashes != upstream.files
            || proof.artifact_hashes.len()
                != gate
                    .outputs
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
            || !gate
                .outputs
                .iter()
                .all(|p| proof.artifact_hashes.contains_key(p))
            || !proof
                .artifact_hashes
                .keys()
                .eq(proof.artifact_executable.keys())
            || proof_key(action, &proof)? != key
        {
            continue;
        }
        let mut reads = Manifest::new();
        for name in proof.read_set.keys() {
            if let Some(leaf) = read_leaf(e, name, upstream)? {
                reads.insert(name.clone(), leaf);
            }
        }
        if reads.len() != proof.read_set.len()
            || snapshot::merkle(&reads) != proof.readset_hash
            || reads
                .iter()
                .any(|(p, leaf)| proof.read_set.get(p) != Some(&leaf.hash))
        {
            continue;
        }
        let mut valid = true;
        for hash in proof.artifact_hashes.values() {
            let path = snapshot::object_path(&e.objects, hash)?;
            if !snapshot::valid_object(&path, hash)? {
                valid = false;
                break;
            }
        }
        if valid {
            proof.cache_hit = true;
            proof.cache_key = Some(key);
            return Ok(Some(proof));
        }
    }
    Ok(None)
}
pub fn insert(db: &Connection, action: &str, proof: &mut Proof) -> Result<()> {
    let key = proof_key(action, proof)?;
    proof.cache_key = Some(key.clone());
    db.execute("INSERT INTO action_cache(cache_key,gate_id,exit_code,stdout_hash,artifact_hashes_json,read_set_json,duration_ms,created_at_ms,action_id,proof_json)
        VALUES(?,?,0,?,?,?,?,?,?,?) ON CONFLICT(cache_key) DO UPDATE SET proof_json=excluded.proof_json,created_at_ms=excluded.created_at_ms,duration_ms=excluded.duration_ms,read_set_json=excluded.read_set_json",
        params![key,proof.gate_id,proof.stdout_hash,serde_json::to_string(&proof.artifact_hashes)?,serde_json::to_string(&proof.read_set)?,i64::try_from(proof.duration_ms).context("gate duration")?,warden_store::now_ms()?,action,serde_json::to_string(proof)?])?;
    Ok(())
}
