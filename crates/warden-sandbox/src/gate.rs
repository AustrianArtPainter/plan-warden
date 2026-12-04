use crate::{
    driver::{Host, SandboxDriver},
    snapshot::{self, Manifest},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::Path, time::Instant};
use warden_core::plan::{Gate, contains_path};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub gate_id: String,
    pub cmd: String,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default)]
    pub cache_key: Option<String>,
    #[serde(default)]
    pub runtime_mode: String,
    #[serde(default)]
    pub runtime_reason: Option<String>,
    #[serde(default)]
    pub runtime_version: String,
    pub exit_code: i32,
    pub stdout_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_lookup_us: Option<u64>,
    pub duration_ms: u128,
    pub isolation_level: String,
    pub isolation_reason: Option<String>,
    pub readset_mode: String,
    pub read_set: BTreeMap<String, String>,
    pub readset_hash: String,
    pub artifact_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub artifact_executable: BTreeMap<String, bool>,
    pub upstream_artifact_hashes: BTreeMap<String, String>,
}
// Keep full output out of IPC frames and SSE. Receipts refer to immutable
// objects and the console loads an individual stream on demand.
pub fn store_log(objects: &Path, bytes: &[u8]) -> Result<String> {
    use std::io::Write;
    let hash = blake3::hash(bytes).to_hex().to_string();
    let path = snapshot::object_path(objects, &hash)?;
    if !snapshot::valid_object(&path, &hash)? {
        let mut tmp = tempfile::NamedTempFile::new_in(objects)?;
        tmp.write_all(bytes)?;
        snapshot::permissions(tmp.path(), false, false)?;
        if let Err(error) = tmp.persist(&path)
            && !snapshot::valid_object(&path, &hash)?
        {
            return Err(error.into());
        }
    }
    Ok(hash)
}

pub fn node_command(cmd: &str) -> bool {
    let is_node = cmd
        .split_whitespace()
        .find(|word| !word.contains('='))
        .and_then(|p| Path::new(p.trim_matches(['\'', '"'])).file_name())
        .is_some_and(|s| s == "node" || s == "node.exe");
    if !is_node {
        return false;
    }
    // Shell syntax inside a quoted -e script belongs to JavaScript. Outside it,
    // a pipeline, expansion or second command requires wider read coverage.
    let mut quote = None;
    let mut escaped = false;
    for ch in cmd.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if quote == Some(ch) {
            quote = None;
            continue;
        }
        if matches!(ch, '\'' | '"') && quote.is_none() {
            quote = Some(ch);
            continue;
        }
        if quote != Some('\'') && matches!(ch, '$' | '`') {
            return false;
        }
        if quote.is_none() && matches!(ch, ';' | '|' | '&' | '\n' | '<' | '>') {
            return false;
        }
    }
    quote.is_none()
}
fn preload(path: &Path) -> Result<String> {
    let mut uri = String::from("file://");
    #[cfg(windows)]
    uri.push('/');
    for b in path
        .to_str()
        .context("non-UTF8 loader path")?
        .replace('\\', "/")
        .bytes()
    {
        if b.is_ascii_alphanumeric() || b"/:-._~".contains(&b) {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(format!("--import={uri}"))
}
pub type GateStarted<'a> = dyn Fn(&Path, &str, Option<&str>) -> Result<()> + 'a;
pub struct GateInput<'a> {
    pub root: &'a Path,
    pub tree: &'a Manifest,
    pub scope: &'a [String],
    pub packages: Option<&'a Path>,
    pub started: &'a GateStarted<'a>,
    pub artifacts: &'a Path,
    pub upstream: BTreeMap<String, String>,
    pub upstream_executable: BTreeMap<String, bool>,
}
pub fn execute(input: GateInput<'_>, g: &Gate) -> Result<Proof> {
    execute_with(input, g, None, |cmd| Ok(cmd.output()?))
}
pub const INHERITED_ENV: &[&str] = &[
    "PATH",
    "SystemRoot",
    "WINDIR",
    "PATHEXT",
    "COMSPEC",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
];
pub fn execute_with(
    input: GateInput<'_>,
    g: &Gate,
    cdp: Option<&crate::driver::CdpEndpoint>,
    run_command: impl FnOnce(&mut std::process::Command) -> Result<std::process::Output>,
) -> Result<Proof> {
    let run = tempfile::tempdir_in(input.root.parent().context("snapshot run directory")?)?;
    let absolute = run.path().canonicalize()?;
    let root = absolute.join("repo");
    let tmp = absolute.join("tmp");
    fs::create_dir(&root)?;
    fs::create_dir(&tmp)?;
    snapshot::materialize(
        input.root,
        &root,
        input
            .tree
            .iter()
            .filter(|(p, _)| !input.upstream.contains_key(*p)),
        input.scope,
    )?;
    for (p, hash) in &input.upstream {
        warden_core::plan::safe_path(p)?;
        let object = snapshot::object_path(input.artifacts, hash)?;
        let leaf = snapshot::copy_file(&object, &root.join(p), false)?;
        ensure!(&leaf.hash == hash, "upstream artifact changed: {p}");
        snapshot::permissions(
            &root.join(p),
            false,
            *input
                .upstream_executable
                .get(p)
                .context("missing upstream mode")?,
        )?;
    }
    for output in &g.outputs {
        warden_core::plan::safe_path(output)?;
        fs::create_dir_all(root.join(output).parent().context("output parent")?)?;
    }
    let before = snapshot::inspect(&root)?;
    if let Some(packages) = input.packages {
        crate::dependencies::bind(packages, &root)?;
    }
    // Once a producer has sealed a file, a downstream gate cannot regain a
    // kernel write grant through a broader ancestor directory in scope.write.
    let mut writable = Vec::new();
    for path in input.scope.iter().chain(&g.outputs) {
        if input
            .upstream
            .keys()
            .any(|bound| contains_path(path, bound))
        {
            for p in before.keys().chain(&g.outputs) {
                if contains_path(path, p) && !input.upstream.contains_key(p) {
                    writable.push(p.clone());
                }
            }
        } else {
            writable.push(path.clone());
        }
    }
    writable.sort();
    writable.dedup();
    let mut invocation = Host.prepare_cdp(&root, &tmp, &writable, g.network, &g.cmd, cdp)?;
    let node = node_command(&g.cmd);
    let out = tmp.join("reads.ndjson");
    fs::File::create_new(&out)?;
    let loader = run.path().join("readset-loader.mjs");
    fs::write(&loader, include_str!("readset-loader.mjs"))?;
    fs::write(
        run.path().join("readset-hooks.mjs"),
        include_str!("readset-hooks.mjs"),
    )?;
    #[cfg(target_os = "linux")]
    let mut traced = false;
    #[cfg(target_os = "linux")]
    if !node
        && std::process::Command::new("strace")
            .args(["-qq", "-e", "trace=none", "-o", "/dev/null", "true"])
            .status()
            .is_ok_and(|s| s.success())
    {
        let mut tracer = std::process::Command::new("strace");
        tracer
            .args([
                "-qq",
                "-f",
                "-yy",
                "-s",
                "4096",
                "-e",
                "trace=open,openat,openat2,execve",
                "-o",
            ])
            .arg(tmp.join("strace"))
            .arg(invocation.command.get_program())
            .args(invocation.command.get_args());
        invocation.command = tracer;
        traced = true;
    }
    #[cfg(not(target_os = "linux"))]
    let traced = false;
    let cmd = &mut invocation.command;
    cmd.current_dir(&root).env_clear();
    for &key in INHERITED_ENV {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd.env("TZ", "UTC")
        .env("LC_ALL", "C")
        .env("HOME", &tmp)
        .env("TMPDIR", &tmp)
        .env("TEMP", &tmp)
        .env("TMP", &tmp)
        .env("WARDEN_READSET_ROOT", &root)
        .env("WARDEN_READSET_OUT", &out)
        .env("NODE_OPTIONS", preload(&loader)?);
    if let Some(packages) = input.packages {
        cmd.env("WARDEN_PACKAGES", packages);
    }
    (input.started)(&tmp, invocation.isolation, invocation.reason.as_deref())?;
    let start = Instant::now();
    let result = run_command(cmd).with_context(|| format!("launch gate {}", g.id))?;
    let duration_ms = start.elapsed().as_millis();
    ensure!(
        result.status.success(),
        "gate {} exited {}: {} {}",
        g.id,
        result.status,
        String::from_utf8_lossy(&result.stderr).replace(root.to_string_lossy().as_ref(), "<repo>"),
        String::from_utf8_lossy(&result.stdout).replace(root.to_string_lossy().as_ref(), "<repo>")
    );
    if let Some(packages) = input.packages {
        let link = root.join("node_modules");
        ensure!(fs::read_link(&link)? == packages, "package binding changed");
        #[cfg(unix)]
        fs::remove_file(link)?;
        #[cfg(windows)]
        fs::remove_dir(link)?;
    }
    let after = snapshot::inspect(&root)?;
    for p in snapshot::changed(&before, &after) {
        ensure!(
            g.outputs.contains(&p) && !input.upstream.contains_key(&p),
            "gate {} changed undeclared or bound file {p}",
            g.id
        );
    }
    let mut reads = Manifest::new();
    let mut loaded = false;
    let mut partial = false;
    let mut runtime_version = String::new();
    for line in fs::read_to_string(out)?.lines() {
        if line == r#"{"partial":true}"# {
            partial = true;
            continue;
        }
        if line.starts_with("{\"node_version\":") {
            let value: serde_json::Value = serde_json::from_str(line)?;
            runtime_version = value["node_version"]
                .as_str()
                .context("invalid Node version record")?
                .to_owned();
            continue;
        }
        match serde_json::from_str::<Option<String>>(line)? {
            None => loaded = true,
            Some(p) => {
                if let (Some(rel), Some(volume)) = (p.strip_prefix("node_modules/"), input.packages)
                {
                    let abs = volume.join(rel).canonicalize()?;
                    ensure!(abs.starts_with(volume), "package read outside volume");
                    reads.insert(
                        p,
                        snapshot::Leaf {
                            hash: snapshot::digest(&abs)?,
                            executable: false,
                        },
                    );
                    continue;
                }
                if let Some(leaf) = before.get(&p).or_else(|| after.get(&p)) {
                    reads.insert(p, leaf.clone());
                }
            }
        }
    }
    let dynamic = node && loaded && !partial || traced;
    if traced {
        let log = fs::read_to_string(tmp.join("strace"))?;
        // -yy annotates a successful open's returned fd with its resolved absolute path.
        for line in log.lines() {
            if let Some((_, result)) = line.rsplit_once(" = ")
                && let Some((_, path)) = result.split_once('<')
                && let Some(abs) = path.strip_suffix('>')
                && let Ok(p) = Path::new(abs).strip_prefix(&root)
                && let Some(p) = p.to_str()
                && let Some(leaf) = before.get(p)
            {
                reads.insert(p.to_string(), leaf.clone());
            }
        }
    } else if !dynamic {
        reads.extend(before.clone());
    }
    let mut hashes = BTreeMap::new();
    let mut modes = BTreeMap::new();
    for p in &g.outputs {
        let file =
            snapshot::regular(&root, p)?.with_context(|| format!("missing declared output {p}"))?;
        let leaf = after.get(p).context("missing output digest")?;
        let dest = snapshot::object_path(input.artifacts, &leaf.hash)?;
        if !snapshot::valid_object(&dest, &leaf.hash)? {
            let staging = tempfile::tempdir_in(input.artifacts)?;
            let staged = staging.path().join("sealed");
            ensure!(
                snapshot::copy_file(&file, &staged, false)? == *leaf,
                "artifact changed while sealing: {p}"
            );
            snapshot::permissions(&staged, false, false)?;
            // One rename installs fully verified bytes. Concurrent producers of the
            // same digest can only install identical content; readers never see a gap.
            if let Err(e) = fs::rename(staged, &dest)
                && !snapshot::valid_object(&dest, &leaf.hash)?
            {
                return Err(e.into());
            }
        }
        hashes.insert(p.clone(), leaf.hash.clone());
        modes.insert(p.clone(), leaf.executable);
    }
    Ok(Proof {
        cache_hit: false,
        cache_key: None,
        runtime_mode: "process".into(),
        runtime_reason: None,
        runtime_version,
        gate_id: g.id.clone(),
        cmd: g.cmd.clone(),
        exit_code: 0,
        stdout_hash: store_log(input.artifacts, &result.stdout)?,
        stderr_hash: Some(store_log(input.artifacts, &result.stderr)?),
        cache_lookup_us: None,
        duration_ms,
        isolation_level: invocation.isolation.into(),
        isolation_reason: invocation.reason,
        readset_mode: if dynamic {
            "dynamic"
        } else {
            "static_fallback"
        }
        .into(),
        readset_hash: snapshot::merkle(&reads),
        read_set: reads.into_iter().map(|(k, v)| (k, v.hash)).collect(),
        artifact_hashes: hashes,
        artifact_executable: modes,
        upstream_artifact_hashes: input.upstream,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_changed_cas_between_lookup_and_checkout_stops_consumer() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("frozen");
        let objects = temp.path().join("cas");
        fs::create_dir(&source)?;
        fs::create_dir(&objects)?;
        let p = "World-1-1.html";
        fs::write(source.join(p), b"correct bytes")?;
        let tree = snapshot::inspect(&source)?;
        let hash = tree[p].hash.clone();
        let gate = serde_json::from_value(serde_json::json!({"id":"consume","cmd":"exit 0"}))?;
        let checkout = || {
            execute_with(
                GateInput {
                    root: &source,
                    tree: &tree,
                    scope: &[],
                    packages: None,
                    artifacts: &objects,
                    upstream: BTreeMap::from([(p.to_owned(), hash.clone())]),
                    upstream_executable: BTreeMap::from([(p.to_owned(), false)]),
                    started: &|_, _, _| panic!("consumer dispatched without a verified object"),
                },
                &gate,
                None,
                |_| panic!("consumer ran without a verified object"),
            )
        };
        let err = checkout().unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::NotFound)
        );
        fs::write(objects.join(&hash), b"replaced between lookup and checkout")?;
        assert!(
            checkout()
                .unwrap_err()
                .to_string()
                .contains("upstream artifact changed")
        );
        Ok(())
    }
}
