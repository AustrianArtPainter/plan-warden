use anyhow::Result;
use std::{path::Path, process::Command};
pub struct Invocation {
    pub command: Command,
    pub isolation: &'static str,
    pub reason: Option<String>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct CdpEndpoint {
    pub port: u16,
    pub socket: Option<std::path::PathBuf>,
}
pub trait SandboxDriver {
    fn prepare(
        &self,
        root: &Path,
        tmp: &Path,
        scope: &[String],
        network: bool,
        cmd: &str,
    ) -> Result<Invocation> {
        self.prepare_cdp(root, tmp, scope, network, cmd, None)
    }
    fn prepare_cdp(
        &self,
        root: &Path,
        tmp: &Path,
        scope: &[String],
        network: bool,
        cmd: &str,
        cdp: Option<&CdpEndpoint>,
    ) -> Result<Invocation>;
}
pub struct Host;
fn shell(cmd: &str) -> Command {
    #[cfg(unix)]
    {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", cmd]);
        c
    }
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd.exe");
        c.args(["/D", "/S", "/C", cmd]);
        c
    }
}
fn fallback(cmd: &str, why: String) -> Invocation {
    Invocation {
        command: shell(cmd),
        isolation: "worktree_diff_only",
        reason: Some(why),
    }
}
// Deny socket traffic by default, including Unix resolver sockets. DNS-SD
// also exposes a Mach service on modern macOS.
#[cfg(target_os = "macos")]
pub const OFFLINE_NETWORK: &str = r#"(deny network*)
    (deny mach-lookup (global-name "com.apple.dnssd.service")
                      (global-name "com.apple.mDNSResponder.control"))"#;

#[cfg(target_os = "macos")]
impl SandboxDriver for Host {
    fn prepare_cdp(
        &self,
        root: &Path,
        tmp: &Path,
        scope: &[String],
        network: bool,
        cmd: &str,
        cdp: Option<&CdpEndpoint>,
    ) -> Result<Invocation> {
        let quoted = |p: &Path| -> Result<String> {
            Ok(serde_json::to_string(p.to_str().ok_or_else(|| {
                anyhow::anyhow!("non-UTF8 sandbox path")
            })?)?)
        };
        let mut profile = format!(
            "(version 1) (allow default) (deny file-write*) (allow file-write* (literal \"/dev/null\") (subpath {}))",
            quoted(tmp)?
        );
        for s in scope {
            profile.push_str(&format!(
                " (allow file-write* (literal {0}) (subpath {0}))",
                quoted(&root.join(s))?
            ));
        }
        if !network {
            profile.push_str(OFFLINE_NETWORK);
            if let Some(port) = cdp.map(|c| c.port) {
                profile.push_str(&format!(
                    " (allow network-outbound (remote tcp \"localhost:{port}\"))"
                ));
            }
        }
        let wrapped = || {
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(&profile);
            c
        };
        match wrapped().arg("/usr/bin/true").output() {
            Ok(o) if o.status.success() => {
                let mut c = wrapped();
                c.args(["/bin/sh", "-c", cmd]);
                Ok(Invocation {
                    command: c,
                    isolation: "os_profile",
                    reason: None,
                })
            }
            // Never dispatch an offline gate when the profile cannot be installed.
            Ok(o) if !network => anyhow::bail!(
                "offline Seatbelt probe failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) if !network => Err(anyhow::anyhow!("offline Seatbelt unavailable: {e}")),
            Ok(o) => Ok(fallback(
                cmd,
                format!(
                    "Seatbelt probe: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
            )),
            Err(e) => Ok(fallback(cmd, format!("Seatbelt probe: {e}"))),
        }
    }
}
#[cfg(target_os = "linux")]
impl SandboxDriver for Host {
    fn prepare_cdp(
        &self,
        root: &Path,
        tmp: &Path,
        scope: &[String],
        network: bool,
        cmd: &str,
        cdp: Option<&CdpEndpoint>,
    ) -> Result<Invocation> {
        let exe = std::env::current_exe()?;
        let args = serde_json::to_string(&(root, tmp, scope, cdp))?;
        let wrapped = || {
            let mut c = if network {
                Command::new(&exe)
            } else {
                let mut c = Command::new("unshare");
                c.args(["-rn", "--"]).arg(&exe);
                c
            };
            c.args(["__landlock", &args]);
            c
        };
        let probe = wrapped().arg("true").output();
        if probe.as_ref().is_ok_and(|o| o.status.success()) {
            let mut command = wrapped();
            command.arg(cmd);
            return Ok(Invocation {
                command,
                isolation: "kernel_strict",
                reason: None,
            });
        }
        let reason = match probe {
            Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_owned(),
            Err(e) => e.to_string(),
        };
        // Retain kernel write confinement when net namespaces or grants for
        // not-yet-created output paths are unavailable. The final diff still
        // limits publication to declared output paths inside this private root.
        let wide = serde_json::to_string(&(root, tmp, [""], Option::<CdpEndpoint>::None))?;
        let mut guarded = Command::new(&exe);
        guarded.args(["__landlock", &wide]);
        if guarded
            .arg("true")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let mut command = Command::new(&exe);
            command.args(["__landlock", &wide, cmd]);
            return Ok(Invocation {
                command,
                isolation: "os_profile",
                reason: Some(format!(
                    "Landlock private-root writes; strict scope/network probe: {reason}"
                )),
            });
        }
        Ok(fallback(
            cmd,
            format!("Landlock/network namespace probe: {reason}"),
        ))
    }
}
#[cfg(target_os = "linux")]
pub fn linux_child(spec: &str, cmd: &str) -> Result<()> {
    use std::{os::unix::process::CommandExt, path::PathBuf};
    let (root, tmp, scope, cdp): (PathBuf, PathBuf, Vec<String>, Option<CdpEndpoint>) =
        serde_json::from_str(spec)?;
    let bridge = cdp.and_then(|c| c.socket.map(|path| (c.port, path)));
    if let Some((port, path)) = &bridge {
        crate::linux_cdp::gate_bridge(*port, path.clone())?;
    }
    restrict_writes(
        scope
            .iter()
            .map(|p| root.join(p))
            .chain([tmp, PathBuf::from("/dev/null")]),
    )?;
    if bridge.is_some() {
        std::process::exit(shell(cmd).status()?.code().unwrap_or(1));
    }
    Err(shell(cmd).exec().into())
}
#[cfg(target_os = "linux")]
pub(crate) fn restrict_writes(paths: impl IntoIterator<Item = std::path::PathBuf>) -> Result<()> {
    use landlock::{
        ABI, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus,
    };
    let write = AccessFs::from_write(ABI::V3);
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(write)?
        .create()?;
    for p in paths {
        let access = if p.is_dir() {
            write
        } else {
            AccessFs::WriteFile | AccessFs::Truncate
        };
        rules = rules.add_rule(PathBeneath::new(PathFd::new(p)?, access))?;
    }
    anyhow::ensure!(
        rules.restrict_self()?.ruleset == RulesetStatus::FullyEnforced,
        "Landlock unavailable"
    );
    Ok(())
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl SandboxDriver for Host {
    fn prepare_cdp(
        &self,
        _: &Path,
        _: &Path,
        _: &[String],
        _: bool,
        cmd: &str,
        _: Option<&CdpEndpoint>,
    ) -> Result<Invocation> {
        Ok(fallback(
            cmd,
            "no kernel sandbox driver for this platform".into(),
        ))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::{
        gate::{GateInput, execute},
        snapshot,
    };
    use warden_core::plan::Gate;
    #[test]
    fn measured_seatbelt_and_readset() -> Result<()> {
        use std::fs;
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?;
        let source = dir.join("frozen");
        let objects = dir.join("objects");
        fs::create_dir(&source)?;
        fs::create_dir(&objects)?;
        fs::write(
            source.join("probe.mjs"),
            "import fs from 'node:fs';fs.readFileSync('fixture');",
        )?;
        fs::write(source.join("fixture"), "value")?;
        let tree = snapshot::inspect(&source)?;
        let gate: Gate =
            serde_json::from_value(serde_json::json!({"id":"probe","cmd":"node probe.mjs"}))?;
        let proof = execute(
            GateInput {
                root: &source,
                tree: &tree,
                scope: &[],
                packages: None,
                started: &|_, _, _| Ok(()),
                artifacts: &objects,
                upstream_executable: Default::default(),
                upstream: Default::default(),
            },
            &gate,
        )?;
        println!(
            "driver isolation_level={} readset_mode={} reason={:?}",
            proof.isolation_level, proof.readset_mode, proof.isolation_reason
        );
        assert_eq!(proof.read_set["fixture"], tree["fixture"].hash);
        assert_eq!(proof.readset_mode, "dynamic");
        let generic: Gate =
            serde_json::from_value(serde_json::json!({"id":"native","cmd":"/bin/cat fixture"}))?;
        let proof_native = execute(
            GateInput {
                root: &source,
                tree: &tree,
                scope: &[],
                packages: None,
                started: &|_, _, _| Ok(()),
                artifacts: &objects,
                upstream_executable: Default::default(),
                upstream: Default::default(),
            },
            &generic,
        )?;
        assert_eq!(proof_native.readset_mode, "static_fallback");
        assert_eq!(proof_native.read_set["fixture"], tree["fixture"].hash);
        println!(
            "native gate isolation_level={} readset_mode={}",
            proof_native.isolation_level, proof_native.readset_mode
        );
        let scratch = dir.join("scratch");
        fs::create_dir(&scratch)?;
        fs::write(source.join("outside"), "intact")?;
        let mut test=Host.prepare(&source,&scratch,&["allowed".into()],false,
            "node -e \"const fs=require('node:fs'),net=require('node:net');fs.writeFileSync('allowed','ok');try{fs.writeFileSync('outside','violation');process.exit(8)}catch(e){if(!['EPERM','EACCES'].includes(e.code))throw e};net.createServer().listen(0,'127.0.0.1').on('listening',()=>process.exit(9)).on('error',e=>{if(!['EPERM','EACCES'].includes(e.code))throw e})\"")?;
        assert_eq!(test.isolation, proof.isolation_level);
        assert_eq!(test.isolation, "os_profile");
        let out = test.command.current_dir(&source).output()?;
        anyhow::ensure!(out.status.success(), "Seatbelt enforcement failed: {out:?}");
        assert_eq!(fs::read(source.join("outside"))?, b"intact");
        assert_eq!(fs::read(source.join("allowed"))?, b"ok");
        Ok(())
    }
}
