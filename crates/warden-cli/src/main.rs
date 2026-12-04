mod approver;
mod client;
mod host;
mod hub;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Read},
    path::Path,
};
use tokio::runtime::Builder;

#[derive(Parser)]
#[command(
    name = "warden",
    version,
    about = "Workspace evidence engine",
    after_help = "All commands also accept the 'warden cli <command>' spelling."
)]
struct Args {
    #[command(subcommand)]
    command: Entry,
}
#[derive(Subcommand)]
enum Entry {
    /// Serve the user-wide multi-project console on localhost.
    Hub {
        #[arg(long)]
        port: Option<u16>,
        #[command(subcommand)]
        action: Option<HubAction>,
    },
    Approver {
        #[command(subcommand)]
        action: approver::Approver,
    },
    InstallHost(host::Host),
    UninstallHost(host::Host),
    #[command(name = "__manage", hide = true)]
    Manage,
    #[cfg(unix)]
    #[command(name = "__hub-probe", hide = true)]
    HubProbe,
    /// Open the workspace database and report its initial state.
    Init,
    /// Show durable workspace state.
    Status,
    /// Run the workspace daemon in the foreground.
    Daemon,
    /// Serve MCP JSON-RPC on standard input and output.
    Mcp,
    /// Record one host event from standard input.
    Hook,
    /// Serve the interactive control plane and event stream on loopback.
    Web {
        #[arg(long, default_value_t = 3456)]
        port: u16,
    },
    /// Acquire a target lease (Phase 2).
    Lease {
        target_id: String,
    },
    /// Verify a lease (Phase 2).
    Verify {
        lease_id: String,
    },
    /// Roll back a target (Phase 2).
    Rollback {
        target_id: String,
    },
    /// Inspect proposals or record a signed human decision.
    #[command(
        long_about = "Review the candidate commit and challenge from 'proposal list'. The daemon loads an external OpenSSH allowed_signers file from WARDEN_ALLOWED_SIGNERS at startup (principal warden-human). Sign the exact challenge bytes without a trailing newline using ssh-keygen -Y sign -n warden-approve -f KEY FILE, then pass FILE.sig to proposal approve ID --signature FILE.sig. For rejection use the warden-reject namespace."
    )]
    Proposal {
        #[command(subcommand)]
        action: Proposal,
    },
    /// Tag a verified state (requires verification).
    Tag {
        name: String,
    },
}
#[derive(Subcommand)]
enum HubAction {
    /// Remove an inactive project's Hub registration. Keeps all local files.
    Remove { repo_id: String },
}
#[derive(Subcommand)]
enum Proposal {
    List,
    Approve {
        proposal_id: String,
        #[arg(long)]
        signature: Option<std::path::PathBuf>,
    },
    Reject {
        proposal_id: String,
        #[arg(long)]
        signature: Option<std::path::PathBuf>,
    },
}

fn signature(file: Option<std::path::PathBuf>) -> Result<String> {
    if let Some(path) = file {
        return Ok(std::fs::read_to_string(path)?);
    }
    use std::io::IsTerminal;
    ensure!(
        !io::stdin().is_terminal(),
        "provide the human SSH signature via --signature FILE or stdin (see proposal list for the challenge)"
    );
    let mut sig = String::new();
    io::stdin().take(16384).read_to_string(&mut sig)?;
    ensure!(!sig.trim().is_empty(), "missing human SSH signature");
    Ok(sig)
}

fn hook_params() -> Result<Value> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(warden_core::MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= warden_core::MAX_FRAME,
        "hook input exceeds 1 MiB"
    );
    let event: Value = serde_json::from_slice(&bytes)?;
    Ok(json!({"event":event}))
}

fn main() -> Result<()> {
    let mut argv = env::args_os();
    let exe = argv.next().unwrap_or_default();
    let mut args = argv.peekable();
    let explicit_cli = args.peek().is_some_and(|a| a == "cli");
    if explicit_cli {
        args.next();
    }
    if args.len() == 1 && args.peek().is_some_and(|a| a == "hook") {
        #[cfg(unix)]
        {
            let cwd = env::current_dir()?;
            let root = if let Some(root) = warden_core::hook_workspace(&cwd) {
                root.to_owned()
            } else {
                if !explicit_cli {
                    return Ok(());
                }
                let root = warden_core::workspace_root()?;
                // Explicit legacy CLI invocation opts into cold startup.
                let mut child = client::spawn_service(&root, "daemon")?;
                let start = std::time::Instant::now();
                while !root.join(".warden/wardend.sock").exists() {
                    ensure!(
                        start.elapsed() < std::time::Duration::from_secs(2),
                        "daemon startup timed out"
                    );
                    if let Some(s) = child.try_wait()? {
                        ensure!(s.success(), "daemon startup failed");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                root
            };
            env::set_current_dir(&root)?;
            return client::hook(&root, hook_params()?);
        }
        #[cfg(windows)]
        return client::windows_hook(&warden_core::workspace_root()?);
    }
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "__supervise")
    {
        std::process::exit(warden_runner::process::supervise()?);
    }
    #[cfg(target_os = "linux")]
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "__offline_browser")
    {
        let mut args = env::args_os().skip(2);
        let dir = args
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing browser profile"))?;
        let bin = args
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing browser binary"))?;
        std::process::exit(warden_sandbox::linux_cdp::browser_child(
            Path::new(&dir),
            &bin,
            args,
        )?);
    }
    #[cfg(target_os = "linux")]
    if env::args().nth(1).as_deref() == Some("__landlock") {
        let args: Vec<_> = env::args().collect();
        ensure!(args.len() == 4, "invalid sandbox invocation");
        return warden_sandbox::driver::linux_child(&args[2], &args[3]);
    }
    let mut command = Args::parse_from(std::iter::once(exe).chain(args)).command;
    if let Entry::Proposal {
        action:
            Proposal::Approve {
                signature: Some(path),
                ..
            }
            | Proposal::Reject {
                signature: Some(path),
                ..
            },
    } = &mut command
    {
        *path = std::fs::canonicalize(&*path)?;
    }
    match command {
        Entry::InstallHost(h) => return host::run(h, true),
        Entry::UninstallHost(h) => return host::run(h, false),
        Entry::Hub {
            action: Some(HubAction::Remove { repo_id }),
            ..
        } => return hub::remove(&repo_id),
        #[cfg(unix)]
        Entry::HubProbe => {
            println!("{}", hub::daemon_reachable(Path::new("."))?);
            return Ok(());
        }
        Entry::Hub { port, action: None } => {
            return Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?
                .block_on(hub::serve(match port {
                    Some(p) => p,
                    None => warden_daemon::global::port()?,
                }));
        }
        Entry::Approver { action } => {
            return Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(approver::run(action));
        }
        _ => (),
    }
    let mut root = warden_core::workspace_root()?;
    if matches!(command, Entry::Mcp) {
        let cwd = env::current_dir()?;
        // The owning worktree takes precedence over its detached checkout.
        let where_from =
            if root.join(".git").exists() && cwd.starts_with(root.join(".warden/worktrees")) {
                &root
            } else {
                &cwd
            };
        if let Some(git) = hub::git_root(where_from)? {
            root = git;
        } else {
            return Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(client::unmanaged(&root));
        }
    }
    env::set_current_dir(&root)?;
    if let Entry::Daemon = command {
        #[cfg(unix)]
        warden_daemon::limits::raise_nofile();
        return Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(warden_daemon::serve(root));
    }
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(&root, command))
}

async fn run(root: &Path, command: Entry) -> Result<()> {
    let (method, params) = match command {
        Entry::Init => ("warden.init", json!({})),
        Entry::Status => ("warden.status", json!({})),
        Entry::Web { port } => ("warden.web", json!({"port":port})),
        Entry::Lease { target_id } => ("warden.lease", json!({"target_id":target_id})),
        Entry::Verify { lease_id } => ("warden.verify", json!({"lease_id":lease_id})),
        Entry::Rollback { target_id } => ("warden.rollback", json!({"target_id":target_id})),
        Entry::Tag { name } => ("warden.tag", json!({"name":name})),
        Entry::Proposal {
            action: Proposal::List,
        } => ("warden.proposal.list", json!({})),
        Entry::Proposal {
            action:
                Proposal::Approve {
                    proposal_id,
                    signature: file,
                },
        } => (
            "warden.proposal.approve",
            json!({"proposal_id":proposal_id,"signature":signature(file)?}),
        ),
        Entry::Proposal {
            action:
                Proposal::Reject {
                    proposal_id,
                    signature: file,
                },
        } => (
            "warden.proposal.reject",
            json!({"proposal_id":proposal_id,"signature":signature(file)?}),
        ),
        Entry::Manage => ("warden.manage", json!({})),
        Entry::Mcp => {
            if root.join(".git").exists() {
                hub::register(root).await?;
            }
            return client::proxy(root).await;
        }
        Entry::Hook => anyhow::bail!("invoke the synchronous hook entry point"),
        #[cfg(unix)]
        Entry::HubProbe => unreachable!("handled before workspace discovery"),
        Entry::Hub { .. }
        | Entry::Approver { .. }
        | Entry::InstallHost(_)
        | Entry::UninstallHost(_)
        | Entry::Daemon => anyhow::bail!("daemon requires the server runtime"),
    };
    let reply = client::call(root, method, params).await?;
    println!("{}", serde_json::to_string_pretty(&reply)?);
    ensure!(
        reply["status"] != "pending_human",
        "pending_human: signature required for proposal {}",
        reply["proposal_id"]
    );
    Ok(())
}
