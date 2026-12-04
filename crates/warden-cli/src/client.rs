use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    env,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::BufReader,
    time::{sleep, timeout},
};
use warden_core::{
    Request, read_frame, request,
    transport::{self, Client},
    write_frame,
};

pub fn spawn_service(root: &Path, service: &str) -> Result<Child> {
    let mut cmd = Command::new(env::current_exe()?);
    cmd.arg(service)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // A host can pass inheritable pipes in addition to stdin/out/err.
        // The resident process must never keep those caller-owned pipes alive.
        // Resolve the bound before fork; no allocation is safe in pre_exec.
        let max_fd = match std::fs::read_dir("/dev/fd") {
            Ok(entries) => {
                let mut highest = 2;
                for entry in entries {
                    if let Some(fd) = entry?
                        .file_name()
                        .to_str()
                        .and_then(|s| s.parse::<i32>().ok())
                    {
                        highest = highest.max(fd);
                    }
                }
                highest
            }
            // SAFETY: sysconf only queries the process descriptor limit.
            Err(_) => i32::try_from(unsafe { libc::sysconf(libc::_SC_OPEN_MAX) })?,
        };
        // SAFETY: fcntl and setsid are async-signal-safe. CLOEXEC preserves
        // Rust's internal exec-error pipe until the exec actually succeeds.
        unsafe {
            cmd.pre_exec(move || {
                for fd in 3..=max_fd {
                    if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                        let e = std::io::Error::last_os_error();
                        if e.raw_os_error() != Some(libc::EBADF) {
                            return Err(e);
                        }
                    }
                }
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x00000008 | 0x00000200); // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    }
    Ok(cmd.spawn()?)
}

pub async fn ensure_daemon(root: &Path) -> Result<Client> {
    timeout(Duration::from_secs(2), async {
        match transport::connect(root).await {
            Ok(peer) => return Ok(peer),
            Err(e) if transport::absent(&e) => {}
            Err(e) => return Err(e.into()),
        }
        let mut child = Some(spawn_service(root, "daemon")?);
        loop {
            match transport::connect(root).await {
                Ok(peer) => return Ok(peer),
                Err(e) if transport::absent(&e) => {}
                Err(e) => return Err(e.into()),
            }
            if let Some(proc) = &mut child
                && let Some(status) = proc.try_wait()?
            {
                ensure!(
                    status.success(),
                    "wardend startup failed ({status}); run 'warden daemon' for diagnostics"
                );
                // Another simultaneous starter owns the lifetime lock.
                child = None;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .context("wardend did not become ready within 2s")?
}

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(6);

fn decode_reply(frame: &[u8]) -> Result<Value> {
    let mut response: Value = serde_json::from_slice(frame)?;
    ensure!(
        response["jsonrpc"] == "2.0" && response["id"] == 1,
        "invalid wardend response"
    );
    if let Some(e) = response.get("error") {
        bail!(
            "{} ({})",
            e["message"].as_str().unwrap_or("RPC error"),
            e["code"]
        );
    }
    response
        .get_mut("result")
        .map(Value::take)
        .context("missing wardend result")
}

#[cfg(unix)]
pub fn hook(root: &Path, params: Value) -> Result<()> {
    use std::io::{Read, Write};
    use std::time::Instant;

    let mut peer = match transport::connect_sync(root) {
        Ok(p) => p,
        Err(e) if transport::absent(&e) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let frame = warden_core::encode_frame(serde_json::to_vec(&request("warden.hook", params))?)?;
    let deadline = Instant::now() + RESPONSE_TIMEOUT;
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .context("wardend response timed out")
    };
    let mut pending = frame.as_slice();
    while !pending.is_empty() {
        peer.set_write_timeout(Some(remaining()?))?;
        let n = match peer.write(pending) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        ensure!(n > 0, "wardend closed during hook request");
        pending = &pending[n..];
    }
    let mut reply = Vec::new();
    let mut buf = [0; 4096];
    loop {
        peer.set_read_timeout(Some(remaining()?))?;
        let n = match peer.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        ensure!(n > 0, "wardend closed before acknowledging request");
        let line = buf[..n].iter().position(|&b| b == b'\n');
        let len = line.unwrap_or(n);
        ensure!(
            reply.len() + len <= warden_core::MAX_FRAME,
            "IPC frame exceeds 1 MiB"
        );
        reply.extend_from_slice(&buf[..len]);
        if line.is_some() {
            let ack = decode_reply(&reply)?;
            ensure!(ack["event_id"].is_i64(), "missing hook event ID");
            return Ok(());
        }
    }
}

pub async fn call(root: &Path, method: &str, params: Value) -> Result<Value> {
    let mut peer = BufReader::new(ensure_daemon(root).await?);
    let exchange = async {
        write_frame(
            peer.get_mut(),
            serde_json::to_vec(&request(method, params))?,
        )
        .await?;
        let frame = read_frame(&mut peer)
            .await?
            .context("wardend closed before acknowledging request")?;
        decode_reply(&frame)
    };
    if matches!(
        method,
        "warden.verify" | "warden.proposal.approve" | "warden.lease" | "warden.rollback"
    ) {
        exchange.await
    } else {
        timeout(RESPONSE_TIMEOUT, exchange)
            .await
            .context("wardend response timed out")?
    }
}

pub async fn proxy(root: &Path) -> Result<()> {
    let mut peer = BufReader::new(ensure_daemon(root).await?);
    let mut input = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    while let Some(frame) = read_frame(&mut input).await? {
        // Notifications use no response slot. All handling, including parse
        // errors and initialize/tool discovery, stays behind IPC.
        let notification = serde_json::from_slice::<Value>(&frame)
            .ok()
            .as_ref()
            .and_then(Request::parse)
            .is_some_and(|r| r.id.is_none());
        write_frame(peer.get_mut(), frame).await?;
        if !notification {
            let reply = read_frame(&mut peer)
                .await?
                .context("wardend closed MCP connection")?;
            write_frame(&mut output, reply).await?;
        }
    }
    Ok(())
}

pub async fn unmanaged(root: &Path) -> Result<()> {
    let mut input = BufReader::new(tokio::io::stdin());
    let mut out = tokio::io::stdout();
    while let Some(frame) = read_frame(&mut input).await? {
        if let Some(reply) = warden_daemon::unmanaged(root, &frame) {
            write_frame(&mut out, serde_json::to_vec(&reply)?).await?;
        }
    }
    Ok(())
}
#[cfg(windows)]
pub fn windows_hook(root: &Path) -> Result<()> {
    use std::io::{BufRead, Write};
    let mut pipe = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(transport::address(root))
    {
        Ok(pipe) => pipe,
        Err(e) if transport::absent(&e) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    pipe.write_all(&warden_core::encode_frame(serde_json::to_vec(&request(
        "warden.hook",
        super::hook_params()?,
    ))?)?)?;
    let mut frame = Vec::new();
    std::io::BufReader::new(pipe).read_until(b'\n', &mut frame)?;
    decode_reply(&frame)?;
    Ok(())
}
