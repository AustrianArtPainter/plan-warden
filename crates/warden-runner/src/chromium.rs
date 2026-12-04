//! Exclusive browser processes avoid overlapping clients. Each checkout creates
//! a fresh incognito context. A CDP disposal error retires the entire browser.
use crate::process::Managed;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    net::{Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tungstenite::{Message, WebSocket, client};

#[cfg(target_os = "linux")]
struct Bridge(tokio::task::JoinHandle<()>);
#[cfg(target_os = "linux")]
impl Drop for Bridge {
    fn drop(&mut self) {
        self.0.abort();
    }
}
#[cfg(target_os = "linux")]
fn host_bridge(socket: PathBuf) -> Result<(u16, Bridge)> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let socket = socket.clone();
            tokio::spawn(async move {
                if let Ok(mut unix) = tokio::net::UnixStream::connect(socket).await {
                    if let Err(e) = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await {
                        eprintln!("CDP bridge closed: {e}");
                    }
                }
            });
        }
    });
    Ok((port, Bridge(task)))
}
struct Browser {
    _process: Managed,
    _profile: tempfile::TempDir,
    endpoint: warden_sandbox::driver::CdpEndpoint,
    #[cfg(target_os = "linux")]
    _bridge: Option<Bridge>,
    ws: String,
    version: String,
    network: bool,
    identity: String,
}
impl Browser {
    fn connect(&self) -> Result<WebSocket<TcpStream>> {
        let limit = Duration::from_secs(1);
        let sock =
            TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, self.endpoint.port).into(), limit)?;
        sock.set_read_timeout(Some(limit))?;
        sock.set_write_timeout(Some(limit))?;
        Ok(client(self.ws.as_str(), sock)?.0)
    }
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        let mut socket = self.connect()?;
        socket.send(Message::text(
            json!({"id":1,"method":method,"params":params}).to_string(),
        ))?;
        loop {
            let msg = socket.read()?;
            if let Message::Text(raw) = msg {
                let v: Value = serde_json::from_str(&raw)?;
                if v["id"] == 1 {
                    ensure!(v["error"].is_null(), "CDP {method}: {}", v["error"]);
                    return Ok(v["result"].clone());
                }
            }
        }
    }
    fn launch(
        bin: &Path,
        network: bool,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Self> {
        #[cfg(target_os = "macos")]
        let profile = tempfile::Builder::new()
            .prefix("warden-cdp-")
            .tempdir_in("/tmp")?;
        #[cfg(not(target_os = "macos"))]
        let profile = tempfile::tempdir()?;
        let dir = profile.path().canonicalize()?;
        let data = dir.join("data");
        fs::create_dir(&data)?;
        let mut cmd = Command::new(bin);
        #[cfg(target_os = "macos")]
        if !network {
            // Gate access to the CDP port must never give the browser an unrestricted
            // outbound connection or writes to the operator's regular Chrome profile.
            let quoted = serde_json::to_string(&dir)?;
            let policy = format!(
                r#"(version 1)(allow default)
                (deny file-write*)(allow file-write* (subpath {quoted})(literal "/dev/null"))
                (deny mach-lookup (global-name "com.apple.SecurityServer")
                                  (global-name "com.apple.securityd.xpc")
                                  (global-name "com.apple.security.agent"))
                {}(allow network-bind network-inbound (local tcp "localhost:*"))
                (allow network* (subpath {quoted}))"#,
                warden_sandbox::driver::OFFLINE_NETWORK
            );
            cmd = Command::new("/usr/bin/sandbox-exec");
            // macOS rejects a second Seatbelt initialization in an already confined
            // renderer. Apply the offline OS profile to the entire browser tree.
            cmd.args(["-p", &policy])
                .arg(bin)
                .args(["--no-sandbox", "--no-proxy-server"]);
        }
        #[cfg(target_os = "linux")]
        if !network {
            cmd = Command::new("unshare");
            cmd.args(["-rn", "--"])
                .arg(std::env::current_exe()?)
                .arg("__offline_browser")
                .arg(&dir)
                .arg(bin);
        }
        #[cfg(windows)]
        if !network {
            // Windows' worktree driver has no kernel network namespace.
            cmd.args([
                "--proxy-server=http://127.0.0.1:9",
                "--proxy-bypass-list=<-loopback>",
                "--disable-quic",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            ]);
        }
        // Chromium's macOS OSCrypt backend selects its test keychain at startup.
        // Apply the switch to the actual browser for both online and offline pools.
        #[cfg(target_os = "macos")]
        cmd.args(["--use-mock-keychain", "--password-store=basic"]);
        cmd.args([
            "--headless=new",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0",
            "--disable-background-networking",
            "--disable-sync",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-breakpad",
            "--disable-crashpad-for-testing",
            "--disable-component-update",
            "--disable-gpu",
            "--disable-dev-shm-usage",
        ])
        .arg(format!("--user-data-dir={}", data.display()))
        .arg("about:blank");
        for key in ["PATH", "SystemRoot", "WINDIR", "LD_LIBRARY_PATH"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
        cmd.env("HOME", &dir)
            .env("MAC_CHROMIUM_TMPDIR", &dir)
            .env("CFFIXED_USER_HOME", &dir)
            .env("TMPDIR", &dir)
            .env("TEMP", &dir)
            .env("TMP", &dir);
        let log = dir.join("stderr");
        let mut process = Managed::spawn(&cmd, Stdio::null(), fs::File::create(&log)?.into())?;
        let deadline = deadline.min(Instant::now() + Duration::from_secs(8));
        loop {
            ensure!(
                !cancel.is_cancelled(),
                "gate cancelled during Chromium startup"
            );
            if let Ok(raw) = fs::read_to_string(data.join("DevToolsActivePort")) {
                let mut lines = raw.lines();
                if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                    let port = port.parse::<u16>()?;
                    ensure!(
                        path.starts_with("/devtools/browser/"),
                        "invalid Chromium endpoint"
                    );
                    #[cfg(target_os = "linux")]
                    let (port, socket, bridge) = if !network {
                        let socket = dir.join("cdp.sock");
                        let (port, bridge) = host_bridge(socket.clone())?;
                        (port, Some(socket), Some(bridge))
                    } else {
                        (port, None, None)
                    };
                    #[cfg(not(target_os = "linux"))]
                    let socket = None;
                    let mut b = Self {
                        _process: process,
                        _profile: profile,
                        endpoint: warden_sandbox::driver::CdpEndpoint { port, socket },
                        #[cfg(target_os = "linux")]
                        _bridge: bridge,
                        ws: format!("ws://127.0.0.1:{port}{path}"),
                        network,
                        version: String::new(),
                        identity: String::new(),
                    };
                    b.version = b.call("Browser.getVersion", json!({}))?["product"]
                        .as_str()
                        .context("missing Chromium version")?
                        .into();
                    return Ok(b);
                }
            }
            if process.status()?.is_some() || Instant::now() >= deadline {
                let message = fs::read_to_string(log)?;
                bail!(
                    "Chromium startup failed: {}",
                    message.chars().take(600).collect::<String>()
                );
            }
            std::thread::sleep(Duration::from_millis(8));
        }
    }
}
fn executable() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("WARDEN_CHROMIUM") {
        return Some(p.into()).filter(|p: &PathBuf| p.is_file());
    }
    let mut paths: Vec<PathBuf> = vec![
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
        "/Applications/Chromium.app/Contents/MacOS/Chromium".into(),
    ];
    for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(v) = std::env::var_os(var) {
            paths.push(PathBuf::from(v).join("Google/Chrome/Application/chrome.exe"));
        }
    }
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        paths.extend(
            [
                "chromium",
                "chromium-browser",
                "google-chrome",
                "chrome.exe",
            ]
            .map(|name| dir.join(name)),
        );
    }
    paths.into_iter().find(|p| p.is_file())
}
#[derive(Default)]
struct Inventory {
    idle: Vec<(Instant, Browser)>,
    active: usize,
    started: usize,
    reused: usize,
    reason: Option<String>,
}
#[derive(Clone)]
pub struct Pool {
    state: Arc<Mutex<Inventory>>,
    ttl: Duration,
    bin: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    namespace: Arc<std::sync::OnceLock<bool>>,
}
impl Default for Pool {
    fn default() -> Self {
        let ttl = std::env::var("WARDEN_CHROMIUM_IDLE_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(60000);
        Self {
            state: Default::default(),
            ttl: Duration::from_millis(ttl),
            bin: executable(),
            #[cfg(target_os = "linux")]
            namespace: Default::default(),
        }
    }
}
pub struct Session {
    browser: Option<Browser>,
    checkout: Option<crate::cdp_endpoint::Checkout>,
    pool: Pool,
    pub mode: &'static str,
    pub reason: Option<String>,
    context: String,
    pub reusable: bool,
}
impl Session {
    pub fn diagnostics(&self) -> String {
        self.browser
            .as_ref()
            .and_then(|b| fs::read_to_string(b._profile.path().join("stderr")).ok())
            .map(|s| s.lines().rev().take(12).collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    }
    pub fn version(&self) -> &str {
        self.browser.as_ref().map_or(self.mode, |b| &b.version)
    }
    pub fn endpoint(&self) -> Option<&warden_sandbox::driver::CdpEndpoint> {
        self.checkout.as_ref().map(|c| &c.endpoint)
    }
    pub fn configure(&self, cmd: &mut Command) {
        cmd.env("WARDEN_RUNTIME_MODE", self.mode);
        if let Some(checkout) = &self.checkout {
            cmd.env("WARDEN_CDP_WS_URL", &checkout.ws)
                .env("WARDEN_CDP_CONTEXT_ID", &self.context);
        }
    }
}
impl Pool {
    fn fallback(&self, _network: bool) -> Option<&'static str> {
        if self.bin.as_deref().is_none_or(|p| !p.is_file()) {
            return Some("Chromium executable unavailable");
        }
        #[cfg(target_os = "linux")]
        if !_network
            && !*self.namespace.get_or_init(|| {
                Command::new("unshare")
                    .args(["-rn", "--", "true"])
                    .output()
                    .is_ok_and(|o| o.status.success())
            })
        {
            return Some("offline Chromium pool requires an available user/network namespace");
        }
        None
    }
    pub fn identity(&self, requested: bool, network: bool) -> Result<String> {
        if !requested {
            return Ok("process".into());
        }
        if let Some(why) = self.fallback(network) {
            return Ok(format!("self_start/{why}"));
        }
        let path = self.bin.as_deref().context("missing Chromium executable")?;
        let binary = crate::cache::tool_hash(path)?;
        // macOS Chrome's executable delegates to its versioned framework.
        let bundle = path
            .parent()
            .and_then(Path::parent)
            .map(|p| p.join("Info.plist"))
            .filter(|p| p.is_file());
        let version = bundle.map(|p| crate::cache::tool_hash(&p)).transpose()?;
        Ok(format!(
            "chromium-pool/{binary}/{}",
            version.as_deref().unwrap_or("")
        ))
    }
    // Called after every checkout has finished and before releasing the workspace lock.
    pub fn shutdown(&self) {
        let idle = std::mem::take(
            &mut self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .idle,
        );
        drop(idle);
    }
    pub fn status(&self) -> Result<Value> {
        let s = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("Chromium inventory poisoned"))?;
        Ok(
            json!({"executable":self.bin,"active":s.active,"idle":s.idle.len(),"started":s.started,"reused":s.reused,"idle_timeout_ms":self.ttl.as_millis(),"fallback_reason":s.reason}),
        )
    }
    pub fn checkout(
        &self,
        requested: bool,
        network: bool,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Session> {
        let mut session = Session {
            browser: None,
            checkout: None,
            pool: self.clone(),
            mode: "process",
            reason: None,
            context: String::new(),
            reusable: false,
        };
        if !requested {
            return Ok(session);
        }
        let fallback = self.fallback(network);
        if let Some(why) = fallback {
            session.mode = "self_start";
            session.reason = Some(why.into());
            self.state
                .lock()
                .map_err(|_| anyhow::anyhow!("Chromium inventory poisoned"))?
                .reason = session.reason.clone();
            return Ok(session);
        }
        let identity = self.identity(true, network)?;
        let idle = {
            let mut s = self
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("Chromium inventory poisoned"))?;
            let now = Instant::now();
            s.idle
                .iter()
                .position(|(t, b)| *t > now && b.network == network && b.identity == identity)
                .map(|i| s.idle.swap_remove(i).1)
        };
        let reused = idle.is_some();
        let mut b = match idle {
            Some(b) => b,
            None => Browser::launch(
                self.bin.as_deref().context("missing Chromium executable")?,
                network,
                cancel,
                deadline,
            )?,
        };
        b.identity = identity;
        session.context = b.call("Target.createBrowserContext", json!({}))?["browserContextId"]
            .as_str()
            .context("missing isolated context")?
            .into();
        session.checkout = Some(crate::cdp_endpoint::Checkout::open(
            &b.endpoint,
            &b.ws,
            &session.context,
        )?);
        session.mode = "chromium-pool";
        if !network {
            session.reason = Some(
                if cfg!(target_os = "macos") {
                    "offline Seatbelt profile inherited by all browser processes"
                } else if cfg!(target_os = "linux") {
                    "offline network namespace with private CDP socket"
                } else {
                    "browser proxy policy; kernel network isolation unavailable"
                }
                .into(),
            );
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("Chromium inventory poisoned"))?;
        s.active += 1;
        s.reused += usize::from(reused);
        s.started += usize::from(!reused);
        s.reason = None;
        session.browser = Some(b);
        Ok(session)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        drop(self.checkout.take());
        let Some(b) = self.browser.take() else { return };
        let healthy = self.reusable
            && b.call(
                "Target.disposeBrowserContext",
                json!({"browserContextId":self.context}),
            )
            .is_ok();
        if self.reusable
            && !healthy
            && let Ok(err) = fs::read_to_string(b._profile.path().join("stderr"))
        {
            eprintln!(
                "Chromium ended before context cleanup: {}",
                err.lines().rev().take(10).collect::<Vec<_>>().join("\n")
            );
        }
        let mut s = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.active -= 1;
        if !healthy {
            return;
        }
        let Some(expiry) = Instant::now().checked_add(self.pool.ttl) else {
            return; // An unrepresentable idle deadline retires this browser.
        };
        s.idle.push((expiry, b));
        let state = Arc::downgrade(&self.pool.state);
        tokio::runtime::Handle::current().spawn(async move {
            tokio::time::sleep_until(expiry.into()).await;
            if let Some(state) = state.upgrade() {
                tokio::task::spawn_blocking(move || {
                    let mut s = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let (expired, live) = s
                        .idle
                        .drain(..)
                        .partition::<Vec<_>, _>(|(t, _)| *t <= Instant::now());
                    s.idle = live;
                    drop(s);
                    drop(expired);
                });
            }
        });
    }
}
