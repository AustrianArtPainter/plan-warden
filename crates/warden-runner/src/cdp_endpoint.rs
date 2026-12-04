//! A gate receives a one-checkout WebSocket address. Closing the checkout
//! revokes its listener and established tunnels before returning the browser.
use anyhow::{Context, Result, ensure};
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;
use warden_sandbox::driver::CdpEndpoint;

pub(super) struct Checkout {
    pub endpoint: CdpEndpoint,
    pub ws: String,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
    #[cfg(target_os = "linux")]
    _directory: Option<tempfile::TempDir>,
}
impl Checkout {
    pub fn open(browser: &CdpEndpoint, upstream: &str, context: &str) -> Result<Self> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let tcp = TcpListener::from_std(listener)?;
        let stop = CancellationToken::new();
        let token = stop.clone();
        let path = format!("/devtools/browser/{context}");
        let ws = format!("ws://127.0.0.1:{port}{path}");
        let (_, backend_path) = upstream
            .split_once("/devtools/")
            .context("invalid CDP address")?;
        let upstream = format!("/devtools/{backend_path}");
        let backend_port = browser.port;
        #[cfg(target_os = "linux")]
        let (directory, socket, unix) = if browser.socket.is_some() {
            let directory = tempfile::tempdir_in("/tmp")?;
            let path = directory.path().join("gate.sock");
            let unix = tokio::net::UnixListener::bind(&path)?;
            (Some(directory), Some(path), Some(unix))
        } else {
            (None, None, None)
        };
        #[cfg(not(target_os = "linux"))]
        let socket = None;
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let next = async {
                    #[cfg(target_os = "linux")]
                    if let Some(unix) = &unix {
                        return tokio::select! {
                            peer=unix.accept()=>peer.map(|(p,_)|Box::new(p) as Peer),
                            peer=tcp.accept()=>peer.map(|(p,_)|Box::new(p) as Peer),
                        };
                    }
                    tcp.accept().await.map(|(p, _)| Box::new(p) as Peer)
                };
                tokio::select! {
                    biased;
                    _=token.cancelled()=>break,
                    Some(_)=connections.join_next(),if !connections.is_empty()=>(),
                    peer=next=>{
                        let Ok(peer)=peer else {break};
                        let path=path.clone();let upstream=upstream.clone();
                        connections.spawn(async move {tunnel(peer,&path,&upstream,backend_port).await});
                    }
                }
            }
            connections.shutdown().await;
        });
        Ok(Self {
            endpoint: CdpEndpoint { port, socket },
            ws,
            stop,
            task: Some(task),
            #[cfg(target_os = "linux")]
            _directory: directory,
        })
    }
}
trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
type Peer = Box<dyn Duplex>;
async fn tunnel(mut peer: Peer, path: &str, upstream: &str, port: u16) -> Result<()> {
    // Consume only the upgrade request. Chromium's RFC 6455 implementation
    // still validates the WebSocket handshake and handles all subsequent frames.
    let mut headers = BufReader::new((&mut peer).take(16384));
    let mut line = String::new();
    headers.read_line(&mut line).await?;
    ensure!(
        line == format!("GET {path} HTTP/1.1\r\n"),
        "expired or unknown CDP checkout"
    );
    let mut request = format!("GET {upstream} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    loop {
        line.clear();
        ensure!(
            headers.read_line(&mut line).await? > 0,
            "incomplete CDP handshake"
        );
        if line == "\r\n" {
            break;
        }
        let (key, _) = line.split_once(':').context("invalid CDP header")?;
        if !key.eq_ignore_ascii_case("host") {
            request.push_str(&line);
        }
    }
    request.push_str("\r\n");
    let mut browser = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    browser.write_all(request.as_bytes()).await?;
    browser.write_all(headers.buffer()).await?;
    drop(headers);
    tokio::io::copy_bidirectional(&mut peer, &mut browser).await?;
    Ok(())
}
impl Drop for Checkout {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            // Checkout ownership lives on the blocking gate worker.
            if let Err(e) = tokio::runtime::Handle::current().block_on(task) {
                eprintln!("close CDP checkout: {e}");
            }
        }
    }
}
