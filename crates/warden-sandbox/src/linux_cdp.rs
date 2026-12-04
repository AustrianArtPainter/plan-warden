//! An offline browser and an offline gate have different network namespaces.
//! Each has only loopback. A private filesystem Unix socket carries CDP between
//! them, so neither namespace needs a route to the host network.
use anyhow::{Context, Result, ensure};
use std::{
    fs, io,
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::Command,
    thread,
};

fn loopback() -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    ensure!(
        raw >= 0,
        "loopback configuration socket: {}",
        io::Error::last_os_error()
    );
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    req.ifr_name[0] = b'l' as _;
    req.ifr_name[1] = b'o' as _;
    unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut req) < 0 {
            return Err(io::Error::last_os_error().into());
        }
        req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &req) < 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}
pub fn relay(mut tcp: TcpStream, mut unix: UnixStream) -> io::Result<()> {
    let mut tcp_in = tcp.try_clone()?;
    let mut unix_out = unix.try_clone()?;
    thread::spawn(move || {
        if let Err(e) = io::copy(&mut tcp_in, &mut unix_out) {
            eprintln!("CDP relay read: {e}");
        }
        if let Err(e) = unix_out.shutdown(Shutdown::Write) {
            eprintln!("CDP relay shutdown: {e}");
        }
    });
    io::copy(&mut unix, &mut tcp)?;
    tcp.shutdown(Shutdown::Write)
}
pub fn gate_bridge(port: u16, socket: PathBuf) -> Result<()> {
    loopback()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    thread::spawn(move || {
        for tcp in listener.incoming().map_while(Result::ok) {
            let socket = socket.clone();
            thread::spawn(move || {
                if let Err(e) = UnixStream::connect(socket).and_then(|unix| relay(tcp, unix)) {
                    eprintln!("CDP gate bridge: {e}");
                }
            });
        }
    });
    Ok(())
}
pub fn browser_child(
    dir: &Path,
    bin: &std::ffi::OsStr,
    args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<i32> {
    loopback()?;
    crate::driver::restrict_writes([dir.to_owned(), PathBuf::from("/dev/null")])?;
    let listener = UnixListener::bind(dir.join("cdp.sock"))?;
    let portfile = dir.join("data/DevToolsActivePort");
    thread::spawn(move || {
        for unix in listener.incoming().map_while(Result::ok) {
            let file = portfile.clone();
            thread::spawn(move || -> Result<()> {
                let raw = fs::read_to_string(file)?;
                let port = raw.lines().next().context("CDP port")?.parse::<u16>()?;
                Ok(relay(
                    TcpStream::connect((Ipv4Addr::LOCALHOST, port))?,
                    unix,
                )?)
            });
        }
    });
    // Running as UID 0 in a private user namespace. The namespace and Landlock
    // profile above apply to the browser and all descendants.
    Ok(Command::new(bin)
        .args(args)
        .arg("--no-sandbox")
        .status()?
        .code()
        .unwrap_or(1))
}
