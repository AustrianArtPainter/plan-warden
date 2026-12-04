//! The executable selects the workspace as its cwd before starting any threads.
//! Relative Unix addresses also work when the workspace exceeds sun_path.
#[cfg(unix)]
mod platform {
    use std::{fs, io, path::Path};
    pub use tokio::net::{UnixListener as Listener, UnixStream as Client};
    pub type Peer = Client;

    const SOCKET: &str = ".warden/wardend.sock";

    fn address(root: &Path) -> std::path::PathBuf {
        // sun_path is only 104 bytes on Darwin. The executable has already
        // entered root, so long absolute paths can use the very same inode.
        let path = root.join(SOCKET);
        if path.as_os_str().len() >= 104 && std::env::current_dir().is_ok_and(|cwd| cwd == root) {
            SOCKET.into()
        } else {
            path
        }
    }

    pub async fn connect(root: &Path) -> io::Result<Client> {
        Client::connect(address(root)).await
    }
    pub fn connect_sync(root: &Path) -> io::Result<std::os::unix::net::UnixStream> {
        use socket2::{Domain, SockAddr, Socket, Type};
        // A full listen backlog can block even a local connect. Preserve the
        // client startup deadline without installing a reactor on the hot path.
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.connect_timeout(
            &SockAddr::unix(address(root))?,
            std::time::Duration::from_secs(2),
        )?;
        Ok(socket.into())
    }
    pub fn absent(error: &io::Error) -> bool {
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        )
    }

    // Only called under the exclusive daemon lifetime lock.
    pub fn bind(root: &Path) -> io::Result<Listener> {
        let socket = address(root);
        use std::os::unix::fs::FileTypeExt;
        match fs::symlink_metadata(&socket) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&socket)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "wardend.sock is not a socket",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Listener::bind(socket)
    }

    pub async fn accept(listener: &mut Listener) -> io::Result<Peer> {
        listener.accept().await.map(|(peer, _)| peer)
    }
}

#[cfg(windows)]
mod platform {
    use std::{io, os::windows::ffi::OsStrExt, path::Path};
    pub use tokio::net::windows::named_pipe::NamedPipeClient as Client;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
    pub type Peer = NamedPipeServer;

    pub fn address(root: &Path) -> String {
        let mut hash = blake3::Hasher::new();
        for unit in root.as_os_str().encode_wide() {
            hash.update(&unit.to_le_bytes());
        }
        format!(r"\\.\pipe\warden-{}", hash.finalize().to_hex())
    }
    pub async fn connect(root: &Path) -> io::Result<Client> {
        let name = address(root);
        loop {
            match ClientOptions::new().open(&name) {
                Err(e) if e.raw_os_error() == Some(231) => {
                    // ERROR_PIPE_BUSY
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                result => return result,
            }
        }
    }
    pub fn absent(e: &io::Error) -> bool {
        e.kind() == io::ErrorKind::NotFound
    }

    pub struct Listener {
        name: String,
        next: Peer,
    }
    pub fn bind(root: &Path) -> io::Result<Listener> {
        let name = address(root);
        let next = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&name)?;
        Ok(Listener { name, next })
    }
    pub async fn accept(listener: &mut Listener) -> io::Result<Peer> {
        listener.next.connect().await?;
        let next = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&listener.name)?;
        Ok(std::mem::replace(&mut listener.next, next))
    }
}
pub use platform::*;
