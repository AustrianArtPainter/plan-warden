//! User-level paths shared by the hub and the approval ceremonies.
use anyhow::{Context, Result, ensure};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

pub fn directory() -> Result<PathBuf> {
    let dir = if let Some(path) = env::var_os("WARDEN_CONFIG_DIR") {
        PathBuf::from(path)
    } else {
        std::env::home_dir()
            .context("missing home directory")?
            .join(".config/warden")
    };
    ensure!(dir.is_absolute(), "WARDEN_CONFIG_DIR must be absolute");
    Ok(dir)
}
pub fn private_directory() -> Result<PathBuf> {
    let dir = directory()?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&dir)?;
    ensure!(
        fs::symlink_metadata(&dir)?.is_dir(),
        "expected private config directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}
pub fn repo_id(root: &Path) -> String {
    blake3::hash(root.as_os_str().as_encoded_bytes())
        .to_hex()
        .to_string()
}
pub fn port() -> Result<u16> {
    Ok(env::var("WARDEN_HUB_PORT")
        .unwrap_or_else(|_| "3456".into())
        .parse()?)
}
pub fn origin(port: u16) -> String {
    if port == 80 {
        "http://localhost".into()
    } else {
        format!("http://localhost:{port}")
    }
}
pub fn hub_origin() -> Result<String> {
    let db = directory()?.join("registry.sqlite");
    if db.is_file() {
        let conn =
            rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let port = conn.query_row("SELECT port FROM hub", [], |r| r.get(0))?;
        return Ok(origin(port));
    }
    Ok(origin(port()?))
}
pub fn approval_link(root: &Path, id: &str) -> Result<String> {
    Ok(format!(
        "{}/?repo={}&proposal={id}",
        hub_origin()?,
        repo_id(root)
    ))
}
pub fn notify(root: &Path, id: &str) {
    #[cfg(target_os = "macos")]
    if env::var_os("WARDEN_DISABLE_NOTIFICATIONS").as_deref() != Some(std::ffi::OsStr::new("1"))
        && let Ok(url) = approval_link(root, id)
    {
        let project = root
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        std::thread::spawn(move || {
            use std::process::{Command, Stdio};
            let mut command = Command::new("/usr/bin/osascript");
            command
                .args([
                    "-l",
                    "JavaScript",
                    "-e",
                    include_str!("notification.js"),
                    "--",
                    &project,
                    &url,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            if let Err(e) = command.status() {
                eprintln!("approval notification: {e}");
            }
        });
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (root, id);
}
