//! Git operations use explicit working directories and disable repository hooks.
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub fn command(root: &Path) -> Command {
    let mut c = Command::new("git");
    c.current_dir(root).args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "user.name=Plan Warden",
        "-c",
        "user.email=warden@localhost",
    ]);
    for name in [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
    ] {
        c.env_remove(name);
    }
    c
}
pub fn bytes(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let o = command(root).args(args).output()?;
    ensure!(
        o.status.success(),
        "git {}: {}",
        args[0],
        String::from_utf8_lossy(&o.stderr).trim()
    );
    Ok(o.stdout)
}
pub fn run(root: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(bytes(root, args)?)?.trim_end().to_owned())
}
pub fn feed(cmd: &mut Command, data: &[u8]) -> Result<Vec<u8>> {
    let mut p = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = p
        .stdin
        .take()
        .context("missing child stdin")?
        .write_all(data);
    let o = p.wait_with_output()?;
    ensure!(
        o.status.success(),
        "{}",
        String::from_utf8_lossy(&o.stderr).trim()
    );
    result?;
    Ok(o.stdout)
}
pub struct Worktree {
    pub path: PathBuf,
    root: PathBuf,
}
impl Worktree {
    pub fn add(root: &Path, path: PathBuf, commit: &str) -> Result<Self> {
        fs::create_dir_all(path.parent().context("worktree parent")?)?;
        run(
            root,
            &[
                "worktree",
                "add",
                "--detach",
                path.to_str().context("non-UTF8 worktree")?,
                commit,
            ],
        )?;
        Ok(Self {
            path,
            root: root.into(),
        })
    }
    pub fn keep(self) {
        // Registration outlives this scope and belongs to the durable lease.
        let mut owned = self;
        owned.root.clear();
    }
}
impl Drop for Worktree {
    fn drop(&mut self) {
        if !self.root.as_os_str().is_empty() {
            match command(&self.root)
                .args(["worktree", "remove", "--force"])
                .arg(&self.path)
                .output()
            {
                Ok(out) if !out.status.success() => eprintln!(
                    "remove {}: {}",
                    self.path.display(),
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(e) => eprintln!("remove {}: {e}", self.path.display()),
                Ok(_) => (),
            }
        }
    }
}
