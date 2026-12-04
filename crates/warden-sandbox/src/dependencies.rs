//! Installed packages live outside the source Merkle tree. Freeze the directory
//! with one APFS clone, or bind the installed tree read-only and check its entry
//! identities before accepting a result. Only observed files are content-hashed.
use crate::snapshot::DirectorySeal;
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

#[derive(PartialEq, Eq)]
struct Stamp {
    modified: SystemTime,
    size: u64,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}
type Entries = BTreeMap<PathBuf, Stamp>;
pub struct Packages {
    path: PathBuf,
    _seal: Option<DirectorySeal>,
    baseline: Option<Entries>,
    #[cfg(windows)]
    _handles: Vec<fs::File>,
    pub mode: &'static str,
    pub topology: String,
}
impl Packages {
    pub fn capture(repo: &Path, _private: &Path) -> Result<Option<Self>> {
        let src = repo.join("node_modules");
        if !src.try_exists()? {
            return Ok(None);
        }
        let src = src.canonicalize()?;
        let mut volume = Self {
            path: src,
            _seal: None,
            baseline: None,
            #[cfg(windows)]
            _handles: Vec::new(),
            mode: "guarded_readonly_binding",
            topology: String::new(),
        };
        #[cfg(target_os = "macos")]
        {
            let dst = _private.join("packages");
            if reflink_copy::reflink(&volume.path, &dst).is_ok() {
                volume.path = dst;
                volume.mode = "apfs_directory_clone";
            }
        }
        let (entries, layout) = volume.inventory(true)?;
        volume.topology = layout;
        if volume.mode == "apfs_directory_clone" {
            volume._seal = Some(DirectorySeal::new(&volume.path)?);
        } else {
            #[cfg(windows)]
            for entry in entries.keys() {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ,
                };
                // Refuse writers and deleters at CreateFile time. Keep every
                // handle through verification, including for the directory root.
                volume._handles.push(
                    fs::OpenOptions::new()
                        .read(true)
                        .share_mode(FILE_SHARE_READ)
                        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                        .open(volume.path.join(entry))?,
                );
            }
            #[cfg(unix)]
            if read_only_volume(&volume.path)? {
                volume.mode = "readonly_volume";
            }
            volume.baseline = Some(entries);
            volume.validate()?;
        }
        Ok(Some(volume))
    }
    fn inventory(&self, capture: bool) -> Result<(Entries, String)> {
        let mut entries = Entries::new();
        let mut layout = BTreeMap::new();
        let mut pending = vec![PathBuf::new()];
        while let Some(rel) = pending.pop() {
            let path = self.path.join(&rel);
            let meta = fs::symlink_metadata(&path)?;
            let ty = meta.file_type();
            let kind = if ty.is_symlink() {
                ensure!(
                    path.canonicalize()?.starts_with(&self.path),
                    "package link escapes fixed dependencies: {}",
                    rel.display()
                );
                format!("link:{}", fs::read_link(&path)?.display())
            } else if ty.is_dir() {
                for child in fs::read_dir(&path)? {
                    pending.push(rel.join(child?.file_name()));
                }
                "dir".into()
            } else {
                ensure!(ty.is_file(), "special package file: {}", rel.display());
                if capture && self.mode == "apfs_directory_clone" {
                    crate::snapshot::permissions(
                        &path,
                        false,
                        crate::snapshot::is_executable(&path)?,
                    )?;
                }
                "file".into()
            };
            if self.mode != "apfs_directory_clone" {
                #[cfg(unix)]
                use std::os::unix::fs::MetadataExt;
                entries.insert(
                    rel.clone(),
                    Stamp {
                        size: meta.len(),
                        modified: meta.modified()?,
                        #[cfg(unix)]
                        inode: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
                    },
                );
            }
            layout.insert(rel, kind);
        }
        Ok((
            entries,
            blake3::hash(&serde_json::to_vec(&layout)?)
                .to_hex()
                .to_string(),
        ))
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(before) = &self.baseline {
            let (current, layout) = self.inventory(false)?;
            ensure!(
                *before == current && self.topology == layout,
                "installed dependencies changed during verification; resubmit"
            );
        }
        Ok(())
    }
    pub fn check_driver(&self, level: &str) -> Result<()> {
        ensure!(
            cfg!(windows)
                || self.mode != "guarded_readonly_binding"
                || level != "worktree_diff_only",
            "host cannot enforce read-only node_modules; a read-only dependency volume is required for this sandbox fallback"
        );
        Ok(())
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}
#[cfg(unix)]
fn read_only_volume(path: &Path) -> Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::uninit();
    if unsafe { libc::statvfs(name.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { info.assume_init() }.f_flag & libc::ST_RDONLY != 0)
}
pub fn bind(packages: &Path, root: &Path) -> Result<()> {
    let path = root.join("node_modules");
    #[cfg(unix)]
    std::os::unix::fs::symlink(packages, path).context("bind read-only package volume")?;
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(packages, path).context("bind read-only package volume")?;
    Ok(())
}
