use crate::git;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, Permissions},
    io,
    path::{Path, PathBuf},
};
use warden_core::plan::{contains_path, safe_path};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Leaf {
    pub hash: String,
    pub executable: bool,
}
pub type Manifest = BTreeMap<String, Leaf>;
pub fn object_path(objects: &Path, hash: &str) -> Result<PathBuf> {
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid CAS digest"
    );
    ensure!(
        fs::symlink_metadata(objects)?.is_dir(),
        "CAS must be a directory"
    );
    Ok(objects.join(hash))
}
pub fn read_object(objects: &Path, hash: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut file = open_regular(&object_path(objects, hash)?)?;
    ensure!(file.metadata()?.is_file(), "invalid CAS object");
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    ensure!(
        blake3::hash(&bytes).to_hex().as_str() == hash,
        "CAS digest mismatch"
    );
    Ok(bytes)
}
pub fn digest(path: &Path) -> Result<String> {
    digest_file(File::open(path)?)
}
pub fn valid_object(path: &Path, expected: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_symlink() => Ok(false),
        Ok(m) => {
            ensure!(m.is_file(), "special file in CAS: {}", path.display());
            Ok(digest_object(path)? == expected)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn digest_object(path: &Path) -> Result<String> {
    let file = open_regular(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "expected regular file: {}",
        path.display()
    );
    digest_file(file)
}
fn digest_file(mut file: File) -> Result<String> {
    let mut h = blake3::Hasher::new();
    io::copy(&mut file, &mut h)?;
    Ok(h.finalize().to_hex().to_string())
}
pub fn merkle(tree: &Manifest) -> String {
    // Each framed leaf binds the full repository path, mode and content digest.
    // The directory trie is folded bottom-up, distinguishing files and dirs.
    #[derive(Default)]
    struct Dir<'a> {
        files: BTreeMap<&'a str, &'a Leaf>,
        dirs: BTreeMap<&'a str, Dir<'a>>,
    }
    fn hash(d: &Dir<'_>) -> blake3::Hash {
        let mut h = blake3::Hasher::new_derive_key("warden directory v2");
        for (k, v) in &d.dirs {
            h.update(b"D")
                .update(&(k.len() as u64).to_le_bytes())
                .update(k.as_bytes())
                .update(hash(v).as_bytes());
        }
        for (k, v) in &d.files {
            h.update(b"F")
                .update(&(k.len() as u64).to_le_bytes())
                .update(k.as_bytes())
                .update(&[v.executable as u8])
                .update(v.hash.as_bytes());
        }
        h.finalize()
    }
    let mut root = Dir::default();
    for (p, v) in tree {
        let mut d = &mut root;
        let mut parts = p.split('/').peekable();
        while let Some(k) = parts.next() {
            if parts.peek().is_none() {
                d.files.insert(k, v);
                break;
            }
            d = d.dirs.entry(k).or_default();
        }
    }
    hash(&root).to_hex().to_string()
}
pub fn changed(a: &Manifest, b: &Manifest) -> BTreeSet<String> {
    a.keys()
        .chain(b.keys())
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect()
}
pub fn allowed_source(p: &str) -> bool {
    !p.split('/')
        .any(|s| s.eq_ignore_ascii_case("node_modules") || s.eq_ignore_ascii_case(".git"))
        && ![
            ".warden/worktrees",
            ".warden/bases",
            ".warden/runs",
            ".warden/cas",
            ".warden/warden.db",
            ".warden/warden.db-wal",
            ".warden/warden.db-shm",
            ".warden/wardend.sock",
            ".warden/wardend.lock",
        ]
        .iter()
        .any(|r| contains_path(r, &p.to_lowercase()))
}
pub fn regular(root: &Path, rel: &str) -> Result<Option<PathBuf>> {
    safe_path(rel)?;
    let mut p = root.to_path_buf();
    for part in rel.split('/') {
        p.push(part);
        match fs::symlink_metadata(&p) {
            Ok(m) => ensure!(
                !m.file_type().is_symlink(),
                "symlink in evidence path: {rel}"
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(p.is_file(), "not a regular evidence file: {rel}");
    Ok(Some(p))
}
pub fn is_executable(path: &Path) -> Result<bool> {
    Ok(executable(&path.metadata()?.permissions()))
}
fn executable(_perm: &Permissions) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        _perm.mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}
pub fn permissions(p: &Path, write: bool, _exec: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = 0o444 | if write { 0o200 } else { 0 } | if _exec { 0o111 } else { 0 };
        fs::set_permissions(p, Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let mut perm = fs::metadata(p)?.permissions();
        perm.set_readonly(!write);
        fs::set_permissions(p, perm)?;
    }
    Ok(())
}
pub fn copy_file(src: &Path, dst: &Path, write: bool) -> Result<Leaf> {
    clone_open(open_regular(src)?, dst, write)
}
fn open_regular(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    Ok(options.open(path)?)
}
fn clone_open(mut source: File, dst: &Path, write: bool) -> Result<Leaf> {
    let meta = source.metadata()?;
    ensure!(
        meta.is_file(),
        "expected regular file for {}",
        dst.display()
    );
    fs::create_dir_all(dst.parent().context("missing parent")?)?;
    if reflink_copy::reflink_file_to_path(&source, dst).is_err() {
        let mut dest = File::create_new(dst)?;
        io::copy(&mut source, &mut dest)?;
    }
    let exec = executable(&meta.permissions());
    permissions(dst, write, exec)?;
    Ok(Leaf {
        hash: digest(dst)?,
        executable: exec,
    })
}
#[derive(PartialEq, Eq)]
struct Stamp {
    size: u64,
    modified: std::time::SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}
fn stamp(meta: &fs::Metadata) -> Result<Stamp> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    Ok(Stamp {
        size: meta.len(),
        modified: meta.modified()?,
        #[cfg(unix)]
        identity: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
    })
}
fn inventory(work: &Path, outputs: &[String]) -> Result<BTreeMap<String, Stamp>> {
    let files = git::bytes(
        work,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            ".",
            ":(exclude,icase,glob)**/node_modules/**",
            ":(exclude).warden/worktrees",
            ":(exclude).warden/runs",
            ":(exclude).warden/cas",
            ":(exclude).warden/bases",
        ],
    )?;
    let mut names: BTreeSet<String> = files
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8(s.to_vec()))
        .collect::<Result<_, _>>()?;
    names.extend(outputs.iter().cloned());
    let mut files = BTreeMap::new();
    for p in names.into_iter().filter(|p| allowed_source(p)) {
        if let Some(src) = regular(work, &p)? {
            files.insert(p, stamp(&fs::metadata(src)?)?);
        }
    }
    Ok(files)
}
pub fn freeze(work: &Path, dest: &Path, outputs: &[String]) -> Result<Manifest> {
    fs::create_dir_all(dest)?;
    let inventory_before = inventory(work, outputs)?;
    let mut tree = Manifest::new();
    for (p, expected) in &inventory_before {
        let source = open_regular(&work.join(p))?;
        ensure!(
            stamp(&source.metadata()?)? == *expected,
            "worktree changed while freezing {p}; resubmit"
        );
        tree.insert(p.clone(), clone_open(source, &dest.join(p), false)?);
    }
    ensure!(
        inventory_before == inventory(work, outputs)?,
        "worktree changed while freezing; resubmit"
    );
    Ok(tree)
}
pub fn materialize<'a>(
    src: &Path,
    dest: &Path,
    tree: impl IntoIterator<Item = (&'a String, &'a Leaf)>,
    scope: &[String],
) -> Result<()> {
    for (p, leaf) in tree {
        let copy = copy_file(
            &src.join(p),
            &dest.join(p),
            scope.iter().any(|s| contains_path(s, p)),
        )?;
        ensure!(copy == *leaf, "sealed evidence changed: {p}");
    }
    Ok(())
}
pub fn inspect(root: &Path) -> Result<Manifest> {
    fn visit(root: &Path, dir: &Path, tree: &mut Manifest) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let e = entry?;
            let p = e.path();
            let name = p
                .strip_prefix(root)?
                .to_str()
                .context("non-UTF8 path")?
                .replace(std::path::MAIN_SEPARATOR, "/");
            if e.file_type()?.is_dir() {
                visit(root, &p, tree)?;
            } else {
                ensure!(e.file_type()?.is_file(), "unexpected special file: {name}");
                tree.insert(
                    name,
                    Leaf {
                        hash: digest(&p)?,
                        executable: executable(&e.metadata()?.permissions()),
                    },
                );
            }
        }
        Ok(())
    }
    let mut tree = Manifest::new();
    visit(root, root, &mut tree)?;
    Ok(tree)
}

/// Freeze directory entries as well as file contents. Restore directory access
/// before TempDir unlinks its private tree (including on early returns).
pub struct DirectorySeal(Vec<PathBuf>);
impl DirectorySeal {
    pub fn new(path: &Path) -> Result<Self> {
        fn visit(dir: &Path, seal: &mut DirectorySeal) -> Result<()> {
            for entry in fs::read_dir(dir)? {
                let e = entry?;
                if e.file_type()?.is_dir() {
                    visit(&e.path(), seal)?;
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, Permissions::from_mode(0o500))?;
                seal.0.push(dir.to_path_buf());
            }
            Ok(())
        }
        let mut seal = Self(Vec::new());
        visit(path, &mut seal)?;
        Ok(seal)
    }
}
impl Drop for DirectorySeal {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in self.0.iter().rev() {
                if let Err(e) = fs::set_permissions(dir, Permissions::from_mode(0o700)) {
                    eprintln!("unseal {}: {e}", dir.display());
                }
            }
        }
    }
}
