use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use std::{
    fs,
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use toml_edit::{Array, DocumentMut, Item, Table, value};
const BEGIN: &str = "<!-- plan-warden:begin -->";
const END: &str = "<!-- plan-warden:end -->";
const RULE: &str = "在 Git 工作区先调用 warden_plan_overview。若缺少蓝图，使用 warden_propose_plan 提交完整蓝图并等待人工审批。通过 warden_acquire_lease 领取租约，在返回的 worktree 中施工，再调用 warden_submit_verify 提交验真。收到 pending_human 时向用户展示审批链接并等待。";
const CREATED: &str = "# Created by Plan Warden install-host codex\n";
#[derive(Args)]
pub struct Host {
    #[arg(value_parser=["codex"])]
    host: String,
    #[arg(long)]
    codex_home: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    bin: Option<PathBuf>,
}
struct Edit {
    path: PathBuf,
    old: Option<String>,
    new: Option<String>,
}
impl Edit {
    fn prepare(
        path: PathBuf,
        edit: impl FnOnce(Option<&str>) -> Result<Option<String>>,
    ) -> Result<Self> {
        let old = match fs::symlink_metadata(&path) {
            Ok(m) => {
                ensure!(m.is_file(), "{} must be a regular file", path.display());
                Some(fs::read_to_string(&path)?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let new = edit(old.as_deref())?;
        Ok(Self { path, old, new })
    }
    fn backup(&self) -> Result<()> {
        if let Some(old) = &self.old {
            let name = self
                .path
                .file_name()
                .context("invalid file name")?
                .to_string_lossy();
            let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
            let mut f = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
            f.write_all(old.as_bytes())?;
            f.as_file().sync_all()?;
            f.persist_noclobber(
                self.path
                    .with_file_name(format!("{name}.warden-backup.{stamp}")),
            )?;
        }
        Ok(())
    }
    fn apply(&self) -> Result<()> {
        if let Some(text) = &self.new {
            let mut f = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
            if self.old.is_some() {
                f.as_file()
                    .set_permissions(fs::metadata(&self.path)?.permissions())?;
            }
            f.write_all(text.as_bytes())?;
            f.as_file().sync_all()?;
            f.persist(&self.path)?;
        } else {
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}
fn config(old: Option<&str>, bin: &str, install: bool) -> Result<Option<String>> {
    if !install && old.is_none() {
        return Ok(None);
    }
    let mut doc = old.unwrap_or("").parse::<DocumentMut>()?;
    if install {
        let servers = doc
            .entry("mcp_servers")
            .or_insert_with(|| {
                let mut t = Table::new();
                t.set_implicit(true);
                Item::Table(t)
            })
            .as_table_like_mut()
            .context("mcp_servers is not a table")?;
        let entry = servers
            .entry("plan_warden")
            .or_insert(Item::Table(Table::new()))
            .as_table_like_mut()
            .context("invalid plan_warden table")?;
        for key in [
            "url",
            "http_headers",
            "env_http_headers",
            "bearer_token_env_var",
            "cwd",
        ] {
            entry.remove(key);
        }
        if entry.get("command").and_then(Item::as_str) != Some(bin) {
            entry.insert("command", value(bin));
        }
        if !entry
            .get("args")
            .and_then(Item::as_array)
            .is_some_and(|v| v.len() == 1 && v.get(0).and_then(|v| v.as_str()) == Some("mcp"))
        {
            let mut args = Array::new();
            args.push("mcp");
            entry.insert("args", value(args));
        }
        if entry.get("enabled").and_then(Item::as_bool) == Some(false) {
            entry.insert("enabled", value(true));
        }
    } else if let Some(t) = doc.get_mut("mcp_servers") {
        if t.as_table_like_mut()
            .context("invalid mcp_servers")?
            .remove("plan_warden")
            .is_none()
        {
            return Ok(old.map(str::to_owned));
        }
    } else {
        return Ok(old.map(str::to_owned));
    }
    let mut text = doc.to_string();
    if let Some(original) = old {
        if original.contains("\r\n") && !original.replace("\r\n", "").contains('\n') {
            text = text.replace("\r\n", "\n").replace('\n', "\r\n");
        }
        if !original.ends_with('\n') && text.ends_with('\n') {
            text.pop();
        }
    }
    if install && old.is_none() {
        text.insert_str(0, CREATED);
    }
    if !install
        && old.is_some_and(|s| s.starts_with(CREATED))
        && (text.trim() == CREATED.trim() || text.trim().is_empty())
    {
        return Ok(None);
    }
    Ok(Some(text))
}
fn agents(old: Option<&str>, install: bool) -> Result<Option<String>> {
    let original = old.unwrap_or("");
    let mut text = original.to_owned();
    let block = format!("{BEGIN}\n{RULE}\n{END}\n");
    let bounds = (
        text.match_indices(BEGIN).collect::<Vec<_>>(),
        text.match_indices(END).collect::<Vec<_>>(),
    );
    match (bounds.0.as_slice(), bounds.1.as_slice()) {
        ([], []) if install => {
            if old.is_some() {
                text.push('\n');
            }
            text.push_str(&block);
        }
        ([], []) => return Ok(old.map(str::to_owned)),
        ([(start, _)], [(end, _)]) if start < end => {
            let end = end + END.len();
            let end = end + usize::from(text[end..].starts_with('\n'));
            if install {
                text.replace_range(*start..end, &block);
            } else {
                let start = if text[..*start].ends_with('\n') {
                    start - 1
                } else {
                    *start
                };
                if bounds.0[0].0 == 0 && end == text.len() {
                    return Ok(None);
                }
                text.replace_range(start..end, "");
            }
        }
        _ => bail!("ambiguous Plan Warden fence in AGENTS.md"),
    }
    Ok(Some(text))
}
// Insert only into an existing, recognized PostToolUse array. RawValue offsets
// preserve unrelated JSON whitespace, key order and number formatting.
fn hooks(old: &str, command: &str, install: bool) -> Result<(String, bool)> {
    use serde_json::{Value, value::RawValue};
    use std::collections::BTreeMap;
    let root: BTreeMap<&str, &RawValue> = serde_json::from_str(old)?;
    let Some(events) = root.get("hooks") else {
        return Ok((old.into(), false));
    };
    let events: BTreeMap<&str, &RawValue> = serde_json::from_str(events.get())?;
    let Some(raw) = events.get("PostToolUse") else {
        return Ok((old.into(), false));
    };
    let groups: Vec<&RawValue> = serde_json::from_str(raw.get())?;
    let mut existing = None;
    for (i, g) in groups.iter().enumerate() {
        let v: Value = serde_json::from_str(g.get())?;
        let Some(entries) = v["hooks"].as_array() else {
            return Ok((old.into(), false));
        };
        if entries.len() == 1
            && entries[0]["type"] == "command"
            && entries[0]["command"]
                .as_str()
                .is_some_and(|c| c.ends_with(" hook # plan-warden"))
        {
            ensure!(existing.is_none(), "duplicate Warden hooks");
            existing = Some(i);
        }
    }
    let group = serde_json::json!({"hooks":[{"type":"command","command":command}]}).to_string();
    let offset = |raw: &RawValue| raw.get().as_ptr() as usize - old.as_ptr() as usize;
    let mut text = old.to_owned();
    if let Some(i) = existing {
        let start = offset(groups[i]);
        let end = start + groups[i].get().len();
        if install {
            text.replace_range(start..end, &group);
        } else if i > 0 {
            text.replace_range(offset(groups[i - 1]) + groups[i - 1].get().len()..end, "");
        } else if groups.len() > 1 {
            text.replace_range(start..offset(groups[1]), "");
        } else {
            text.replace_range(start..end, "");
        }
    } else if install {
        let index = groups
            .last()
            .map(|v| offset(v) + v.get().len())
            .unwrap_or(offset(raw) + 1);
        text.insert_str(
            index,
            &format!("{}{group}", if groups.is_empty() { "" } else { "," }),
        );
    }
    Ok((text, true))
}
pub fn run(h: Host, install: bool) -> Result<()> {
    let dir = h
        .codex_home
        .or_else(|| std::env::var_os("CODEX_HOME").map(Into::into))
        .or_else(|| std::env::home_dir().map(|d| d.join(".codex")))
        .context("missing Codex home")?;
    let bin = std::path::absolute(h.bin.unwrap_or(std::env::current_exe()?))?;
    let bin = bin.to_str().context("Codex requires UTF-8 command path")?;
    let command = format!("'{}' hook # plan-warden", bin.replace('\'', "'\"'\"'"));
    if !h.dry_run && install {
        fs::create_dir_all(&dir)?;
    }
    // Serialize installers without introducing another persistent host file.
    #[cfg(unix)]
    let _lock = if dir.exists() && !h.dry_run {
        let f = fs::File::open(&dir)?;
        f.lock()?;
        Some(f)
    } else {
        None
    };
    let mut edits = vec![
        Edit::prepare(dir.join("config.toml"), |s| config(s, bin, install))?,
        Edit::prepare(dir.join("AGENTS.md"), |s| agents(s, install))?,
    ];
    let mut recognized = false;
    edits.push(Edit::prepare(dir.join("hooks.json"), |old| match old {
        Some(s) => {
            let (text, ok) = match hooks(s, &command, install) {
                Ok(result) => result,
                Err(e) => {
                    eprintln!("保留原有 hooks.json：{e}");
                    (s.to_owned(), false)
                }
            };
            recognized = ok;
            Ok(Some(text))
        }
        None => Ok(None),
    })?);
    if !recognized {
        println!(
            "已跳过 Hooks 写入。PostToolUse 参考片段 {}",
            serde_json::json!({"hooks":[{"type":"command","command":command}]})
        );
    }
    edits.retain(|e| e.old != e.new);
    for edit in &edits {
        println!(
            "{} {}",
            if h.dry_run { "预览" } else { "更新" },
            edit.path.display()
        );
    }
    if !h.dry_run {
        for e in &edits {
            e.backup()?;
        }
        for e in &edits {
            e.apply()?;
        }
    }
    Ok(())
}
