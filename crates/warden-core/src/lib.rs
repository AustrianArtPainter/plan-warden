//! Wire format and transport shared by all warden entry points.
pub mod plan;
pub mod transport;

use serde_json::{Value, json};
use std::{
    env, io,
    path::{Path, PathBuf},
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: usize = 1024 * 1024;

pub fn workspace_root() -> io::Result<PathBuf> {
    Ok(workspace_for(&env::current_dir()?).to_owned())
}
#[cfg(unix)]
pub fn hook_workspace(cwd: &Path) -> Option<&Path> {
    let root = workspace_for(cwd);
    root.join(".warden/wardend.sock").exists().then_some(root)
}
fn workspace_for(cwd: &Path) -> &Path {
    // Clients launched inside a managed worktree must reach its owning daemon.
    for dir in cwd.ancestors() {
        if let Some(parent) = dir.parent()
            && parent.ends_with(".warden/worktrees")
            && dir.join(".git").is_file()
            && let Some(root) = parent.parent().and_then(|p| p.parent())
            && root.join(".warden/warden.db").is_file()
        {
            return root;
        }
    }
    cwd.ancestors()
        .find(|p| p.join(".warden").is_dir() || p.join(".git").exists())
        .unwrap_or(cwd)
}

pub fn request(method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params})
}

pub fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

pub struct Request<'a> {
    pub id: Option<&'a Value>,
    pub method: &'a str,
    pub params: &'a Value,
}

impl<'a> Request<'a> {
    pub fn parse(value: &'a Value) -> Option<Self> {
        let id = value.get("id");
        if value.get("jsonrpc")?.as_str()? != "2.0"
            || id.is_some_and(|id| !(id.is_null() || id.is_number() || id.is_string()))
        {
            return None;
        }
        Some(Self {
            id,
            method: value.get("method")?.as_str()?,
            params: &value["params"],
        })
    }
}

/// Read exactly one newline-terminated record. Bound allocations even for a peer
/// that never sends a delimiter. EOF between records is a clean disconnect.
pub async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut frame = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPC frame",
                ))
            };
        }
        let newline = chunk.iter().position(|b| *b == b'\n');
        let n = newline.unwrap_or(chunk.len());
        if frame.len() + n > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame exceeds 1 MiB",
            ));
        }
        frame.extend_from_slice(&chunk[..n]);
        reader.consume(n + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some(frame));
        }
    }
}

pub fn encode_frame(mut bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame exceeds 1 MiB",
        ));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), bytes: Vec<u8>) -> io::Result<()> {
    writer.write_all(&encode_frame(bytes)?).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;
    #[tokio::test]
    async fn bounded_ndjson_handles_fragmentation_eof_and_limits() {
        let mut reader = BufReader::with_capacity(2, &b"one\ntwo\n"[..]);
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap(), b"one");
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap(), b"two");
        assert!(read_frame(&mut reader).await.unwrap().is_none());
        let mut partial = &b"partial"[..];
        assert_eq!(
            read_frame(&mut partial).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        let mut full = vec![b'a'; MAX_FRAME];
        full.push(b'\n');
        assert_eq!(
            read_frame(&mut full.as_slice())
                .await
                .unwrap()
                .unwrap()
                .len(),
            MAX_FRAME
        );
        full.insert(0, b'a');
        assert_eq!(
            read_frame(&mut full.as_slice()).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
