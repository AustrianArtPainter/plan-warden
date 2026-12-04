//! Dependencies and artifact edges share one acyclic graph. The declarations bind
//! the worktree scope, snapshot outputs and the regression gates in the ledger.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Plan {
    pub version: u32,
    pub targets: Vec<Target>,
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    pub scope: Scope,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub require_human: bool,
    pub gates: Vec<Gate>,
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Scope {
    pub write: Vec<String>,
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Gate {
    pub id: String,
    pub cmd: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub inputs_from: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub deterministic: bool,
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

pub fn safe_path(path: &str) -> Result<()> {
    ensure!(
        !path.contains(['\\', ':', '\0']) && !path.starts_with('/'),
        "invalid repository path {path:?}"
    );
    for part in path.split('/') {
        let lower = part.to_ascii_lowercase();
        ensure!(
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && !matches!(lower.as_str(), "." | ".." | ".git" | "node_modules"),
            "invalid repository path {path:?}"
        );
    }
    Ok(())
}
pub fn contains_path(parent: &str, path: &str) -> bool {
    parent == path
        || path
            .strip_prefix(parent)
            .is_some_and(|tail| tail.starts_with('/'))
}
pub fn overlaps(a: &[String], b: &[String]) -> bool {
    a.iter().any(|x| {
        b.iter().any(|y| {
            let (x, y) = (x.to_lowercase(), y.to_lowercase());
            contains_path(&x, &y) || contains_path(&y, &x)
        })
    })
}
impl Plan {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 2, "unsupported plan version");
        let ids: BTreeSet<_> = self.targets.iter().map(|t| &t.id).collect();
        ensure!(ids.len() == self.targets.len(), "duplicate target id");
        for t in &self.targets {
            ensure!(
                !t.id.is_empty() && !t.gates.is_empty(),
                "target must have an id and gates"
            );
            ensure!(
                t.depends_on
                    .iter()
                    .all(|id| ids.contains(id) && id != &t.id),
                "invalid target dependency"
            );
            for p in &t.scope.write {
                safe_path(p)?;
                ensure!(
                    !contains_path(".warden", &p.to_ascii_lowercase()),
                    "reserved control path {p}"
                );
            }
            for g in &t.gates {
                ensure!(
                    !g.id.is_empty() && !g.cmd.trim().is_empty(),
                    "empty gate id or command"
                );
                for p in &g.outputs {
                    safe_path(p)?;
                    ensure!(
                        t.scope.write.iter().any(|s| contains_path(s, p)),
                        "output outside scope: {p}"
                    );
                }
            }
            gate_order(&t.gates)?;
        }
        let mut visited = BTreeSet::new();
        loop {
            let n = visited.len();
            for t in &self.targets {
                if t.depends_on.iter().all(|d| visited.contains(d)) {
                    visited.insert(t.id.clone());
                }
            }
            if visited.len() == n {
                break;
            }
        }
        ensure!(visited.len() == ids.len(), "cyclic target dependencies");
        Ok(())
    }
}
pub fn gate_order(gates: &[Gate]) -> Result<Vec<&Gate>> {
    let mut done = BTreeSet::new();
    let mut ordered = Vec::new();
    while ordered.len() < gates.len() {
        let next = gates.iter().find(|g| {
            !done.contains(&g.id)
                && g.depends_on
                    .iter()
                    .chain(&g.inputs_from)
                    .all(|d| done.contains(d))
        });
        let g =
            next.ok_or_else(|| anyhow::anyhow!("duplicate, cyclic or missing gate dependency"))?;
        ordered.push(g);
        done.insert(&g.id);
    }
    Ok(ordered)
}
