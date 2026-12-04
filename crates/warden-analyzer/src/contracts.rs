use crate::{JsTs, SymbolAnalyzer, SymbolDiff};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use warden_core::plan::{Gate, Target, contains_path};

#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Regression {
    Command(String),
    Gate(Gate),
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Contract {
    pub id: String,
    pub source_target: String,
    pub protected_files: Vec<String>,
    pub protected_symbols: Vec<String>,
    pub regression_gates: Vec<Regression>,
    pub version: u64,
    pub active: bool,
}
pub type Ledger = BTreeMap<String, Contract>;
pub fn decode(bytes: Option<&[u8]>) -> Result<Ledger> {
    let mut ledger = Ledger::new();
    if let Some(b) = bytes {
        for c in serde_json::from_slice::<Vec<Contract>>(b)? {
            for path in &c.protected_files {
                warden_core::plan::safe_path(path)?;
            }
            for r in &c.regression_gates {
                if let Regression::Gate(g) = r {
                    for output in &g.outputs {
                        warden_core::plan::safe_path(output)?;
                        ensure!(
                            !contains_path(".warden", &output.to_lowercase()),
                            "reserved regression output"
                        );
                    }
                }
            }
            ensure!(
                !c.id.is_empty() && ledger.insert(c.id.clone(), c).is_none(),
                "invalid or duplicate contract id"
            );
        }
    }
    Ok(ledger)
}
pub fn encode(ledger: &Ledger) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(&ledger.values().collect::<Vec<_>>())?;
    bytes.push(b'\n');
    Ok(bytes)
}
pub fn impacts(ledger: &Ledger, paths: &BTreeSet<String>, symbols: &[SymbolDiff]) -> Vec<String> {
    ledger
        .values()
        .filter(|c| {
            c.active
                && (paths
                    .iter()
                    .any(|p| c.protected_files.iter().any(|f| contains_path(f, p)))
                    || symbols.iter().any(|d| {
                        c.protected_symbols.iter().any(|s| {
                            let qualified = format!("{}#{}", d.path, d.name);
                            s == &d.name
                                || s == &qualified
                                || s.split_once(" = ").is_some_and(|(q, _)| q == qualified)
                                || d.before.as_ref() == Some(s)
                                || d.after.as_ref() == Some(s)
                        })
                    }))
        })
        .map(|c| c.id.clone())
        .collect()
}
fn signatures(root: &Path, paths: &BTreeSet<String>, scope: &[String]) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for p in paths
        .iter()
        .filter(|p| scope.iter().any(|s| contains_path(s, p)))
    {
        for (name, sig) in JsTs.analyze(p, &fs::read(root.join(p))?)?.exports {
            result.push(format!("{p}#{name} = {sig}"));
        }
    }
    Ok(result)
}
pub fn update(
    ledger: &mut Ledger,
    target: &Target,
    impacted: &[String],
    root: &Path,
    files: &BTreeSet<String>,
    symbols: &[SymbolDiff],
) -> Result<()> {
    for id in impacted {
        let c = ledger
            .get_mut(id)
            .with_context(|| format!("unknown impacted contract {id}"))?;
        c.version = c
            .version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("contract version overflow"))?;
        for d in symbols {
            if let Some(old) = &d.before {
                for s in &mut c.protected_symbols {
                    let q = format!("{}#{}", d.path, d.name);
                    if s == old || s == &format!("{q} = {old}") {
                        *s = d
                            .after
                            .as_ref()
                            .map_or_else(|| q.clone(), |new| format!("{q} = {new}"));
                    }
                }
            }
        }
        for s in signatures(root, files, &c.protected_files)? {
            if !c.protected_symbols.contains(&s) {
                c.protected_symbols.push(s);
            }
        }
        c.protected_symbols.sort();
    }
    if !ledger.values().any(|c| c.source_target == target.id) {
        ensure!(!ledger.contains_key(&target.id), "contract id collision");
        ledger.insert(
            target.id.clone(),
            Contract {
                id: target.id.clone(),
                source_target: target.id.clone(),
                protected_files: target.scope.write.clone(),
                protected_symbols: signatures(root, files, &target.scope.write)?,
                regression_gates: target.gates.iter().cloned().map(Regression::Gate).collect(),
                version: 1,
                active: true,
            },
        );
    }
    Ok(())
}
