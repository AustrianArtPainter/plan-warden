//! JavaScript and TypeScript evidence comes from syntax trees, including the
//! punctuation tokens. Whitespace and comments do not contribute to progress.
pub mod contracts;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::LazyLock,
};
use tree_sitter::{Node, Parser};

#[derive(Default)]
pub struct Analysis {
    pub exports: BTreeMap<String, String>,
    pub semantic: String,
}
pub trait SymbolAnalyzer {
    fn analyze(&self, path: &str, source: &[u8]) -> Result<Analysis>;
}
pub struct JsTs;
fn tokens(node: Node<'_>, src: &[u8], signature: bool, out: &mut Vec<String>) {
    if node.is_extra()
        || node.kind() == "comment"
        || (signature && node.kind() == "statement_block")
    {
        return;
    }
    if node.child_count() == 0 {
        out.push(String::from_utf8_lossy(&src[node.byte_range()]).into_owned());
    } else {
        for n in node.children(&mut node.walk()) {
            tokens(n, src, signature, out);
        }
    }
}
fn signature(node: Node<'_>, src: &[u8]) -> String {
    let mut out = Vec::new();
    tokens(node, src, true, &mut out);
    out.join(" ")
}
type Symbols = BTreeMap<String, String>;
fn text(node: Node<'_>, src: &[u8]) -> String {
    String::from_utf8_lossy(&src[node.byte_range()]).into_owned()
}
fn insert(out: &mut Symbols, name: String, sig: String) {
    // TypeScript overloads and merged declarations have multiple signatures.
    out.entry(name)
        .and_modify(|v| {
            v.push_str(" | ");
            v.push_str(&sig);
        })
        .or_insert(sig);
}
fn bound_names(node: Node<'_>, src: &[u8], out: &mut Vec<String>) {
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => out.push(text(node, src)),
        "pair_pattern" | "assignment_pattern" => {
            if let Some(n) = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("left"))
            {
                bound_names(n, src, out);
            }
        }
        "array_pattern" | "object_pattern" | "rest_pattern" => {
            for n in node.named_children(&mut node.walk()) {
                bound_names(n, src, out);
            }
        }
        _ => (),
    }
}
fn declaration(d: Node<'_>, src: &[u8], out: &mut Symbols) {
    if let Some(name) = d.child_by_field_name("name") {
        insert(out, text(name, src), signature(d, src));
    } else if d.kind() == "ambient_declaration" {
        for child in d.named_children(&mut d.walk()) {
            declaration(child, src, out);
        }
    } else {
        for v in d
            .named_children(&mut d.walk())
            .filter(|n| n.kind() == "variable_declarator")
        {
            if let Some(n) = v.child_by_field_name("name") {
                let mut names = Vec::new();
                bound_names(n, src, &mut names);
                let kind = d.child(0).map(|n| text(n, src)).unwrap_or_default();
                for name in names {
                    insert(out, name, format!("{kind} {}", signature(v, src)));
                }
            }
        }
    }
}
fn declarations(root: Node<'_>, src: &[u8]) -> Symbols {
    let mut bindings = Symbols::new();
    let mut exports = Symbols::new();
    for n in root.named_children(&mut root.walk()) {
        let d = n.child_by_field_name("declaration").unwrap_or(n);
        declaration(d, src, &mut bindings);
    }
    for n in root
        .named_children(&mut root.walk())
        .filter(|n| n.kind() == "export_statement")
    {
        if n.children(&mut n.walk()).any(|c| c.kind() == "default") {
            let mut sig = signature(n, src);
            if let Some(value) = n.child_by_field_name("value")
                && let Some(local) = bindings.get(&text(value, src))
            {
                sig.push(' ');
                sig.push_str(local);
            }
            insert(&mut exports, "default".into(), sig);
        } else if let Some(d) = n.child_by_field_name("declaration") {
            declaration(d, src, &mut exports);
        } else if let Some(clause) = n
            .named_children(&mut n.walk())
            .find(|c| c.kind() == "export_clause")
        {
            for spec in clause.named_children(&mut clause.walk()) {
                if let Some(local) = spec.child_by_field_name("name") {
                    let name = spec.child_by_field_name("alias").unwrap_or(local);
                    let source = n.child_by_field_name("source").map(|n| text(n, src));
                    let binding = source
                        .or_else(|| bindings.get(&text(local, src)).cloned())
                        .unwrap_or_default();
                    let kind = if n.children(&mut n.walk()).any(|c| c.kind() == "type") {
                        "type "
                    } else {
                        ""
                    };
                    insert(
                        &mut exports,
                        text(name, src),
                        format!("{kind}{} {binding}", signature(spec, src)),
                    );
                }
            }
        } else {
            let namespace = n
                .named_children(&mut n.walk())
                .find(|c| c.kind() == "namespace_export");
            let name = namespace
                .and_then(|c| c.named_child(0))
                .map(|c| text(c, src))
                .unwrap_or_else(|| {
                    format!(
                        "*{}",
                        n.child_by_field_name("source")
                            .map(|n| text(n, src))
                            .unwrap_or_default()
                    )
                });
            insert(&mut exports, name, signature(n, src));
        }
    }
    exports
}
impl SymbolAnalyzer for JsTs {
    fn analyze(&self, path: &str, src: &[u8]) -> Result<Analysis> {
        let ext = Path::new(path).extension().and_then(|s| s.to_str());
        let language = match ext {
            Some("js" | "jsx" | "cjs" | "mjs") => tree_sitter_javascript::LANGUAGE,
            Some("ts" | "cts" | "mts") => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
            Some("tsx") => tree_sitter_typescript::LANGUAGE_TSX,
            _ => {
                return Ok(Analysis {
                    semantic: blake3::hash(src).to_hex().to_string(),
                    ..Default::default()
                });
            }
        };
        let mut parser = Parser::new();
        parser.set_language(&language.into())?;
        let tree = parser.parse(src, None).context("parser stopped")?;
        let root = tree.root_node();
        let mut leaves = Vec::new();
        tokens(root, src, false, &mut leaves);
        let exports = declarations(root, src);
        let semantic = blake3::hash(&serde_json::to_vec(&leaves)?)
            .to_hex()
            .to_string();
        // Error recovery still produces a semantic fingerprint for broken builds.
        // An incomplete parse cannot authorize publication.
        ensure!(
            !root.has_error(),
            "invalid JS/TS syntax in {path} ({semantic})"
        );
        Ok(Analysis { exports, semantic })
    }
}
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct SymbolDiff {
    pub path: String,
    pub name: String,
    pub before: Option<String>,
    pub after: Option<String>,
}
#[derive(Default)]
pub struct Changes {
    pub symbols: Vec<SymbolDiff>,
    pub semantics: BTreeMap<String, (String, String)>,
}
impl Changes {
    pub fn add(&mut self, path: &str, before: Option<&[u8]>, after: Option<&[u8]>) -> Result<()> {
        let analyze = |s: Option<&[u8]>| {
            s.map(|b| JsTs.analyze(path, b))
                .transpose()
                .map(Option::unwrap_or_default)
        };
        let a = analyze(before)?;
        let b = analyze(after)?;
        if a.semantic != b.semantic {
            self.semantics.insert(path.into(), (a.semantic, b.semantic));
        }
        for name in a
            .exports
            .keys()
            .chain(b.exports.keys())
            .collect::<BTreeSet<_>>()
        {
            if a.exports.get(name) != b.exports.get(name) {
                self.symbols.push(SymbolDiff {
                    path: path.into(),
                    name: name.clone(),
                    before: a.exports.get(name).cloned(),
                    after: b.exports.get(name).cloned(),
                });
            }
        }
        Ok(())
    }
    pub fn fingerprint(&self, error: &str) -> Result<String> {
        static VOLATILE: LazyLock<Result<regex::Regex, regex::Error>> = LazyLock::new(|| {
            regex::Regex::new(
                r"(?m)(?:file://)?[^\s()]*[/\\]\.warden[/\\](?:runs|worktrees)[/\\][^\s()/\\]+[/\\]|:\d+:\d+\b|\b\d+(?:\.\d+)?\s*(?:ms|seconds)\b|\x1b\[[0-9;]*m",
            )
        });
        let normalized = VOLATILE
            .as_ref()
            .context("invalid fingerprint regex")?
            .replace_all(error, "");
        let mut h = blake3::Hasher::new();
        h.update(&serde_json::to_vec(&self.semantics)?);
        h.update(
            normalized
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .as_bytes(),
        );
        Ok(h.finalize().to_hex().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn typescript_alias_and_overloaded_exports_follow_declarations() -> Result<()> {
        let before=b"function impl(x: number): number; function impl(x: any) { return x; } export {impl as call}; export type T={v:string}; export class C{get(x:number){return x}}; export const a=1, b=2;";
        let after = String::from_utf8(before.to_vec())?
            .replace("impl(x: number)", "impl(x: string)")
            .replace("v:string", "v:number")
            .replace("get(x:number)", "get(x:boolean)")
            .replace("b=2", "b=3");
        let mut d = Changes::default();
        d.add("api.ts", Some(before), Some(after.as_bytes()))?;
        assert_eq!(
            d.symbols
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["C", "T", "b", "call"]
        );
        Ok(())
    }
}
