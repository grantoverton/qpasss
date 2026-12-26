//! Language-agnostic measurements, plus the Rust plugin's file scans and Cargo artifacts.
//! A native the config names and this file does not know becomes `unmeasured`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::config::scope_dirs;
use crate::router::glob_match;
use crate::scope::{file_count, source_bytes};
use crate::util::{io_err, is_nested_work_tree, Result};

/// Extra allow/ignore rules passed into native security scanners.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScanOpts<'a> {
    pub ignore: &'a [String],
    pub unsafe_allow: &'a [String],
    pub secret_ignore: &'a [String],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Site {
    pub path: String,
    pub line: u32,
    pub kind: String,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct NativeOut {
    pub value: Option<f64>,
    pub spread: f64,
    pub why: Option<String>,
    pub sites: Vec<Site>,
}

/// Natives a metric may name.
pub const NATIVES: &[&str] = &[
    "source_bytes",
    "file_count",
    "panic_count",
    "todo",
    "secret_hits",
    "unsafe_count",
    "gate_bypass_hits",
    "xss_sink_hits",
    "hygiene_hits",
    "prod_test_dep_hits",
    "dead_code_allow_hits",
    "monolith_files",
    "lockfile_duplicate_crates",
    "crate_edges",
    "crate_fan_in_max",
    "crate_fan_out_max",
    "crate_cycle_members",
    "module_edges",
    "module_cycle_members",
];

/// Natives that were removed because their number could not be trusted, and
/// what to use instead. A config that names one is refused, not silently empty.
pub const REMOVED: &[(&str, &str)] = &[
    (
        "binary_bytes",
        "it summed whatever debug and release files sat in target/, stale ones included; \
         use parse = \"artifact_bytes\" on a `cargo build --message-format json-render-diagnostics` command",
    ),
    (
        "criterion",
        "it averaged every benchmark on disk, so adding one moved the number, and the estimates could be \
         from any earlier run; run the benchmark as a command metric and parse its output",
    ),
    (
        "cargo_timings",
        "it read JSON that stable cargo never writes, and on nightly any earlier build's file; \
         time the build with a command metric and parse = \"wall\" (see `touch`)",
    ),
];

/// Scans a `[[checks]]` entry may name; each site becomes a finding.
pub const SCANS: &[&str] = &[
    "panic_count",
    "todo",
    "secret_hits",
    "unsafe_count",
    "gate_bypass_hits",
    "xss_sink_hits",
    "hygiene_hits",
    "prod_test_dep_hits",
    "dead_code_allow_hits",
];

pub fn measure(root: &Path, native: &str, scope: &str, ignore: &[String]) -> Result<NativeOut> {
    measure_with_opts(
        root,
        native,
        scope,
        &ScanOpts {
            ignore,
            unsafe_allow: &[],
            secret_ignore: &[],
        },
    )
}

pub fn measure_with_opts(
    root: &Path,
    native: &str,
    scope: &str,
    opts: &ScanOpts<'_>,
) -> Result<NativeOut> {
    let ignore = opts.ignore;
    let dirs = scope_dirs(scope);
    // A scope path that is gone (a renamed or deleted crate) would otherwise
    // read as a scope that shrank to nothing: a size or panic "improvement".
    let gone: Vec<&str> = dirs
        .iter()
        .map(|dir| dir.trim().trim_start_matches("./"))
        .filter(|dir| !dir.is_empty() && *dir != "." && !root.join(dir).exists())
        .collect();
    if !gone.is_empty() {
        return Ok(unmeasured(format!(
            "scope path missing: {}",
            gone.join(", ")
        )));
    }
    match native {
        "source_bytes" => Ok(value(source_bytes(root, &dirs, ignore)? as f64)),
        "file_count" => Ok(value(file_count(root, &dirs, ignore)? as f64)),
        "panic_count" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::Panic)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "todo" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::Todo)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "secret_hits" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::Secret)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "unsafe_count" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::Unsafe)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "gate_bypass_hits" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::GateBypass)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "xss_sink_hits" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::XssSink)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "hygiene_hits" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::Hygiene)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "prod_test_dep_hits" => {
            let sites = scan_prod_test_deps(root, &dirs, ignore)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "dead_code_allow_hits" => {
            let sites = scan_files(root, &dirs, opts, ScanKind::DeadCodeAllow)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "monolith_files" => {
            let sites = scan_monolith_files(root, &dirs, ignore)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "lockfile_duplicate_crates" => {
            let sites = scan_lockfile_duplicate_crates(root, &dirs, ignore)?;
            Ok(NativeOut {
                value: Some(sites.len() as f64),
                spread: 0.0,
                why: None,
                sites,
            })
        }
        "crate_edges" | "crate_fan_in_max" | "crate_fan_out_max" | "crate_cycle_members" => {
            Ok(crate_graph_native(root, &dirs, native))
        }
        "module_edges" | "module_cycle_members" => module_graph_native(root, &dirs, ignore, native),
        other => Ok(unmeasured(format!("unknown native: {other}"))),
    }
}

fn value(number: f64) -> NativeOut {
    NativeOut {
        value: Some(number),
        spread: 0.0,
        why: None,
        sites: Vec::new(),
    }
}

fn unmeasured(why: String) -> NativeOut {
    NativeOut {
        value: None,
        spread: 0.0,
        why: Some(why),
        sites: Vec::new(),
    }
}

/// Coupling between the members of one Cargo workspace, from
/// `cargo metadata --no-deps`. The scope names the directory that holds the
/// workspace `Cargo.toml` (the repo root when empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateGraph {
    /// Distinct member-to-member edges from normal and build dependencies.
    pub edges: usize,
    /// The most members that depend on one member.
    pub fan_in_max: usize,
    /// The most members one member depends on.
    pub fan_out_max: usize,
    /// Members inside a dependency cycle once dev-dependencies count too.
    /// Cargo refuses normal cycles; a dev cycle still ties two crates together.
    pub cycle_members: usize,
}

fn crate_graph_native(root: &Path, dirs: &[String], native: &str) -> NativeOut {
    let [dir] = dirs else {
        return unmeasured("crate graph needs one workspace directory as its scope".into());
    };
    let manifest = root.join(dir).join("Cargo.toml");
    let argv: Vec<String> = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--no-deps",
        "--offline",
        "--manifest-path",
    ]
    .iter()
    .map(|item| (*item).to_string())
    .chain(std::iter::once(manifest.display().to_string()))
    .collect();
    let captured =
        match crate::process::run_argv(&argv, root, std::time::Duration::from_secs(120), &[]) {
            Ok(captured) => captured,
            Err(err) => return unmeasured(format!("cargo metadata: {err}")),
        };
    if captured.missing || !captured.success {
        return unmeasured(format!(
            "cargo metadata failed: {}",
            captured.stderr.lines().last().unwrap_or("no output")
        ));
    }
    match crate_graph(&captured.stdout) {
        Ok(graph) => value(match native {
            "crate_edges" => graph.edges,
            "crate_fan_in_max" => graph.fan_in_max,
            "crate_fan_out_max" => graph.fan_out_max,
            _ => graph.cycle_members,
        } as f64),
        Err(err) => unmeasured(err),
    }
}

/// Build the member graph from `cargo metadata` JSON. Only members count;
/// dependencies from outside the workspace are not coupling between our crates.
pub fn crate_graph(metadata: &str) -> std::result::Result<CrateGraph, String> {
    use std::collections::{BTreeMap, BTreeSet};
    let doc: serde_json::Value =
        serde_json::from_str(metadata).map_err(|err| format!("cargo metadata json: {err}"))?;
    let packages = doc
        .get("packages")
        .and_then(|item| item.as_array())
        .ok_or("cargo metadata has no packages")?;
    let members: BTreeSet<&str> = doc
        .get("workspace_members")
        .and_then(|item| item.as_array())
        .ok_or("cargo metadata has no workspace_members")?
        .iter()
        .filter_map(|item| item.as_str())
        .collect();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for package in packages {
        let id = package
            .get("id")
            .and_then(|item| item.as_str())
            .unwrap_or("");
        if members.contains(id) {
            if let Some(name) = package.get("name").and_then(|item| item.as_str()) {
                names.insert(name.to_string());
            }
        }
    }
    let mut normal: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut with_dev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in packages {
        let Some(name) = package.get("name").and_then(|item| item.as_str()) else {
            continue;
        };
        if !names.contains(name) {
            continue;
        }
        normal.entry(name.to_string()).or_default();
        with_dev.entry(name.to_string()).or_default();
        let deps = package
            .get("dependencies")
            .and_then(|item| item.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for dep in deps {
            // `rename` keeps the package name in `name`; only members count.
            let Some(target) = dep.get("name").and_then(|item| item.as_str()) else {
                continue;
            };
            let registry = dep.get("source").is_some_and(|item| !item.is_null());
            if registry || !names.contains(target) || target == name {
                continue;
            }
            let dev = dep.get("kind").and_then(|item| item.as_str()) == Some("dev");
            with_dev
                .entry(name.to_string())
                .or_default()
                .insert(target.to_string());
            if !dev {
                normal
                    .entry(name.to_string())
                    .or_default()
                    .insert(target.to_string());
            }
        }
    }
    let edges = normal.values().map(BTreeSet::len).sum();
    let fan_out_max = normal.values().map(BTreeSet::len).max().unwrap_or(0);
    let mut fan_in: BTreeMap<&str, usize> = BTreeMap::new();
    for targets in normal.values() {
        for target in targets {
            *fan_in.entry(target.as_str()).or_default() += 1;
        }
    }
    let fan_in_max = fan_in.values().copied().max().unwrap_or(0);
    let cycle_members = cycle_members(&with_dev);
    Ok(CrateGraph {
        edges,
        fan_in_max,
        fan_out_max,
        cycle_members,
    })
}

/// Nodes that can reach themselves: members of a strongly connected component
/// larger than one node. The graph is a few dozen crates, so a reachability
/// walk from each node is plenty.
fn cycle_members(
    graph: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
) -> usize {
    graph
        .keys()
        .filter(|start| {
            let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
            let mut stack: Vec<&str> = graph[*start].iter().map(String::as_str).collect();
            while let Some(node) = stack.pop() {
                if node == start.as_str() {
                    return true;
                }
                if seen.insert(node) {
                    if let Some(next) = graph.get(node) {
                        stack.extend(next.iter().map(String::as_str));
                    }
                }
            }
            false
        })
        .count()
}

/// Coupling between the top-level modules of each crate under the scope: an
/// edge `a -> b` when code in module `a` (its file or folder under `src/`)
/// names a `crate::b::…` path, in a `use` or inline. Every crate found under
/// the scope (a directory with `Cargo.toml` and `src/`) counts on its own, and
/// the edges and cycle members of all of them are added up.
///
/// Not counted, by design: `#[cfg(test)]` code, comments, string/char
/// literals, `$crate` in macros, `src/bin/`, test, bench and example files,
/// `super::` paths and paths to items the crate root defines are not counted.
fn module_graph_native(
    root: &Path,
    dirs: &[String],
    ignore: &[String],
    native: &str,
) -> Result<NativeOut> {
    let mut sources = Vec::new();
    for dir in dirs {
        let abs = if dir == "." {
            root.to_path_buf()
        } else {
            root.join(dir)
        };
        crate_sources(&abs, ignore, &mut sources).map_err(|err| io_err(&abs, err))?;
    }
    sources.sort();
    sources.dedup();
    if sources.is_empty() {
        return Ok(unmeasured(
            "no crate (a directory with Cargo.toml and src/) under the scope".into(),
        ));
    }
    let mut edges = 0;
    let mut members = 0;
    for src in &sources {
        let graph = module_graph(src).map_err(|err| io_err(src, err))?;
        edges += graph
            .values()
            .map(std::collections::BTreeSet::len)
            .sum::<usize>();
        members += cycle_members(&graph);
    }
    Ok(value(if native == "module_edges" {
        edges
    } else {
        members
    } as f64))
}

fn crate_sources(dir: &Path, ignore: &[String], out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if dir.join("Cargo.toml").is_file() && dir.join("src").is_dir() {
        out.push(dir.join("src"));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if ignore.iter().any(|item| item == &name) || name == "target" || name == ".git" {
            continue;
        }
        let file_type = entry.file_type()?;
        if file_type.is_dir() && !file_type.is_symlink() && !is_nested_work_tree(&entry.path()) {
            crate_sources(&entry.path(), ignore, out)?;
        }
    }
    Ok(())
}

/// Module-to-module edges of one crate, keyed by the module that uses.
pub fn module_graph(
    src: &Path,
) -> std::io::Result<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut modules: BTreeSet<String> = BTreeSet::new();
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.file_type()?.is_dir() {
            if !matches!(name.as_str(), "bin" | "tests" | "benches" | "examples") {
                modules.insert(name);
            }
        } else if let Some(stem) = name.strip_suffix(".rs") {
            if stem != "lib" && stem != "main" && !is_test_file(&name) {
                modules.insert(stem.to_string());
            }
        }
    }
    let mut files = Vec::new();
    walk_files(src, &[], &mut files)?;
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in files {
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let rel = path
            .strip_prefix(src)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let head = rel.split('/').next().unwrap_or("");
        let module = head.strip_suffix(".rs").unwrap_or(head);
        if !modules.contains(module) || is_test_file(&rel) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let code = code_lines(&text)
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n");
        let targets = graph.entry(module.to_string()).or_default();
        for target in crate_path_heads(&code) {
            if target != module && modules.contains(&target) {
                targets.insert(target);
            }
        }
    }
    Ok(graph)
}

/// The first segment after each `crate::` (each item's first segment for a
/// `crate::{…}` group). `$crate::` and `foo_crate::` are not crate paths.
fn crate_path_heads(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut heads = Vec::new();
    for (idx, _) in code.match_indices("crate::") {
        if idx > 0 {
            let before = bytes[idx - 1];
            if before == b'$' || before == b'_' || before.is_ascii_alphanumeric() {
                continue;
            }
        }
        let rest = code[idx + "crate::".len()..].trim_start();
        if let Some(group) = rest.strip_prefix('{') {
            let mut depth = 1;
            let mut item_start = 0;
            for (at, ch) in group.char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' | ',' if depth == 1 => {
                        heads.extend(leading_ident(&group[item_start..at]));
                        item_start = at + 1;
                        if ch == '}' {
                            break;
                        }
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
        } else {
            heads.extend(leading_ident(rest));
        }
    }
    heads
}

fn leading_ident(text: &str) -> Option<String> {
    let text = text.trim_start();
    let text = text.strip_prefix("r#").unwrap_or(text);
    let ident: String = text
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .collect();
    (!ident.is_empty()).then_some(ident)
}

#[derive(Clone, Copy)]
enum ScanKind {
    Panic,
    Todo,
    Secret,
    Unsafe,
    GateBypass,
    XssSink,
    Hygiene,
    DeadCodeAllow,
}

fn scan_files(
    root: &Path,
    dirs: &[String],
    opts: &ScanOpts<'_>,
    kind: ScanKind,
) -> Result<Vec<Site>> {
    let ignore = opts.ignore;
    let mut files = Vec::new();
    for dir in dirs {
        let abs = if dir == "." {
            root.to_path_buf()
        } else {
            root.join(dir)
        };
        if abs.is_file() {
            files.push(abs);
        } else if abs.exists() {
            // An unreadable directory would otherwise be a lower count.
            walk_files(&abs, ignore, &mut files).map_err(|err| io_err(&abs, err))?;
        }
    }
    files.sort();
    files.dedup();
    let mut sites = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let rust_file = path.extension().and_then(|ext| ext.to_str()) == Some("rs");
        match kind {
            ScanKind::Panic => {
                if !rust_file || is_panic_excluded(&rel) {
                    continue;
                }
            }
            ScanKind::Unsafe => {
                if !rust_file
                    || is_test_file(&rel)
                    || opts.unsafe_allow.iter().any(|pat| glob_match(pat, &rel))
                {
                    continue;
                }
            }
            ScanKind::Secret => {
                if is_secret_excluded(&rel)
                    || opts.secret_ignore.iter().any(|pat| glob_match(pat, &rel))
                {
                    continue;
                }
            }
            ScanKind::GateBypass => {
                if !is_ci_or_script_file(&rel) {
                    continue;
                }
            }
            ScanKind::XssSink => {
                if !is_web_source_file(&rel) || is_web_test_file(&rel) {
                    continue;
                }
            }
            ScanKind::Hygiene => {
                if is_hygiene_excluded(&rel)
                    || opts.secret_ignore.iter().any(|pat| glob_match(pat, &rel))
                {
                    continue;
                }
            }
            ScanKind::DeadCodeAllow => {
                if !rust_file || is_test_file(&rel) {
                    continue;
                }
            }
            ScanKind::Todo => {}
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if matches!(kind, ScanKind::Secret | ScanKind::Hygiene) && is_binary_bytes(&bytes) {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let found = match kind {
            ScanKind::Panic => scan_rust_source(&text),
            ScanKind::Todo => scan_todos(&text),
            ScanKind::Secret => scan_secrets(&text),
            ScanKind::Unsafe => scan_unsafe_rust(&text),
            ScanKind::GateBypass => scan_gate_bypasses(&text),
            ScanKind::XssSink => scan_xss_sinks(&text),
            ScanKind::Hygiene => scan_hygiene(&text),
            ScanKind::DeadCodeAllow => scan_dead_code_allows(&text),
        };
        for (line, site_kind, snippet) in found {
            sites.push(Site {
                path: rel.clone(),
                line,
                kind: site_kind,
                snippet,
            });
        }
    }
    Ok(sites)
}

/// Integration tests, benchmarks, examples, `test.rs`, `tests.rs`,
/// `test_helpers.rs`, `*_test.rs`, `*_tests.rs`, and `test_*.rs` are test code:
/// skipped consistently across `panic_count` and `module_cycle_members`.
pub(crate) fn is_test_file(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let Some((&file, dirs)) = parts.split_last() else {
        return false;
    };
    let test_name = file == "test.rs"
        || file == "tests.rs"
        || file == "test_helpers.rs"
        || file.ends_with("_test.rs")
        || file.ends_with("_tests.rs")
        || (file.starts_with("test_") && file.ends_with(".rs"));
    test_name
        || dirs
            .iter()
            .any(|part| matches!(*part, "tests" | "benches" | "examples"))
}

/// Exclude test files plus Cargo build scripts (`build.rs` outside `src/`) and
/// binary entrypoints (`src/bin/`) from `panic_count`.
pub(crate) fn is_panic_excluded(rel: &str) -> bool {
    if is_test_file(rel) {
        return true;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let Some((&file, dirs)) = parts.split_last() else {
        return false;
    };
    if file == "build.rs" && !dirs.contains(&"src") {
        return true;
    }
    dirs.windows(2).any(|pair| pair == ["src", "bin"])
}

fn walk_files(dir: &Path, ignore: &[String], out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if ignore.iter().any(|item| item == &name) {
            continue;
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            if !is_nested_work_tree(&path) {
                walk_files(&path, ignore, out)?;
            }
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

pub fn scan_rust_source(src: &str) -> Vec<(u32, String, String)> {
    let raw: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (line_no, code) in code_lines(src) {
        for token in ["unwrap(", "expect(", "panic!("] {
            if contains_call(&code, token) {
                let kind = token.trim_end_matches(['(', '!']).to_string();
                let line = raw
                    .get(
                        usize::try_from(line_no)
                            .unwrap_or(usize::MAX)
                            .saturating_sub(1),
                    )
                    .copied()
                    .unwrap_or("");
                let snippet = line.trim().chars().take(160).collect::<String>();
                out.push((line_no, kind, snippet));
            }
        }
    }
    out
}

/// Each line of non-test Rust code, numbered from 1, with comments, string
/// literals, char literals, and `#[cfg(test)]` / `#[cfg(all(test, ...))]` items
/// removed. Preserves code tails after inline `/* ... */` comments.
fn code_lines(src: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut current_line = String::new();
    let mut line_no: u32 = 1;
    let mut pos: usize = 0;
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut block_depth: usize = 0;
    let mut arming = false;
    let mut arming_depth: usize = 0;
    let mut test_depth: usize = 0;
    let mut attr_buf: Option<(String, usize)> = None;
    let mut prev_byte: Option<u8> = None;

    while pos < len {
        if block_depth > 0 {
            if bytes[pos] == b'\n' {
                out.push((line_no, std::mem::take(&mut current_line)));
                line_no = line_no.saturating_add(1);
                pos += 1;
                prev_byte = Some(b'\n');
            } else if src[pos..].starts_with("/*") {
                block_depth += 1;
                pos += 2;
            } else if src[pos..].starts_with("*/") {
                block_depth -= 1;
                pos += 2;
                if block_depth == 0 {
                    emit_lex_char(&mut current_line, &mut attr_buf, ' ', arming, test_depth);
                    prev_byte = Some(b' ');
                }
            } else if let Some(ch) = src[pos..].chars().next() {
                pos += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }

        if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
            pos += 1;
            continue;
        }
        if bytes[pos] == b'\n' {
            out.push((line_no, std::mem::take(&mut current_line)));
            line_no = line_no.saturating_add(1);
            pos += 1;
            if let Some((buf, _)) = attr_buf.as_mut() {
                buf.push(' ');
            }
            prev_byte = Some(b'\n');
            continue;
        }

        if src[pos..].starts_with("//") {
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            prev_byte = Some(b' ');
            continue;
        }

        if src[pos..].starts_with("/*") {
            block_depth = 1;
            pos += 2;
            continue;
        }

        let prev_ident = is_ident_byte(prev_byte);

        if let Some((prefix_len, hashes)) = match_raw_string_prefix(&src[pos..], prev_ident) {
            emit_lex_str(&mut current_line, &mut attr_buf, "\"\"", arming, test_depth);
            pos += prefix_len;
            while pos < len {
                if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
                    pos += 1;
                    continue;
                }
                if bytes[pos] == b'\n' {
                    out.push((line_no, std::mem::take(&mut current_line)));
                    line_no = line_no.saturating_add(1);
                    pos += 1;
                } else if bytes[pos] == b'"'
                    && bytes.len().saturating_sub(pos + 1) >= hashes
                    && bytes[pos + 1..pos + 1 + hashes].iter().all(|b| *b == b'#')
                {
                    pos += 1 + hashes;
                    break;
                } else if let Some(ch) = src[pos..].chars().next() {
                    pos += ch.len_utf8();
                } else {
                    break;
                }
            }
            prev_byte = Some(b'"');
            continue;
        }

        if let Some(prefix_len) = match_quoted_string_prefix(&src[pos..], prev_ident) {
            emit_lex_str(&mut current_line, &mut attr_buf, "\"\"", arming, test_depth);
            pos += prefix_len;
            while pos < len {
                if bytes[pos] == b'\\' {
                    pos += 1;
                    if pos < len {
                        if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
                            pos += 1;
                        }
                        if bytes[pos] == b'\n' {
                            out.push((line_no, std::mem::take(&mut current_line)));
                            line_no = line_no.saturating_add(1);
                            pos += 1;
                        } else if let Some(ch) = src[pos..].chars().next() {
                            pos += ch.len_utf8();
                        }
                    }
                } else if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
                    pos += 1;
                } else if bytes[pos] == b'\n' {
                    out.push((line_no, std::mem::take(&mut current_line)));
                    line_no = line_no.saturating_add(1);
                    pos += 1;
                } else if bytes[pos] == b'"' {
                    pos += 1;
                    break;
                } else if let Some(ch) = src[pos..].chars().next() {
                    pos += ch.len_utf8();
                } else {
                    break;
                }
            }
            prev_byte = Some(b'"');
            continue;
        }

        if !prev_ident && src[pos..].starts_with("b'") {
            if let Some(char_len) = match_char_literal(&src[pos + 1..]) {
                emit_lex_str(&mut current_line, &mut attr_buf, "''", arming, test_depth);
                pos += 1 + char_len;
                prev_byte = Some(b'\'');
                continue;
            }
        }
        if bytes[pos] == b'\'' {
            if let Some(char_len) = match_char_literal(&src[pos..]) {
                emit_lex_str(&mut current_line, &mut attr_buf, "''", arming, test_depth);
                pos += char_len;
                prev_byte = Some(b'\'');
                continue;
            }
        }

        if attr_buf.is_none() && test_depth == 0 && bytes[pos] == b'#' {
            let mut look = pos + 1;
            while look < len && matches!(bytes[look], b' ' | b'\t') {
                look += 1;
            }
            if bytes.get(look) == Some(&b'[') {
                attr_buf = Some((String::new(), 1));
                pos = look + 1;
                prev_byte = Some(b'[');
                continue;
            }
        }

        let Some(ch) = src[pos..].chars().next() else {
            break;
        };
        pos += ch.len_utf8();

        if let Some((mut buf, mut bdepth)) = attr_buf.take() {
            match ch {
                '[' => {
                    bdepth += 1;
                    buf.push('[');
                    attr_buf = Some((buf, bdepth));
                }
                ']' => {
                    bdepth -= 1;
                    if bdepth == 0 {
                        if is_cfg_test_attr(&buf) {
                            arming = true;
                            arming_depth = 0;
                        }
                    } else {
                        buf.push(']');
                        attr_buf = Some((buf, bdepth));
                    }
                }
                other => {
                    buf.push(other);
                    attr_buf = Some((buf, bdepth));
                }
            }
            prev_byte = Some(bytes[pos - 1]);
            continue;
        }

        if test_depth > 0 {
            match ch {
                '{' => test_depth += 1,
                '}' => test_depth -= 1,
                _ => {}
            }
        } else if arming {
            match ch {
                '(' | '[' => arming_depth += 1,
                ')' | ']' => arming_depth = arming_depth.saturating_sub(1),
                ';' if arming_depth == 0 => arming = false,
                '{' => {
                    arming = false;
                    arming_depth = 0;
                    test_depth = 1;
                }
                _ => {}
            }
        } else {
            current_line.push(ch);
        }
        prev_byte = Some(bytes[pos - 1]);
    }

    if !src.is_empty() && !src.ends_with('\n') {
        out.push((line_no, current_line));
    }
    out
}

fn emit_lex_char(
    current_line: &mut String,
    attr_buf: &mut Option<(String, usize)>,
    ch: char,
    arming: bool,
    test_depth: usize,
) {
    if let Some((buf, _)) = attr_buf.as_mut() {
        buf.push(ch);
    } else if !arming && test_depth == 0 {
        current_line.push(ch);
    }
}

fn emit_lex_str(
    current_line: &mut String,
    attr_buf: &mut Option<(String, usize)>,
    text: &str,
    arming: bool,
    test_depth: usize,
) {
    if let Some((buf, _)) = attr_buf.as_mut() {
        buf.push_str(text);
    } else if !arming && test_depth == 0 {
        current_line.push_str(text);
    }
}

fn is_ident_byte(byte: Option<u8>) -> bool {
    byte.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80)
}

fn match_raw_string_prefix(rest: &str, prev_ident: bool) -> Option<(usize, usize)> {
    if prev_ident {
        return None;
    }
    let bytes = rest.as_bytes();
    let base = if rest.starts_with("br") || rest.starts_with("cr") {
        2
    } else if rest.starts_with('r') {
        1
    } else {
        return None;
    };
    let mut hashes = 0;
    while bytes.get(base + hashes) == Some(&b'#') {
        hashes += 1;
    }
    if bytes.get(base + hashes) == Some(&b'"') {
        Some((base + hashes + 1, hashes))
    } else {
        None
    }
}

fn match_quoted_string_prefix(rest: &str, prev_ident: bool) -> Option<usize> {
    if rest.starts_with('"') {
        Some(1)
    } else if !prev_ident && (rest.starts_with("b\"") || rest.starts_with("c\"")) {
        Some(2)
    } else {
        None
    }
}

fn match_char_literal(rest: &str) -> Option<usize> {
    let after = rest.strip_prefix('\'')?;
    if let Some(esc) = after.strip_prefix('\\') {
        let first = esc.chars().next()?;
        if matches!(first, '\n' | '\r') {
            return None;
        }
        if first == 'x' {
            let hex = &esc[1..];
            let mut chars = hex.chars();
            let a = chars.next()?;
            let b = chars.next()?;
            let close = chars.next()?;
            if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() && close == '\'' {
                return Some(1 + 1 + 1 + a.len_utf8() + b.len_utf8() + 1);
            }
            return None;
        }
        if first == 'u' {
            let body = esc[1..].strip_prefix('{')?;
            let end = body.find('}')?;
            let digits = &body[..end];
            if digits.is_empty()
                || digits.len() > 24
                || !digits.chars().all(|c| c.is_ascii_hexdigit() || c == '_')
            {
                return None;
            }
            if body[end + 1..].starts_with('\'') {
                return Some(1 + 1 + 1 + 1 + end + 1 + 1);
            }
            return None;
        }
        let tail = &esc[first.len_utf8()..];
        if tail.starts_with('\'') {
            return Some(1 + 1 + first.len_utf8() + 1);
        }
        return None;
    }
    let ch = after.chars().next()?;
    if matches!(ch, '\'' | '\n' | '\r') {
        return None;
    }
    if after[ch.len_utf8()..].starts_with('\'') {
        Some(1 + ch.len_utf8() + 1)
    } else {
        None
    }
}

fn is_cfg_test_attr(inner: &str) -> bool {
    let Some(expr) = strip_ident_call(inner.trim(), "cfg") else {
        return false;
    };
    cfg_expr_is_test(expr)
}

fn strip_ident_call<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let text = text.trim();
    let after = text.strip_prefix(name)?.trim_start();
    if !after.starts_with('(') {
        return None;
    }
    let mut depth = 0_usize;
    for (idx, ch) in after.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (idx + 1 == after.len()).then(|| &after[1..idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn cfg_expr_is_test(expr: &str) -> bool {
    let expr = expr.trim();
    if expr == "test" {
        return true;
    }
    if let Some(args) = strip_ident_call(expr, "all") {
        return split_top_level_commas(args)
            .into_iter()
            .any(cfg_expr_is_test);
    }
    false
}

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0;
    for (idx, ch) in text.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(text[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn contains_call(code: &str, token: &str) -> bool {
    code.match_indices(token).any(|(idx, _)| {
        idx == 0
            || !code
                .as_bytes()
                .get(idx - 1)
                .map(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                .unwrap_or(false)
    })
}

fn scan_todos(src: &str) -> Vec<(u32, String, String)> {
    src.lines()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let trimmed = raw.trim();
            let comment = trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || (trimmed.starts_with('#')
                    && !trimmed.starts_with("#[")
                    && !trimmed.starts_with("#!["));
            if comment && (trimmed.contains("TODO") || trimmed.contains("FIXME")) {
                let line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
                Some((
                    line,
                    "todo".to_string(),
                    trimmed.chars().take(160).collect(),
                ))
            } else {
                None
            }
        })
        .collect()
}

pub(crate) fn is_binary_bytes(bytes: &[u8]) -> bool {
    let check = bytes.len().min(4096);
    bytes[..check].contains(&0)
}

pub(crate) fn is_secret_excluded(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    if matches!(
        file,
        "cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "poetry.lock"
            | "uv.lock"
            | "go.sum"
            | "composer.lock"
    ) || lower.ends_with(".lock")
    {
        return true;
    }
    const BIN_EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".ico", ".svg", ".woff", ".woff2",
        ".ttf", ".otf", ".zip", ".tar", ".gz", ".wasm", ".bin", ".icns", ".mp4", ".mov", ".wav",
        ".mp3",
    ];
    BIN_EXTS.iter().any(|ext| lower.ends_with(ext))
}

pub(crate) fn is_ci_or_script_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    if file == "makefile" || lower.ends_with(".mk") {
        return true;
    }
    let in_ci_dir = lower.starts_with(".github/workflows/")
        || lower.starts_with("ci/")
        || lower.starts_with("scripts/")
        || lower.contains("/.github/workflows/")
        || lower.contains("/ci/")
        || lower.contains("/scripts/");
    if !in_ci_dir {
        return false;
    }
    [".yml", ".yaml", ".sh", ".bash", ".py", ".toml"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

pub(crate) fn is_web_source_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    [
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

pub(crate) fn is_web_test_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    if parts.iter().any(|part| {
        matches!(
            *part,
            "__tests__" | "tests" | "e2e" | "fixtures" | "dist" | "build" | "node_modules"
        )
    }) {
        return true;
    }
    let file = parts.last().copied().unwrap_or(&lower);
    file.contains(".test.") || file.contains(".spec.")
}

pub(crate) fn is_hygiene_excluded(rel: &str) -> bool {
    if is_secret_excluded(rel) {
        return true;
    }
    let lower = rel.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    parts
        .iter()
        .any(|part| matches!(*part, ".qpass" | "fixtures" | "testdata"))
}

fn secret_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs = [
            ("anthropic_key", r"sk-ant-[A-Za-z0-9_-]{20,}"),
            (
                "openai_key",
                r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b",
            ),
            ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
            ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
            ("stripe_live_key", r"\b[sr]k_live_[0-9A-Za-z]{20,}\b"),
            ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
            ("github_pat", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
            ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            ("huggingface_token", r"\bhf_[A-Za-z0-9]{30,}\b"),
            (
                "jwt_token",
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            ),
            ("bearer_token", r"(?i)\bBearer\s+[A-Za-z0-9._-]{24,}\b"),
            (
                "secret_assignment",
                r#"(?i)\b(?:SECRET_KEY|PRIVATE_KEY|API_SECRET)\s*[:=]\s*["'][A-Za-z0-9/+_=.-]{16,}["']"#,
            ),
            (
                "pem_private_key",
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            ),
            (
                "tailscale_hostname",
                r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9-]+\.ts\.net\b",
            ),
        ];
        specs
            .into_iter()
            .filter_map(|(name, pat)| Regex::new(pat).ok().map(|re| (name, re)))
            .collect()
    })
}

fn is_placeholder_match(matched: &str) -> bool {
    let lower = matched.to_ascii_lowercase();
    if [
        "example",
        "changeme",
        "placeholder",
        "dummy",
        "your_",
        "fake_",
        "<",
        ">",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
    {
        return true;
    }
    let body = matched
        .rsplit(['-', '_', ' ', '"', '\'', '=', ':'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(matched);
    if body.len() >= 12 {
        let mut chars = body.chars();
        if let Some(first) = chars.next() {
            if matches!(first, 'x' | 'X' | '0' | '*') && chars.all(|c| c == first) {
                return true;
            }
        }
    }
    false
}

/// Scans UTF-8 source text for common leaked API keys, tokens, secret assignments,
/// private key headers, and overlay hostnames. Always redacts matched secrets in returned snippets.
pub fn scan_secrets(src: &str) -> Vec<(u32, String, String)> {
    let mut out = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let mut claimed: Vec<(usize, usize)> = Vec::new();
        for (name, re) in secret_patterns() {
            for m in re.find_iter(line) {
                if claimed.iter().any(|(s, e)| m.start() < *e && *s < m.end()) {
                    continue;
                }
                if !matches!(*name, "pem_private_key" | "tailscale_hostname")
                    && is_placeholder_match(m.as_str())
                {
                    continue;
                }
                claimed.push((m.start(), m.end()));
                out.push((line_no, (*name).to_string(), format!("<redacted:{name}>")));
            }
        }
    }
    out
}

fn unsafe_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs = [
            ("unsafe_block", r"\bunsafe\s*\{"),
            ("unsafe_fn", r"\bunsafe\s+fn\b"),
            ("unsafe_impl", r"\bunsafe\s+impl\b"),
            ("unsafe_trait", r"\bunsafe\s+trait\b"),
            ("unsafe_extern", r"\bunsafe\s+extern\b"),
        ];
        specs
            .into_iter()
            .filter_map(|(name, pat)| Regex::new(pat).ok().map(|re| (name, re)))
            .collect()
    })
}

/// Returns non-comment Rust attribute lines outside balanced `#[cfg(test)]` items.
fn non_test_rust_attr_lines(src: &str) -> Vec<(u32, &str)> {
    let mut out = Vec::new();
    let mut in_block_comment = false;
    let mut pending_cfg_test = false;
    let mut test_brace_depth: usize = 0;
    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            in_block_comment = true;
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if test_brace_depth > 0 {
            test_brace_depth += trimmed.matches('{').count();
            test_brace_depth = test_brace_depth.saturating_sub(trimmed.matches('}').count());
            continue;
        }
        if trimmed.starts_with("#[") && is_cfg_test_line(trimmed) {
            if !trimmed.contains('{') && !trimmed.ends_with(';') {
                pending_cfg_test = true;
            }
            continue;
        }
        if pending_cfg_test {
            if trimmed.ends_with(';') {
                pending_cfg_test = false;
                continue;
            }
            let opens = trimmed.matches('{').count();
            let closes = trimmed.matches('}').count();
            if opens > 0 {
                pending_cfg_test = false;
                test_brace_depth = opens.saturating_sub(closes);
                continue;
            }
        }
        let code_part = trimmed.split("//").next().unwrap_or("");
        if code_part.starts_with("#[") || code_part.starts_with("#![") {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            out.push((line_no, code_part.trim()));
        }
    }
    out
}

fn is_cfg_test_line(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("#[") else {
        return false;
    };
    let Some(end) = rest.find(']') else {
        return false;
    };
    is_cfg_test_attr(&rest[..end])
}

/// Counts `unsafe` blocks/items and `allow(unsafe_code)` attributes in non-test
/// Rust source using the balanced `#[cfg(test)]`-stripping lexer.
pub fn scan_unsafe_rust(src: &str) -> Vec<(u32, String, String)> {
    let raw: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (line_no, code) in code_lines(src) {
        for (name, re) in unsafe_patterns() {
            if re.is_match(&code) {
                let line = raw
                    .get(
                        usize::try_from(line_no)
                            .unwrap_or(usize::MAX)
                            .saturating_sub(1),
                    )
                    .copied()
                    .unwrap_or("");
                let snippet = line.trim().chars().take(160).collect::<String>();
                out.push((line_no, (*name).to_string(), snippet));
            }
        }
    }
    for (line_no, code_part) in non_test_rust_attr_lines(src) {
        if code_part.contains("allow") && code_part.contains("unsafe_code") {
            out.push((
                line_no,
                "allow_unsafe_code".to_string(),
                code_part.chars().take(160).collect(),
            ));
        }
    }
    out.sort_by_key(|(line, _, _)| *line);
    out
}

fn is_unconditional_dead_code_allow(code_part: &str) -> bool {
    if !code_part.contains("allow") || !code_part.contains("dead_code") {
        return false;
    }
    let compact: String = code_part.chars().filter(|c| !c.is_whitespace()).collect();
    let inner = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'));
    let Some(inner) = inner else {
        return false;
    };
    if let Some(args) = strip_ident_call(inner, "allow") {
        return split_top_level_commas(args)
            .iter()
            .any(|item| item.trim() == "dead_code");
    }
    if let Some(cfg_args) = strip_ident_call(inner, "cfg_attr") {
        let parts = split_top_level_commas(cfg_args);
        if parts.len() >= 2 && parts[0].trim() == "not(test)" {
            return parts[1..].iter().any(|part| {
                strip_ident_call(part.trim(), "allow").is_some_and(|args| {
                    split_top_level_commas(args)
                        .iter()
                        .any(|item| item.trim() == "dead_code")
                })
            });
        }
    }
    false
}

/// Scans non-test Rust source for unconditional `allow(dead_code)` suppressions.
pub fn scan_dead_code_allows(src: &str) -> Vec<(u32, String, String)> {
    let mut out = Vec::new();
    for (line_no, code_part) in non_test_rust_attr_lines(src) {
        if is_unconditional_dead_code_allow(code_part) {
            out.push((
                line_no,
                "allow_dead_code".to_string(),
                code_part.chars().take(160).collect(),
            ));
        }
    }
    out
}

fn gate_bypass_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs = [
            ("or_true", r"\|\|\s*true\b"),
            ("no_verify", r"--no-verify\b"),
            ("continue_on_error", r"continue-on-error\s*:\s*true\b"),
        ];
        specs
            .into_iter()
            .filter_map(|(name, pat)| Regex::new(pat).ok().map(|re| (name, re)))
            .collect()
    })
}

fn exit_zero_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bexit\s+0\b").ok()).as_ref()
}

fn skip_reason_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:skip(?:ped|ping)?|not found|missing|absent)\b").ok())
        .as_ref()
}

fn strip_hash_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Scans CI workflow and check script files for gate-bypass patterns, including
/// silent missing-tool or skipped `exit 0` passes.
pub fn scan_gate_bypasses(src: &str) -> Vec<(u32, String, String)> {
    let mut out = Vec::new();
    let mut prev_non_comment: Vec<String> = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let code_part = strip_hash_comment(trimmed).trim();
        if code_part.is_empty() {
            continue;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        for (name, re) in gate_bypass_patterns() {
            if re.is_match(code_part) {
                out.push((
                    line_no,
                    (*name).to_string(),
                    trimmed.chars().take(160).collect(),
                ));
            }
        }
        if let (Some(exit_re), Some(skip_re)) = (exit_zero_re(), skip_reason_re()) {
            if exit_re.is_match(code_part)
                && (skip_re.is_match(code_part)
                    || prev_non_comment.iter().any(|p| skip_re.is_match(p)))
            {
                out.push((
                    line_no,
                    "silent_skip_exit_zero".to_string(),
                    trimmed.chars().take(160).collect(),
                ));
            }
        }
        if prev_non_comment.len() == 2 {
            prev_non_comment.remove(0);
        }
        prev_non_comment.push(code_part.to_string());
    }
    out
}

fn xss_sink_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs = [
            ("inner_html", r"\.innerHTML\s*="),
            ("outer_html", r"\.outerHTML\s*="),
            ("dangerously_set_inner_html", r"\bdangerouslySetInnerHTML\b"),
            ("document_write", r"\bdocument\.write(?:ln)?\s*\("),
        ];
        specs
            .into_iter()
            .filter_map(|(name, pat)| Regex::new(pat).ok().map(|re| (name, re)))
            .collect()
    })
}

/// Scans non-test web/UI source text for unsafe DOM/HTML sinks.
pub fn scan_xss_sinks(src: &str) -> Vec<(u32, String, String)> {
    let mut out = Vec::new();
    let mut in_block_comment = false;
    for (idx, raw) in src.lines().enumerate() {
        let trimmed = raw.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            in_block_comment = true;
            continue;
        }
        if trimmed.starts_with("//") || trimmed.starts_with("<!--") || trimmed.starts_with('*') {
            continue;
        }
        let code_part = trimmed.split("//").next().unwrap_or("");
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        for (name, re) in xss_sink_patterns() {
            if re.is_match(code_part) {
                out.push((
                    line_no,
                    (*name).to_string(),
                    trimmed.chars().take(160).collect(),
                ));
            }
        }
    }
    out
}

fn hygiene_patterns() -> &'static (Option<Regex>, Option<Regex>, Option<Regex>) {
    static PATTERNS: OnceLock<(Option<Regex>, Option<Regex>, Option<Regex>)> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        (
            Regex::new(r"(?:^|[^A-Za-z0-9_])/(?:Users|home)/([A-Za-z0-9._-]+)/").ok(),
            Regex::new(r"(?:^|[^A-Za-z0-9_])/Volumes/([A-Za-z0-9._-]+)/").ok(),
            Regex::new(
                r"(?i)^\s*(?:Co-Authored-By:\s*.*(?:claude|anthropic|cursor|copilot|devin|openai|gpt|gemini)|Generated[- ]by:\s*\S+)",
            )
            .ok(),
        )
    })
}

fn is_placeholder_user(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "user"
            | "username"
            | "name"
            | "example"
            | "alice"
            | "bob"
            | "runner"
            | "ci"
            | "dev"
            | "ubuntu"
            | "vscode"
            | "codespace"
            | "app"
            | "node"
            | "rust"
            | "builder"
            | "root"
            | "yourname"
    )
}

fn is_placeholder_volume(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "data" | "disk" | "example" | "volume"
    )
}

/// Scans UTF-8 text for leaked personal home paths, external volume paths, and
/// AI-credit trailers. Always redacts personal path segments in returned snippets.
pub fn scan_hygiene(src: &str) -> Vec<(u32, String, String)> {
    let (user_re, vol_re, trailer_re) = hygiene_patterns();
    let mut out = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if let Some(re) = user_re {
            for cap in re.captures_iter(line) {
                if let Some(user) = cap.get(1).map(|m| m.as_str()) {
                    if !is_placeholder_user(user) {
                        out.push((
                            line_no,
                            "absolute_user_path".to_string(),
                            "<redacted:absolute_user_path>".to_string(),
                        ));
                    }
                }
            }
        }
        if let Some(re) = vol_re {
            for cap in re.captures_iter(line) {
                if let Some(vol) = cap.get(1).map(|m| m.as_str()) {
                    if !is_placeholder_volume(vol) {
                        out.push((
                            line_no,
                            "volume_path".to_string(),
                            "<redacted:volume_path>".to_string(),
                        ));
                    }
                }
            }
        }
        if let Some(re) = trailer_re {
            if re.is_match(line) {
                out.push((
                    line_no,
                    "ai_credit_trailer".to_string(),
                    "<redacted:ai_credit_trailer>".to_string(),
                ));
            }
        }
    }
    out
}

const TEST_ONLY_CRATES: &[&str] = &[
    "proptest",
    "wiremock",
    "mockito",
    "insta",
    "criterion",
    "quickcheck",
    "fake",
    "mockall",
    "rstest",
    "trybuild",
    "assert_cmd",
    "predicates",
    "httpmock",
];

const TEST_ONLY_FEATURES: &[&str] = &["testing", "test-util", "dev-fixtures", "mock", "mocks"];

fn find_dep_line(manifest: &str, dep_name: &str) -> u32 {
    let mut in_prod_deps = false;
    for (idx, raw) in manifest.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') {
            in_prod_deps = trimmed == "[dependencies]"
                || trimmed == "[workspace.dependencies]"
                || (trimmed.starts_with("[target.") && trimmed.ends_with(".dependencies]"));
            continue;
        }
        if !in_prod_deps || trimmed.starts_with('#') {
            continue;
        }
        let key = trimmed.split('=').next().unwrap_or("").trim();
        if key == dep_name || key.trim_matches('"') == dep_name {
            return u32::try_from(idx + 1).unwrap_or(1);
        }
    }
    1
}

fn check_dep_table(
    rel: &str,
    manifest_text: &str,
    table: &toml::map::Map<String, toml::Value>,
    sites: &mut Vec<Site>,
) {
    for (dep_name, dep_val) in table {
        let line = find_dep_line(manifest_text, dep_name);
        if TEST_ONLY_CRATES.contains(&dep_name.as_str()) {
            sites.push(Site {
                path: rel.to_string(),
                line,
                kind: "prod_test_crate".to_string(),
                snippet: format!("{dep_name} in normal dependencies"),
            });
        }
        if let Some(features) = dep_val
            .as_table()
            .and_then(|t| t.get("features"))
            .and_then(|v| v.as_array())
        {
            for feat in features.iter().filter_map(|v| v.as_str()) {
                if TEST_ONLY_FEATURES.contains(&feat) {
                    sites.push(Site {
                        path: rel.to_string(),
                        line,
                        kind: "prod_test_feature".to_string(),
                        snippet: format!(
                            "{dep_name} enables feature `{feat}` in normal dependencies"
                        ),
                    });
                }
            }
        }
    }
}

fn scan_prod_test_deps(root: &Path, dirs: &[String], ignore: &[String]) -> Result<Vec<Site>> {
    let mut files = Vec::new();
    for dir in dirs {
        let abs = if dir == "." {
            root.to_path_buf()
        } else {
            root.join(dir)
        };
        if abs.is_file() {
            files.push(abs);
        } else if abs.exists() {
            walk_files(&abs, ignore, &mut files).map_err(|err| io_err(&abs, err))?;
        }
    }
    files.sort();
    files.dedup();
    let mut sites = Vec::new();
    for path in files {
        if path.file_name().and_then(|n| n.to_str()) != Some("Cargo.toml") {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel
            .split('/')
            .any(|p| matches!(p, "tests" | "examples" | "benches" | "fixtures"))
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
            continue;
        };
        if let Some(deps) = doc.get("dependencies").and_then(|v| v.as_table()) {
            check_dep_table(&rel, &text, deps, &mut sites);
        }
        if let Some(ws_deps) = doc
            .get("workspace")
            .and_then(|v| v.get("dependencies"))
            .and_then(|v| v.as_table())
        {
            check_dep_table(&rel, &text, ws_deps, &mut sites);
        }
        if let Some(targets) = doc.get("target").and_then(|v| v.as_table()) {
            for target_val in targets.values() {
                if let Some(t_deps) = target_val.get("dependencies").and_then(|v| v.as_table()) {
                    check_dep_table(&rel, &text, t_deps, &mut sites);
                }
            }
        }
    }
    Ok(sites)
}

const MONOLITH_LINE_LIMIT: usize = 3_000;

fn is_source_code_ext(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    [
        ".rs", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".c", ".cc", ".cpp",
        ".h", ".hpp", ".zig", ".metal", ".cu", ".swift", ".kt", ".java", ".rb", ".sh", ".css",
        ".vue", ".svelte",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn scan_monolith_files(root: &Path, dirs: &[String], ignore: &[String]) -> Result<Vec<Site>> {
    let mut files = Vec::new();
    for dir in dirs {
        let abs = if dir == "." {
            root.to_path_buf()
        } else {
            root.join(dir)
        };
        if abs.is_file() {
            files.push(abs);
        } else if abs.exists() {
            walk_files(&abs, ignore, &mut files).map_err(|err| io_err(&abs, err))?;
        }
    }
    files.sort();
    files.dedup();
    let mut sites = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_secret_excluded(&rel)
            || !is_source_code_ext(&rel)
            || is_test_file(&rel)
            || is_web_test_file(&rel)
            || rel.split('/').any(|p| {
                matches!(
                    p,
                    "tests"
                        | "fixtures"
                        | "testdata"
                        | "vendor"
                        | "dist"
                        | "node_modules"
                        | ".qpass"
                )
            })
        {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if is_binary_bytes(&bytes) {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let count = text.lines().count();
        if count > MONOLITH_LINE_LIMIT {
            sites.push(Site {
                path: rel,
                line: u32::try_from(count).unwrap_or(u32::MAX),
                kind: "monolith_file".to_string(),
                snippet: format!("{count} lines (> {MONOLITH_LINE_LIMIT})"),
            });
        }
    }
    Ok(sites)
}

fn scan_lockfile_duplicate_crates(
    root: &Path,
    dirs: &[String],
    ignore: &[String],
) -> Result<Vec<Site>> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut locks = Vec::new();
    let root_lock = root.join("Cargo.lock");
    if root_lock.is_file() {
        locks.push(root_lock);
    }
    for dir in dirs {
        if dir == "." {
            continue;
        }
        let candidate = root.join(dir).join("Cargo.lock");
        if candidate.is_file() {
            locks.push(candidate);
        }
    }
    locks.sort();
    locks.dedup();
    let _ = ignore;
    let mut sites = Vec::new();
    for lock_path in locks {
        let Ok(text) = fs::read_to_string(&lock_path) else {
            continue;
        };
        let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
            continue;
        };
        let Some(packages) = doc.get("package").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut versions_by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for pkg in packages {
            if let (Some(name), Some(version)) = (
                pkg.get("name").and_then(|v| v.as_str()),
                pkg.get("version").and_then(|v| v.as_str()),
            ) {
                versions_by_name
                    .entry(name.to_string())
                    .or_default()
                    .insert(version.to_string());
            }
        }
        let rel = lock_path
            .strip_prefix(root)
            .unwrap_or(&lock_path)
            .to_string_lossy()
            .replace('\\', "/");
        for (name, versions) in versions_by_name {
            if versions.len() >= 2 {
                let list = versions.into_iter().collect::<Vec<_>>().join(", ");
                sites.push(Site {
                    path: rel.clone(),
                    line: 1,
                    kind: "duplicate_crate".to_string(),
                    snippet: format!("{name}: {list}"),
                });
            }
        }
    }
    Ok(sites)
}

#[cfg(test)]
mod tests {
    use super::{measure, scan_rust_source};
    use std::fs;

    #[test]
    fn a_scope_path_that_does_not_exist_is_unmeasured() {
        // A renamed crate must not read as a scope that shrank to zero bytes.
        let dir = tempfile::tempdir().expect("temp");
        fs::create_dir(dir.path().join("crates")).expect("dir");
        fs::write(dir.path().join("crates").join("a.rs"), "fn a() {}\n").expect("src");
        for native in ["source_bytes", "file_count", "panic_count", "todo"] {
            let out = measure(dir.path(), native, "crates,crates/gone", &[]).expect("measure");
            assert_eq!(out.value, None, "{native}");
            assert!(
                out.why.unwrap_or_default().contains("crates/gone"),
                "{native}"
            );
        }
    }

    #[test]
    fn panic_scan_counts_code_after_an_out_of_line_test_module() {
        let src = "#[cfg(test)]\nmod tests;\n\nfn real(v: Option<u8>) -> u8 {\n    v.unwrap()\n}\n";
        assert_eq!(scan_rust_source(src).len(), 1);
    }

    #[test]
    fn panic_scan_skips_test_benchmark_and_example_files() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        for rel in ["src", "tests", "benches", "examples", "src/parser"] {
            fs::create_dir_all(root.join(rel)).expect("dir");
        }
        let body = "fn f(v: Option<u8>) -> u8 { v.unwrap() }\n";
        fs::write(root.join("src/lib.rs"), body).expect("lib");
        fs::write(root.join("tests/it.rs"), body).expect("it");
        fs::write(root.join("benches/b.rs"), body).expect("bench");
        fs::write(root.join("examples/e.rs"), body).expect("example");
        fs::write(root.join("src/parser/tests.rs"), body).expect("unit tests file");
        let out = measure(root, "panic_count", ".", &[]).expect("measure");
        assert_eq!(out.value, Some(1.0));
    }

    #[test]
    fn crate_graph_measures_coupling_inside_the_workspace() {
        // app -> core, app -> util, util -> core, and core's tests use app (a dev cycle).
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
        )
        .expect("workspace");
        let krate = |name: &str, deps: &str, dev: &str| {
            let dir = root.join("crates").join(name);
            fs::create_dir_all(dir.join("src")).expect("dir");
            fs::write(
                dir.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{deps}\n[dev-dependencies]\n{dev}\n"
                ),
            )
            .expect("manifest");
            fs::write(dir.join("src/lib.rs"), "").expect("lib");
        };
        krate(
            "app",
            "core = { path = \"../core\" }\nutil = { path = \"../util\" }\n",
            "",
        );
        krate("util", "core = { path = \"../core\" }\n", "");
        krate("core", "", "app = { path = \"../app\" }\n");
        let value = |native: &str| measure(root, native, ".", &[]).expect(native).value;
        assert_eq!(value("crate_edges"), Some(3.0));
        assert_eq!(value("crate_fan_out_max"), Some(2.0));
        assert_eq!(value("crate_fan_in_max"), Some(2.0));
        assert_eq!(value("crate_cycle_members"), Some(3.0));
    }

    #[test]
    fn module_graph_counts_crate_paths_between_top_level_modules() {
        // crates/one: a -> b, a -> c, b -> a (a cycle of two). crates/two: x <-> y.
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        let file = |rel: &str, body: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            fs::write(path, body).expect("write");
        };
        file("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        file("crates/one/Cargo.toml", "[package]\nname = \"one\"\n");
        file(
            "crates/one/src/lib.rs",
            "mod a;\nmod b;\nmod c;\npub use crate::a::A;\n",
        );
        file(
            "crates/one/src/a.rs",
            "use crate::b::helper;\n// use crate::c::x;\n/* crate::b */\npub struct A;\nfn f() { crate::c::run(); }\n",
        );
        file(
            "crates/one/src/b/mod.rs",
            "mod inner;\nuse crate::{\n    a::A,\n    self as me,\n};\npub fn helper() {}\n",
        );
        file(
            "crates/one/src/b/inner.rs",
            "use crate::b::helper;\nuse super::helper as h;\n",
        );
        file(
            "crates/one/src/c.rs",
            "macro_rules! m { () => { $crate::a::A } }\npub fn run() -> crate::Missing { todo!() }\n\
             #[cfg(test)]\nmod tests {\n    use crate::a::A;\n    use crate::b::helper;\n}\n",
        );
        file("crates/one/src/bin/tool.rs", "use crate::a;\n");
        file(
            "crates/one/tests/it.rs",
            "use one::c;\nfn t() { crate::b::helper(); }\n",
        );
        file("crates/two/Cargo.toml", "[package]\nname = \"two\"\n");
        file("crates/two/src/main.rs", "mod x;\nmod y;\nfn main() {}\n");
        file("crates/two/src/x.rs", "use crate::y::Y;\npub struct X;\n");
        file("crates/two/src/y.rs", "pub struct Y(crate::x::X);\n");
        let value = |native: &str| measure(root, native, ".", &[]).expect(native).value;
        assert_eq!(value("module_edges"), Some(5.0));
        assert_eq!(value("module_cycle_members"), Some(4.0));
        let one = |native: &str| {
            measure(root, native, "crates/one", &[])
                .expect(native)
                .value
        };
        assert_eq!(one("module_edges"), Some(3.0));
        assert_eq!(one("module_cycle_members"), Some(2.0));
    }

    fn git(dir: &std::path::Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?}");
    }

    #[test]
    fn a_nested_work_tree_or_clone_under_the_root_is_not_counted() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        let file = |rel: &str, body: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            fs::write(path, body).expect("write");
        };
        file("Cargo.toml", "[package]\nname = \"one\"\n");
        file("src/lib.rs", "mod a;\nmod b;\n");
        file(
            "src/a.rs",
            "use crate::b::f;\nfn g(v: Option<u8>) -> u8 { v.unwrap() } // TODO\n",
        );
        file("src/b.rs", "pub fn f() {}\n");
        git(root, &["init", "-q"]);
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "one"]);
        let natives = [
            "source_bytes",
            "file_count",
            "panic_count",
            "todo",
            "module_edges",
        ];
        let measure_all = || {
            natives
                .iter()
                .map(|native| measure(root, native, ".", &[]).expect(native).value)
                .collect::<Vec<_>>()
        };
        let alone = measure_all();
        // A linked work tree (a `.git` file) and a separate clone (a `.git` folder).
        git(root, &["worktree", "add", "-q", "wt/feature"]);
        git(root, &["clone", "-q", ".", "lanes/copy"]);
        assert!(root.join("wt/feature/src/a.rs").is_file());
        assert_eq!(measure_all(), alone);
    }

    #[test]
    fn every_listed_native_is_dispatched() {
        // Adding a name to NATIVES without its match arm would be refused by nothing else.
        let dir = tempfile::tempdir().expect("temp");
        for native in super::NATIVES {
            let out = measure(dir.path(), native, ".", &[]).expect(native);
            assert!(
                !out.why.unwrap_or_default().contains("unknown native"),
                "{native}"
            );
        }
    }

    #[test]
    fn a_scope_with_no_crate_has_no_module_graph() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join("notes.txt"), "no crate here\n").expect("file");
        let out = measure(dir.path(), "module_edges", ".", &[]).expect("measure");
        assert_eq!(out.value, None);
        assert!(out.why.unwrap_or_default().contains("no crate"));
    }

    #[test]
    fn panic_scan_skips_cfg_test() {
        let src = "fn demo(v: Option<u8>) -> u8 {\n    v.unwrap()\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { panic!(\"x\"); }\n}\n";
        let sites = scan_rust_source(src);
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].1, "unwrap");
    }

    #[test]
    fn lexical_code_lines_handles_strings_comments_chars_and_cfg_variants() {
        let src = r####"
fn a(v: Option<u8>) -> usize {
    let s = "/* not comment */ unwrap() crate::fake // still string";
    let r = r#"raw "quote" unwrap( crate::fake"#;
    let b = b"byte \" unwrap(";
    let c = c"cstr unwrap(";
    let ch1 = '{';
    let ch2 = '"';
    let ch3 = '\\';
    let ch4 = '\'';
    let life = helper::<'static>(s, r, b, c, ch1, ch2, ch3, ch4);
    /* outer /* nested */ still comment */ let x = v.unwrap();
    let tail = "ok"; /* inline */ v.expect("bad");
    life
}

#[cfg( test )]
fn test_helper(v: Option<u8>) -> u8 {
    let brace = "}";
    v.unwrap()
}

#[cfg(all(unix, test))]
mod extra_tests {
    fn t(v: Option<u8>) -> u8 { v.unwrap() }
}

#[cfg(not(test))]
fn prod_only(v: Option<u8>) -> u8 {
    v.unwrap()
}
"####;
        let sites = scan_rust_source(src);
        let kinds: Vec<(u32, &str)> = sites.iter().map(|(l, k, _)| (*l, k.as_str())).collect();
        // Line 12: v.unwrap() after inline nested block comment
        // Line 13: v.expect("bad") after inline /* inline */
        // Line 30: v.unwrap() inside #[cfg(not(test))]
        assert_eq!(sites.len(), 3, "{kinds:?} -> {sites:?}");
        assert!(sites
            .iter()
            .any(|(_, k, s)| k == "unwrap" && s.contains("let x = v.unwrap()")));
        assert!(sites
            .iter()
            .any(|(_, k, s)| k == "expect" && s.contains("v.expect")));
        assert!(sites
            .iter()
            .any(|(_, k, s)| k == "unwrap" && s.contains("v.unwrap()") && !s.contains("let x")));
    }

    #[test]
    fn test_file_patterns_build_rs_and_bin_are_excluded_consistently() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        let write = |rel: &str, body: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            fs::write(path, body).expect("write");
        };
        write(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        write("build.rs", "fn main() { panic!(\"build\"); }\n");
        write("src/lib.rs", "mod a;\nmod b;\n");
        write(
            "src/a.rs",
            "use crate::b::f;\npub fn g(v: Option<u8>) -> u8 { v.unwrap() }\n",
        );
        write("src/b.rs", "pub fn f() {}\n");
        write("src/bin/cli.rs", "fn main() { panic!(\"cli\"); }\n");
        write(
            "src/foo_test.rs",
            "use crate::a;\nfn t() { panic!(\"foo_test\"); }\n",
        );
        write(
            "src/foo_tests.rs",
            "use crate::a;\nfn t() { panic!(\"foo_tests\"); }\n",
        );
        write(
            "src/test_util.rs",
            "use crate::a;\nfn t() { panic!(\"test_util\"); }\n",
        );
        write(
            "src/test.rs",
            "use crate::a;\nfn t() { panic!(\"test\"); }\n",
        );
        write(
            "src/test_helpers.rs",
            "use crate::a;\nfn t() { panic!(\"test_helpers\"); }\n",
        );
        // b -> a only in test_helpers.rs / *_tests.rs must NOT create a cycle.
        assert_eq!(
            measure(root, "panic_count", ".", &[]).expect("panic").value,
            Some(1.0)
        );
        assert_eq!(
            measure(root, "module_edges", ".", &[])
                .expect("edges")
                .value,
            Some(1.0)
        );
        assert_eq!(
            measure(root, "module_cycle_members", ".", &[])
                .expect("cycles")
                .value,
            Some(0.0)
        );
    }

    #[test]
    fn module_graph_ignores_crate_paths_inside_strings_and_char_literals() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        let write = |rel: &str, body: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            fs::write(path, body).expect("write");
        };
        write(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        write("src/lib.rs", "mod a;\nmod b;\n");
        write(
            "src/a.rs",
            "pub fn s() -> &'static str { \"crate::b::x\" }\n",
        );
        write("src/b.rs", "pub fn c() -> char { '{' }\n");
        assert_eq!(
            measure(root, "module_edges", ".", &[])
                .expect("edges")
                .value,
            Some(0.0)
        );
    }

    #[test]
    fn todo_scan_supports_hash_comments_and_ignores_rust_attributes() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        fs::write(
            root.join("script.py"),
            "# TODO: handle empty input\nx = 1\n# FIXME: retry\n",
        )
        .expect("py");
        fs::write(
            root.join("lib.rs"),
            "#[allow(dead_code)]\n// TODO: clean up\nfn f() {}\n",
        )
        .expect("rs");
        let out = measure(root, "todo", ".", &[]).expect("todo");
        assert_eq!(out.value, Some(3.0), "{out:?}");
    }

    #[test]
    fn secret_unsafe_and_gate_bypass_scans_work_and_redact_secrets() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        fs::create_dir_all(root.join("src")).expect("src");
        fs::create_dir_all(root.join("crates/sandbox/src")).expect("sandbox");
        fs::create_dir_all(root.join(".github/workflows")).expect("wf");

        let fake_ant = format!("sk-ant-{}", "A1b2C3d4".repeat(4));
        let fake_host = format!("{}.{}.ts.net", "mybox", "exampletailnet");
        let placeholder = format!("sk-ant-{}", "x".repeat(24));
        fs::write(
            root.join("src/cfg.txt"),
            format!("token = \"{fake_ant}\"\nhost = \"{fake_host}\"\ndummy = \"{placeholder}\"\n"),
        )
        .expect("cfg");
        fs::write(
            root.join("src/lib.rs"),
            "#[allow(unsafe_code)]\npub fn f() -> u8 { unsafe { 1 } }\n\
             #[cfg(test)]\nmod tests { fn t() { unsafe { let _ = 2; } } }\n",
        )
        .expect("lib");
        fs::write(
            root.join("crates/sandbox/src/lib.rs"),
            "pub fn ok() { unsafe { let _ = 1; } }\n",
        )
        .expect("sandbox lib");
        fs::write(
            root.join(".github/workflows/ci.yml"),
            "# comment || true\nrun: cargo test || true\ncontinue-on-error: true\n",
        )
        .expect("ci");

        let sec = super::measure_with_opts(root, "secret_hits", ".", &super::ScanOpts::default())
            .expect("secret");
        assert_eq!(sec.value, Some(2.0), "{sec:?}");
        for site in &sec.sites {
            assert!(!site.snippet.contains(&fake_ant), "snippet leaked secret!");
            assert!(!site.snippet.contains(&fake_host), "snippet leaked host!");
            assert!(site.snippet.contains("<redacted:"));
        }

        let un_all =
            super::measure_with_opts(root, "unsafe_count", ".", &super::ScanOpts::default())
                .expect("unsafe all");
        assert_eq!(un_all.value, Some(3.0), "{un_all:?}");

        let allow = vec!["crates/sandbox/**".to_string()];
        let un_allow = super::measure_with_opts(
            root,
            "unsafe_count",
            ".",
            &super::ScanOpts {
                unsafe_allow: &allow,
                ..super::ScanOpts::default()
            },
        )
        .expect("unsafe allow");
        assert_eq!(un_allow.value, Some(2.0), "{un_allow:?}");

        let bypass =
            super::measure_with_opts(root, "gate_bypass_hits", ".", &super::ScanOpts::default())
                .expect("bypass");
        assert_eq!(bypass.value, Some(2.0), "{bypass:?}");
    }

    #[test]
    fn expanded_secret_and_silent_skip_gate_bypass_rules() {
        let gkey = format!("AIza{}", "B1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R7s");
        let stripe = format!("{}_{}", "sk_live", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let jwt = format!(
            "eyJ{}.eyJ{}.{}",
            "hbGciOiJIUzI1NiJ9",
            "zdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        let bearer = format!("Bearer {}", "AbCdEfGhIjKlMnOpQrStUvWxYz012345");
        let assign = format!("SECRET_KEY = \"{}\"", "Z9y8X7w6V5u4T3s2R1q0");
        let placeholder = format!("SECRET_KEY = \"{}\"", "your_example_placeholder_value");
        let text = format!("g={gkey}\ns={stripe}\nj={jwt}\nh={bearer}\n{assign}\n{placeholder}\n");
        let hits = super::scan_secrets(&text);
        let kinds: Vec<&str> = hits.iter().map(|(_, k, _)| k.as_str()).collect();
        for expected in [
            "google_api_key",
            "stripe_live_key",
            "jwt_token",
            "bearer_token",
            "secret_assignment",
        ] {
            assert!(kinds.contains(&expected), "missing {expected} in {kinds:?}");
        }
        assert_eq!(hits.len(), 5, "{hits:?}");
        for (_, _, snip) in &hits {
            assert!(snip.starts_with("<redacted:"), "{snip}");
            assert!(!snip.contains(&gkey));
            assert!(!snip.contains(&stripe));
        }

        let sh = "\
# normal comment about missing tool
if ! command -v tool >/dev/null; then
  echo \"tool missing; skipped\" >&2
  exit 0
fi
echo \"done\"
exit 0
";
        let bypasses = super::scan_gate_bypasses(sh);
        assert_eq!(bypasses.len(), 1, "{bypasses:?}");
        assert_eq!(bypasses[0].1, "silent_skip_exit_zero");
        assert_eq!(bypasses[0].0, 4);
    }

    #[test]
    fn xss_hygiene_and_dead_code_allow_scans() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        fs::create_dir_all(root.join("src/ui")).expect("ui");
        fs::create_dir_all(root.join("src/ui/__tests__")).expect("ui tests");
        fs::write(
            root.join("src/ui/view.tsx"),
            "// el.innerHTML = 'comment';\nel.innerHTML = raw;\n<div dangerouslySetInnerHTML={x} />\ndocument.write(y);\n",
        )
        .expect("tsx");
        fs::write(
            root.join("src/ui/__tests__/view.test.tsx"),
            "el.innerHTML = 'ok in test';\n",
        )
        .expect("tsx test");
        let xss = super::measure_with_opts(root, "xss_sink_hits", ".", &super::ScanOpts::default())
            .expect("xss");
        assert_eq!(xss.value, Some(3.0), "{xss:?}");

        let real_home = format!("/{}/{}/repo", "Users", "alice_private");
        let placeholder_home = format!("/{}/{}/repo", "Users", "user");
        let real_vol = format!("/{}/{}/disk", "Volumes", "PrivateSSD");
        let trailer = format!("{}: Bot <bot@example.com>", "Co-Authored-By",);
        let ai_trailer = format!("{}: {}", "Co-Authored-By", "Claude");
        fs::write(
            root.join("notes.txt"),
            format!("{real_home}\n{placeholder_home}\n{real_vol}\n{trailer}\n{ai_trailer}\n"),
        )
        .expect("notes");
        let hyg = super::measure_with_opts(root, "hygiene_hits", ".", &super::ScanOpts::default())
            .expect("hygiene");
        assert_eq!(hyg.value, Some(3.0), "{hyg:?}");
        for site in &hyg.sites {
            assert!(!site.snippet.contains("alice_private"));
            assert!(!site.snippet.contains("PrivateSSD"));
        }

        fs::write(
            root.join("src/lib.rs"),
            "#[allow(dead_code)]\nfn unused_fn() {}\n\
             #[cfg_attr(target_os = \"linux\", allow(dead_code))]\nfn os_specific() {}\n\
             #[cfg_attr(not(test), allow(dead_code))]\nfn prod_dead() {}\n\
             #[cfg(test)]\nmod tests {\n  #[allow(dead_code)]\n  fn helper() {}\n}\n",
        )
        .expect("lib");
        let dc = super::measure_with_opts(
            root,
            "dead_code_allow_hits",
            ".",
            &super::ScanOpts::default(),
        )
        .expect("dead_code");
        assert_eq!(dc.value, Some(2.0), "{dc:?}");
    }

    #[test]
    fn prod_test_deps_monoliths_and_lockfile_duplicates() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        fs::create_dir_all(root.join("src")).expect("src");
        fs::write(
            root.join("Cargo.toml"),
            "\
[package]
name = \"demo\"
version = \"0.1.0\"

[dependencies]
proptest = \"1\"
tokio = { version = \"1\", features = [\"rt\", \"test-util\"] }

[dev-dependencies]
insta = \"1\"
",
        )
        .expect("cargo toml");
        let ptd = super::measure(root, "prod_test_dep_hits", ".", &[]).expect("ptd");
        assert_eq!(ptd.value, Some(2.0), "{ptd:?}");

        let big = "let x = 1;\n".repeat(3005);
        fs::write(root.join("src/huge.rs"), big).expect("huge");
        let mono = super::measure(root, "monolith_files", ".", &[]).expect("mono");
        assert_eq!(mono.value, Some(1.0), "{mono:?}");

        fs::write(
            root.join("Cargo.lock"),
            "\
[[package]]
name = \"dup\"
version = \"1.0.0\"

[[package]]
name = \"dup\"
version = \"2.0.0\"

[[package]]
name = \"solo\"
version = \"0.1.0\"
",
        )
        .expect("lock");
        let dups = super::measure(root, "lockfile_duplicate_crates", ".", &[]).expect("dups");
        assert_eq!(dups.value, Some(1.0), "{dups:?}");
        assert!(dups.sites[0].snippet.contains("dup"));
    }
}
