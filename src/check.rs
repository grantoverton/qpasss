//! Fast single-pass diff-scoped pre-push gate (`qpass check`).
//!
//! Scans only added lines against a base git ref (or staged index) for secrets,
//! personal path/credit hygiene leaks, production Rust panics, `unsafe`, XSS sinks,
//! CI gate bypasses, and optional commit-attribution checks. Works on any git
//! repository, with or without `qpass.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use regex::Regex;
use serde::Serialize;

use crate::config::{Config, ScopeCfg};
use crate::natives;
use crate::router::glob_match;
use crate::util::{msg, Result};

#[derive(Debug, Clone)]
pub struct CheckOpts {
    pub base: Option<String>,
    pub staged: bool,
    pub committed_only: bool,
    pub check_commits: bool,
    pub expected_email: Option<String>,
    pub skip_panics: bool,
    pub skip_secrets: bool,
    pub skip_hygiene: bool,
    pub skip_xss: bool,
    pub skip_unsafe: bool,
    pub skip_gate_bypass: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CheckCounts {
    pub secrets: usize,
    pub hygiene: usize,
    pub panics: usize,
    pub unsafe_code: usize,
    pub xss_sinks: usize,
    pub gate_bypasses: usize,
    pub commits: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckFinding {
    pub category: String,
    pub path: String,
    pub line: u32,
    pub kind: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub ok: bool,
    pub base: String,
    pub mode: String,
    pub files_checked: usize,
    pub commits_checked: usize,
    pub findings_total: usize,
    pub counts: CheckCounts,
    pub findings: Vec<CheckFinding>,
    pub elapsed_ms: u64,
}

/// Errors returned when `qpass check` cannot inspect the repository (exit 2).
#[derive(Debug)]
pub enum CheckError {
    Refused(String),
    Failed(crate::util::Error),
}

impl From<crate::util::Error> for CheckError {
    fn from(err: crate::util::Error) -> Self {
        Self::Failed(err)
    }
}

pub fn run_check(root: &Path, opts: &CheckOpts) -> std::result::Result<CheckReport, CheckError> {
    let start = Instant::now();
    ensure_git_repo(root)?;

    let scope = load_scope(root);
    let (mode, base, diff_text, extra_untracked) = if opts.staged {
        let diff = git_output(
            root,
            &[
                "diff",
                "--cached",
                "--unified=0",
                "--no-color",
                "--no-ext-diff",
            ],
        )
        .map_err(|e| CheckError::Refused(format!("git diff --cached failed: {e}")))?;
        ("staged".to_string(), "INDEX".to_string(), diff, Vec::new())
    } else {
        let base_ref = resolve_base_ref(root, opts.base.as_deref())?;
        if opts.committed_only {
            let range = format!("{base_ref}...HEAD");
            let diff = git_output(
                root,
                &["diff", "--unified=0", "--no-color", "--no-ext-diff", &range],
            )
            .map_err(|e| CheckError::Refused(format!("git diff {range} failed: {e}")))?;
            ("committed".to_string(), base_ref, diff, Vec::new())
        } else {
            let diff = git_output(
                root,
                &[
                    "diff",
                    "--unified=0",
                    "--no-color",
                    "--no-ext-diff",
                    &base_ref,
                ],
            )
            .map_err(|e| CheckError::Refused(format!("git diff {base_ref} failed: {e}")))?;
            let untracked = list_untracked(root)?;
            ("worktree".to_string(), base_ref, diff, untracked)
        }
    };

    let mut added_by_file = parse_added_lines(&diff_text);
    for rel in extra_untracked {
        if is_ignored(&rel, &scope.ignore) || added_by_file.contains_key(&rel) {
            continue;
        }
        let abs = root.join(&rel);
        let Ok(bytes) = std::fs::read(&abs) else {
            continue;
        };
        if natives::is_binary_bytes(&bytes) {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let mut lines = BTreeMap::new();
        for (idx, line) in text.lines().enumerate() {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            lines.insert(line_no, line.to_string());
        }
        if !lines.is_empty() {
            added_by_file.insert(rel, lines);
        }
    }

    let mut counts = CheckCounts::default();
    let mut findings = Vec::new();
    let mut files_checked = 0usize;

    for (rel, added_lines) in &added_by_file {
        if is_ignored(rel, &scope.ignore) {
            continue;
        }
        files_checked += 1;
        let line_numbers: BTreeSet<u32> = added_lines.keys().copied().collect();
        let joined_added: String = added_lines
            .values()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let added_num_list: Vec<u32> = added_lines.keys().copied().collect();

        // 1. Secrets on added lines only (always redacted).
        if !opts.skip_secrets
            && !natives::is_secret_excluded(rel)
            && !scope.secret_ignore.iter().any(|p| glob_match(p, rel))
        {
            for (virt_idx, kind, snippet) in natives::scan_secrets(&joined_added) {
                let real_line = added_num_list
                    .get(usize::try_from(virt_idx).unwrap_or(1).saturating_sub(1))
                    .copied()
                    .unwrap_or(virt_idx);
                counts.secrets += 1;
                findings.push(CheckFinding {
                    category: "secrets".into(),
                    path: rel.clone(),
                    line: real_line,
                    kind,
                    snippet,
                });
            }
        }

        // 2. Hygiene leaks (personal paths, volumes, AI-credit trailers) on added lines.
        if !opts.skip_hygiene
            && !natives::is_hygiene_excluded(rel)
            && !scope.secret_ignore.iter().any(|p| glob_match(p, rel))
        {
            for (virt_idx, kind, snippet) in natives::scan_hygiene(&joined_added) {
                let real_line = added_num_list
                    .get(usize::try_from(virt_idx).unwrap_or(1).saturating_sub(1))
                    .copied()
                    .unwrap_or(virt_idx);
                counts.hygiene += 1;
                findings.push(CheckFinding {
                    category: "hygiene".into(),
                    path: rel.clone(),
                    line: real_line,
                    kind,
                    snippet,
                });
            }
        }

        // 3. XSS sinks on added lines of non-test web/UI source files.
        if !opts.skip_xss && natives::is_web_source_file(rel) && !natives::is_web_test_file(rel) {
            for (virt_idx, kind, snippet) in natives::scan_xss_sinks(&joined_added) {
                let real_line = added_num_list
                    .get(usize::try_from(virt_idx).unwrap_or(1).saturating_sub(1))
                    .copied()
                    .unwrap_or(virt_idx);
                counts.xss_sinks += 1;
                findings.push(CheckFinding {
                    category: "xss_sinks".into(),
                    path: rel.clone(),
                    line: real_line,
                    kind,
                    snippet,
                });
            }
        }

        let is_rs = rel.ends_with(".rs");
        let need_rs_panics = !opts.skip_panics && is_rs && !natives::is_panic_excluded(rel);
        let need_rs_unsafe = !opts.skip_unsafe
            && is_rs
            && !natives::is_test_file(rel)
            && !scope.unsafe_allow.iter().any(|p| glob_match(p, rel));
        let need_gate_bypass = !opts.skip_gate_bypass && natives::is_ci_or_script_file(rel);

        if need_rs_panics || need_rs_unsafe || need_gate_bypass {
            if let Some(full_text) = read_snapshot_text(root, rel, opts.staged, opts.committed_only)
            {
                if need_rs_panics {
                    for (line, kind, snippet) in natives::scan_rust_source(&full_text) {
                        if line_numbers.contains(&line) {
                            counts.panics += 1;
                            findings.push(CheckFinding {
                                category: "panics".into(),
                                path: rel.clone(),
                                line,
                                kind,
                                snippet,
                            });
                        }
                    }
                }
                if need_rs_unsafe {
                    for (line, kind, snippet) in natives::scan_unsafe_rust(&full_text) {
                        if line_numbers.contains(&line) {
                            counts.unsafe_code += 1;
                            findings.push(CheckFinding {
                                category: "unsafe_code".into(),
                                path: rel.clone(),
                                line,
                                kind,
                                snippet,
                            });
                        }
                    }
                }
                if need_gate_bypass {
                    for (line, kind, snippet) in natives::scan_gate_bypasses(&full_text) {
                        if line_numbers.contains(&line) {
                            counts.gate_bypasses += 1;
                            findings.push(CheckFinding {
                                category: "gate_bypasses".into(),
                                path: rel.clone(),
                                line,
                                kind,
                                snippet,
                            });
                        }
                    }
                }
            }
        }
    }

    let mut commits_checked = 0usize;
    if opts.check_commits && !opts.staged {
        let range = format!("{base}..HEAD");
        let (checked, commit_findings) =
            check_commits(root, &range, opts.expected_email.as_deref())?;
        commits_checked = checked;
        counts.commits = commit_findings.len();
        findings.extend(commit_findings);
    }

    let findings_total = findings.len();
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(CheckReport {
        ok: findings_total == 0,
        base,
        mode,
        files_checked,
        commits_checked,
        findings_total,
        counts,
        findings,
        elapsed_ms,
    })
}

fn load_scope(root: &Path) -> ScopeCfg {
    let cfg_path = root.join("qpass.toml");
    if cfg_path.is_file() {
        if let Ok(cfg) = Config::load(&cfg_path) {
            return cfg.scope;
        }
    }
    ScopeCfg::default()
}

fn ensure_git_repo(root: &Path) -> std::result::Result<(), CheckError> {
    if !root.is_dir() {
        return Err(CheckError::Refused(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .map_err(|err| CheckError::Refused(format!("git unavailable: {err}")))?;
    if !out.status.success() {
        return Err(CheckError::Refused(format!(
            "{} is not a git repository",
            root.display()
        )));
    }
    Ok(())
}

fn resolve_base_ref(
    root: &Path,
    requested: Option<&str>,
) -> std::result::Result<String, CheckError> {
    if let Some(raw) = requested.filter(|s| !s.trim().is_empty()) {
        if git_ref_exists(root, raw) {
            return Ok(raw.to_string());
        }
        return Err(CheckError::Refused(format!(
            "base ref `{raw}` does not exist"
        )));
    }
    for candidate in ["origin/main", "origin/master", "HEAD~1", "HEAD"] {
        if git_ref_exists(root, candidate) {
            return Ok(candidate.to_string());
        }
    }
    Err(CheckError::Refused(
        "could not resolve a default base ref (pass --base <ref> or --staged)".into(),
    ))
}

fn git_ref_exists(root: &Path, reference: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "--quiet", reference])
        .output()
        .is_ok_and(|out| out.status.success())
}

fn git_output(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|err| msg(format!("git {}: {err}", args.join(" "))))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(msg(stderr.trim().to_string()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn list_untracked(root: &Path) -> Result<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "--others", "--exclude-standard", "-z"])
        .output()
        .map_err(|err| msg(format!("git ls-files: {err}")))?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for raw in out.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        files.push(String::from_utf8_lossy(raw).replace('\\', "/"));
    }
    Ok(files)
}

fn read_snapshot_text(
    root: &Path,
    rel: &str,
    staged: bool,
    committed_only: bool,
) -> Option<String> {
    if staged {
        let spec = format!(":{rel}");
        return git_output(root, &["show", &spec]).ok();
    }
    if committed_only {
        let spec = format!("HEAD:{rel}");
        return git_output(root, &["show", &spec]).ok();
    }
    let bytes = std::fs::read(root.join(rel)).ok()?;
    if natives::is_binary_bytes(&bytes) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn is_ignored(rel: &str, ignore: &[String]) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    parts
        .iter()
        .any(|part| ignore.iter().any(|item| item == *part))
        || ignore.iter().any(|pat| glob_match(pat, rel))
}

/// Parses `git diff --unified=0` output into `path -> (added_line_no -> line_text)`.
pub fn parse_added_lines(diff: &str) -> BTreeMap<String, BTreeMap<u32, String>> {
    let mut files: BTreeMap<String, BTreeMap<u32, String>> = BTreeMap::new();
    let mut current_file: Option<String> = None;
    let mut next_line: u32 = 0;
    let mut in_hunk = false;

    for raw in diff.lines() {
        if raw.starts_with("diff --git ") {
            current_file = None;
            in_hunk = false;
            continue;
        }
        if let Some(rest) = raw.strip_prefix("+++ ") {
            in_hunk = false;
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                current_file = None;
            } else {
                let path = trimmed.strip_prefix("b/").unwrap_or(trimmed).to_string();
                current_file = Some(path.replace('\\', "/"));
            }
            continue;
        }
        if let Some(rest) = raw.strip_prefix("@@ ") {
            if let Some(plus_part) = rest.split_whitespace().find(|tok| tok.starts_with('+')) {
                let num_str = plus_part
                    .trim_start_matches('+')
                    .split(',')
                    .next()
                    .unwrap_or("0");
                next_line = num_str.parse::<u32>().unwrap_or(0);
                in_hunk = true;
            }
            continue;
        }
        if !in_hunk {
            continue;
        }
        if let Some(added) = raw.strip_prefix('+') {
            if let Some(path) = &current_file {
                if next_line > 0 {
                    files
                        .entry(path.clone())
                        .or_default()
                        .insert(next_line, added.to_string());
                }
            }
            next_line = next_line.saturating_add(1);
        } else if raw.starts_with(' ') {
            next_line = next_line.saturating_add(1);
        }
    }
    files
}

fn check_commits(
    root: &Path,
    range: &str,
    expected_email: Option<&str>,
) -> std::result::Result<(usize, Vec<CheckFinding>), CheckError> {
    let raw = git_output(
        root,
        &[
            "log",
            range,
            "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e",
        ],
    )
    .map_err(|e| CheckError::Refused(format!("git log {range} failed: {e}")))?;

    let ai_re = Regex::new(
        r"(?im)^\s*(?:co-authored-by:\s*.*(?:claude|anthropic|cursor|copilot|devin|openai|gpt|gemini|noreply@anthropic\.com|noreply@openai\.com)|generated[- ]by:\s*\S+|generated\s+with\s+\S+)",
    )
    .ok();
    let expected = expected_email
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut checked = 0usize;
    let mut findings = Vec::new();
    for rec in raw.split('\x1e') {
        let rec = rec.trim();
        if rec.is_empty() {
            continue;
        }
        let parts: Vec<&str> = rec.splitn(6, '\x1f').collect();
        if parts.len() < 6 {
            continue;
        }
        checked += 1;
        let sha_short = parts[0].chars().take(10).collect::<String>();
        let author_email = parts[2].trim();
        let committer_email = parts[4].trim();
        let body = parts[5];

        if let Some(exp) = &expected {
            if author_email.to_ascii_lowercase() != *exp {
                findings.push(CheckFinding {
                    category: "commits".into(),
                    path: sha_short.clone(),
                    line: 0,
                    kind: "author_email_mismatch".into(),
                    snippet: format!("author email `{author_email}` != `{exp}`"),
                });
            }
            if committer_email.to_ascii_lowercase() != *exp {
                findings.push(CheckFinding {
                    category: "commits".into(),
                    path: sha_short.clone(),
                    line: 0,
                    kind: "committer_email_mismatch".into(),
                    snippet: format!("committer email `{committer_email}` != `{exp}`"),
                });
            }
        }
        if let Some(re) = &ai_re {
            for m in re.find_iter(body) {
                findings.push(CheckFinding {
                    category: "commits".into(),
                    path: sha_short.clone(),
                    line: 0,
                    kind: "ai_credit_trailer".into(),
                    snippet: m.as_str().trim().chars().take(160).collect(),
                });
            }
        }
    }
    Ok((checked, findings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn git(root: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn parses_added_lines_with_unified_zero() {
        let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,0 +2,2 @@
+let a = 1;
+let b = 2;
@@ -10 +12,0 @@
-removed();
diff --git a/gone.rs b/gone.rs
--- a/gone.rs
+++ /dev/null
@@ -1 +0,0 @@
-bye();
";
        let parsed = parse_added_lines(diff);
        assert_eq!(parsed.len(), 1);
        let rs = parsed.get("src/lib.rs").expect("src/lib.rs");
        assert_eq!(rs.get(&2).map(String::as_str), Some("let a = 1;"));
        assert_eq!(rs.get(&3).map(String::as_str), Some("let b = 2;"));
    }

    #[test]
    fn check_flags_added_defects_and_passes_clean_diff() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        git(root, &["init", "-q", "-b", "main"]);
        git(root, &["config", "user.name", "Test User"]);
        git(root, &["config", "user.email", "test@example.com"]);
        fs::create_dir_all(root.join("src")).expect("src");
        fs::write(root.join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").expect("lib");
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "initial"]);

        let clean = run_check(
            root,
            &CheckOpts {
                base: Some("HEAD".into()),
                staged: false,
                committed_only: false,
                check_commits: false,
                expected_email: None,
                skip_panics: false,
                skip_secrets: false,
                skip_hygiene: false,
                skip_xss: false,
                skip_unsafe: false,
                skip_gate_bypass: false,
            },
        )
        .expect("clean check");
        assert!(clean.ok);
        assert_eq!(clean.findings_total, 0);

        // Introduce panic, secret, hygiene path, XSS sink, and gate bypass on new lines.
        let fake_key = format!("AIza{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r");
        let fake_home = format!("/{}/{}/project", "Users", "private_person");
        fs::write(
            root.join("src/lib.rs"),
            "pub fn ok() -> u8 { 1 }\npub fn boom(v: Option<u8>) -> u8 { v.unwrap() }\n",
        )
        .expect("lib");
        fs::write(
            root.join("cfg.txt"),
            format!("key={fake_key}\npath={fake_home}\n"),
        )
        .expect("cfg");
        fs::create_dir_all(root.join("web")).expect("web");
        fs::write(root.join("web/app.ts"), "el.innerHTML = userInput;\n").expect("ts");
        fs::create_dir_all(root.join("scripts")).expect("scripts");
        fs::write(root.join("scripts/check.sh"), "cargo test || true\n").expect("sh");

        let bad = run_check(
            root,
            &CheckOpts {
                base: Some("HEAD".into()),
                staged: false,
                committed_only: false,
                check_commits: false,
                expected_email: None,
                skip_panics: false,
                skip_secrets: false,
                skip_hygiene: false,
                skip_xss: false,
                skip_unsafe: false,
                skip_gate_bypass: false,
            },
        )
        .expect("bad check");
        assert!(!bad.ok);
        assert_eq!(bad.counts.panics, 1, "{bad:?}");
        assert_eq!(bad.counts.secrets, 1, "{bad:?}");
        assert_eq!(bad.counts.hygiene, 1, "{bad:?}");
        assert_eq!(bad.counts.xss_sinks, 1, "{bad:?}");
        assert_eq!(bad.counts.gate_bypasses, 1, "{bad:?}");
        assert!(bad
            .findings
            .iter()
            .filter(|f| f.category == "secrets")
            .all(|f| !f.snippet.contains(&fake_key)));
        assert!(bad
            .findings
            .iter()
            .filter(|f| f.category == "hygiene")
            .all(|f| !f.snippet.contains("private_person")));
    }

    #[test]
    fn check_commits_flags_email_mismatch_and_trailer() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        git(root, &["init", "-q", "-b", "main"]);
        git(root, &["config", "user.name", "Owner"]);
        git(root, &["config", "user.email", "owner@example.com"]);
        fs::write(root.join("a.txt"), "one\n").expect("a");
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "base"]);

        fs::write(root.join("a.txt"), "two\n").expect("a");
        git(root, &["add", "."]);
        let trailer = format!(
            "{}: Bot <bot@noreply.{}>",
            "Co-Authored-By", "anthropic.com"
        );
        git(
            root,
            &[
                "-c",
                "user.email=wrong@example.com",
                "commit",
                "-q",
                "-m",
                &format!("change\n\n{trailer}"),
            ],
        );

        let report = run_check(
            root,
            &CheckOpts {
                base: Some("HEAD~1".into()),
                staged: false,
                committed_only: true,
                check_commits: true,
                expected_email: Some("owner@example.com".into()),
                skip_panics: false,
                skip_secrets: false,
                skip_hygiene: false,
                skip_xss: false,
                skip_unsafe: false,
                skip_gate_bypass: false,
            },
        )
        .expect("commit check");
        assert!(!report.ok);
        assert_eq!(report.commits_checked, 1);
        assert!(report.counts.commits >= 2, "{report:?}");
    }
}
