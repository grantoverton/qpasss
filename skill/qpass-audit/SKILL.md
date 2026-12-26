---
name: qpass-audit
description: "Run a two-part 6-axis QPASSS continuous improvement and security audit on any repository (with or without CI): (1) fast pre-push diff scanning via qpass check; (2) systematic per-domain Pareto discovery hunting bloat, implicit state machines, duplicated logic, dead code, redundant serialization/locks, slow paths, and security boundary gaps; and (3) quantitative before/after gating via qpass init, qpass run, and qpass gate with a non-tradable security hard floor (band = 0), Layer A/B finding graduation, and cross-family claudversarial verification."
license: LicenseRef-MITNC-1.1
---

# QPASSS Audit (`cargo-qpass` v0.3.0+)

**QPASSS** extends 5-axis QPASS (**Quality**, **Performance**, **Anti-fragility**, **Speed**, **Size**) with a **non-tradable 6th axis: `security`** (`band = 0`, never tradable for Speed, Size, or convenience). It works locally and offline on any repository, with or without CI.

1. **Fast Pre-Push Check (`qpass check`):** Single-pass diff check on added lines only — catches secrets, personal paths, AI-credit trailers, Rust panics, `unsafe`, XSS sinks, CI bypasses, and optional commit-email mismatches in ~1–2 seconds with zero config.
2. **Part 1 — Discovery Audit:** Sweep each domain in parallel read-only passes hunting bloat, collapsible implicit state machines, duplicated logic, dead code, redundant serialization/allocations/locks, slow build/runtime paths, and trust-boundary gaps.
3. **Part 2 — Quantitative Pareto Gate (`qpass init`, `qpass run`, `qpass gate`):** Prove before/after changes empirically: at least one axis improves beyond normal noise (or Cleanliness/Enabler credit in audit mode / hold in `--mode build`), nothing regresses, and `security` never drops.

`audit_type` in `qpass.toml` is `software` (`model` and `ui` are reserved). See [README.md](../../README.md) and `qpass --help` for full CLI and schema details.

## Commands

`--json` prints `qpass.cli.v1`; `--human` prints a concise summary. Global flags `--root <PATH>` and `--offline` apply to any subcommand. `qpass` / `qpasss` / `cargo qpass` are interchangeable.

```text
qpass check [--base REF] [--staged | --committed-only] [--check-commits] [--expected-email EMAIL] [--human | --json]
qpass init [--root PATH] [--json | --human]
qpass run [--pass daily|full] [--resume] [--fresh] [--budget-sec N] [--jobs N] [--tokens N] [--lead ID] [--hypothesis TEXT] [--offline] [--json | --human]
qpass scope [--json | --human]
qpass measure [--axis AXIS] [--tier N] [--jobs N] [--offline] [--json | --human]
qpass gate --base <run-id>|previous --head <run-id>|latest [--mode audit|build] [--lead ID] [--json | --human]
qpass log append --kind finding|metrics
qpass log compact
qpass status [--json | --human]
qpass check-outputs [--json | --human]
qpass route [--facts FILE] [--json | --human]
qpass disprove --id <finding-id> [--json | --human]
qpass replay --candidate <thresholds.toml> [--json | --human]
qpass complain "<sentence>" [--session ID] [--project TAG] [--json | --human]
```

## Fast Pre-Push Check

Run before pushing any branch (works even if the repo has no `qpass.toml`):

```bash
qpass check --base origin/main --human
qpass check --base origin/main --committed-only --check-commits --expected-email you@example.com --human
```

Exits `0` clean, `1` findings, `2` invalid repo/ref.

## Layer A + Layer B Security Finding Graduation Rule

Every confirmed security finding, bypass, or gate-neutering bug **must graduate permanently** into both layers so it can never silently regress:

1. **Layer A (Tier-0 static check, `<1s`, zero network):**
   - Wire a deterministic check into `qpass.toml` (`axis = "security"`, `counted = true`, `band = 0`).
   - Pair it with a **synthetic failing unit test** proving the check catches the exact anti-pattern.
   - If a wrapper supports comparing older base commits, gate fallback-to-zero strictly behind `QPASS_MEASURING_BASE=1` (never fail open on `HEAD`).
2. **Layer B (targeted runtime regression test):**
   - Add a focused runtime regression test asserting the real boundary fails closed under attack or missing-config conditions.

## Threat-Model Baseline (6 Standing Trust Boundaries)

Verify every security review directly against live code and tests (never assume):

1. **Protected user data & backups:** write confinement, symlink/hardlink escape refusal (`O_NOFOLLOW`), no destructive overwrite without confirmation.
2. **Credentials & secrets:** zero leakage into prompts, logs, stdout, diffs, or tracked files; redact errors and zeroize secret buffers when feasible.
3. **State stores & configs:** atomic temp+`fsync`+rename writes, restrictive permissions (`0600`), fail-closed validation, consistent durability across sibling stores.
4. **Execution & sandbox boundaries:** OS sandboxes, cloud IMDS/link-local SSRF blocks (`169.254.0.0/16`, `fe80::/10`, redirect refusal), command guards, approval gates.
5. **Untrusted-data & instruction/data boundaries:** XML/content fencing, prompt-injection guards, CSP/XSS sanitizers (no unguarded `.innerHTML =`, `dangerouslySetInnerHTML`, or `document.write`).
6. **Network, multi-tenant & MCP/RPC boundaries:** explicit route auth/ACL classification, tenant/workspace scoping (no unscoped bypasses), read-only enforcement, CSRF/Origin checks.

## Six Automated Self-Audit Loops

Run periodically (daily, post-merge, or pre-release) to catch drift automatically:

1. **Forensics & Failure-Mode Loop:** Mine logs and CI traces for repeated errors, stuck loops, timeouts, and swallowed errors (`let _ =`, discarded `commit()`).
2. **Hot-Path & Cache Efficiency Loop:** Check prompt/cache prefix stability, blocking I/O on async threads, uncached regexes, and unnecessary allocations.
3. **Calibration / Shadow-vs-Reality Loop:** Track precision, false-positive rates, and fallback triggers on every classifier, judge, or shadow check.
4. **Dependency, Bloat & Supply-Chain Loop:** Audit `lockfile_duplicate_crates`, `prod_test_dep_hits`, ignored security advisories, binary/bundle growth, and unused deps.
5. **Stub & Structural-Debt Loop:** Track `panic_count`, `dead_code_allow_hits`, `crate_cycle_members`, `module_cycle_members`, `monolith_files` (`>3,000` lines), and stale flaky-test allowlists.
6. **Security, CI & Parity Loop:** Keep Layer A + Layer B checks green, enforce CI retry and wall-time budgets (track consecutive runner failures instead of silent `|| true`), classify every new route, and keep cross-OS sandbox behavior documented.

## Cross-Family Adversarial Verification (`claudversarial`)

Pair QPASSS with **[Claudversarial](https://github.com/grantoverton/claudversarial)** for periodic and pre-release cross-family audits:

- **Do NOT run `claudversarial` with Claude or Claude Code.** Always use an independent **non-Anthropic** frontier model so a model family never grades its own homework.
- Challenge every candidate finding against ADRs/docs/tests and separate actionable defects (**Bucket 1: Sabotage / Gate Neutering**, **Bucket 2: Negligence / Caps / Bias**) from **Bucket 3: Intentional Invariants**.
- Do not merge while any Bucket-1 or High Bucket-2 finding remains open; graduate surviving security findings into Layer A + Layer B immediately.

## 6-Axis PR Proof Table

Include this concise receipt in pull requests:

| Axis | Evidence |
| :--- | :--- |
| **Quality** | `<fmt, lint, unit/integration tests, qpass check>` |
| **Performance** | `<benchmark/latency/allocation delta or HOLD>` |
| **Anti-fragility** | `<panic_count, dead_code_allow_hits, cycles, monoliths>` |
| **Speed** | `<compile/CI/hot-path timing delta>` |
| **Size** | `<source_bytes, lockfile_duplicate_crates, bundle/binary delta>` |
| **Security (`band = 0`)** | `<secret_hits, unsafe_count, xss_sink_hits, gate_bypass_hits, Layer A/B tests>` |

## Workflow

1. **Init & baseline:** `qpass init`, `qpass scope`, `qpass run --pass daily --lead <owner>`.
2. **Discovery audit:** Run `[skills].sweep` (if configured) or read-only per-domain sweeps; log findings via `qpass log append --kind finding` (include optional `waiver_expires` as `YYYY-MM-DD`).
3. **Disprove & route:** Run `qpass disprove --id <id>` to refute false positives; run `qpass route` to escalate `security_boundary`, `hard_floor_metric`, `gate_rule`, or `escalation_rule` changes.
4. **Fix, check & gate:** Run `qpass check --base origin/main --human`, then `qpass run --pass daily --lead <owner>`, `qpass gate --base previous --head latest [--mode audit|build]`, and `qpass check-outputs`.

## Never

- Trade a `security` regression for Speed, Size, or convenience.
- Defer a `security` / hard-floor metric with `report_only_in_build = true` or shadow a `security_check`.
- Echo raw matched secrets or personal path segments into findings, logs, or reports.
- Treat an `unmeasured` metric as zero or as a pass.
- Compare runs from different machines (`same_machine` mismatch) or different `audit_type`s.
- Auto-apply threshold or escalation-rule edits without `qpass replay` verification.
