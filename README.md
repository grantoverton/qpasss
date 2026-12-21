# QPASSS

**QPASSS** (`cargo-qpass` v0.2.0) is a **two-part continuous improvement and security gating system** for **Quality**, **Performance**, **Anti-fragility**, **Speed**, **Size**, and **Security** (non-tradable 6th hard-floor axis, `band = 0`) that runs locally and offline on **any repository** — with or without CI.

1. **Part 1 — Discovery Audit (Finding Pareto Improvements):** A systematic per-domain code, architecture, and security audit that hunts bloat, implicit state machines that can be collapsed/simplified, duplicated logic, dead code, redundant serialization/allocations/locks, slow build/runtime paths, and trust-boundary gaps.
2. **Part 2 — Quantitative Gate (`qpass init`, `qpass run`, `qpass gate`):** Empirical before/after measurement proving that changes advance the Pareto frontier with zero regression on guarded metrics and zero regression on the non-tradable **`security`** hard floor.

> **Hard Floor Rule:** `security` is never tradable for Speed, Size, or convenience. Any `security` regression (`band = 0`, even when `noisy = true`), any `security_check` failure, or any hard-floor metric missing on head is an immediate `FAIL` — even under `--mode build`. `validate()` also refuses `report_only_in_build = true` on `security` / hard-floor metrics and `shadow = true` on `security_check` metrics.

## How the two halves work together

```text
  [1. Baseline]  qpass init && qpass run --pass daily --lead <owner>
        │
        ▼
  [2. Discovery] Part 1 audit (skill/qpass-audit + optional [skills].sweep)
        │         hunt bloat, state-machine sprawl, duplication, dead code,
        │         redundant serialization/allocations/locks, slow paths, security gaps
        ▼
  [3. Triage]    qpass disprove --id <id>   ──▶ refute non-reproducible findings
                 qpass route                ──▶ separate routine fixes vs. escalations
        │
        ▼
  [4. Gate]      apply fix ─▶ qpass run --pass daily --lead <owner>
                 qpass gate --base previous --head latest [--mode audit|build]
                 (security floor holds with band=0, quality passes,
                  >=1 axis improves beyond noise OR Cleanliness/Enabler credit, 0 regress)
```

- **Local-first, CI-optional:** Both the discovery audit (`skill/qpass-audit/`) and the quantitative gate (`qpass`) run completely offline on a developer checkout. CI integration is optional.
- **Any two runs or branches:** Once `.qpass/metrics.jsonl` holds at least two measured runs on the same machine, `qpass gate --base previous --head latest` — or `--base <run-id> --head <run-id>` — produces an objective pass/fail verdict.
- **Backwards-compatible schemas:** Accepts both `qpass.config.v1` and `qpass.config.v2`, and reads legacy `qpass.metrics.v1` / `qpass.state.v1` / `qpass.finding.v1` rows seamlessly (`#[serde(default)]` on v0.2.0 fields).

## Part 1 — Discovery Audit

The discovery half lives in [skill/qpass-audit/SKILL.md](skill/qpass-audit/SKILL.md) and pairs with the CLI's finding log, disproval, and routing commands. Rather than treating audits as passive test runs, Part 1 actively searches each domain of the repository for structural Pareto and security gains:

- **Bloat & dead code:** unused modules, unreachable branches, leftover shims, and oversized artifacts or dependencies.
- **Collapsible implicit state machines:** scattered boolean flags, ad-hoc phase variables, or multi-step invariants that can be collapsed into an explicit enum or simpler data flow.
- **Duplicated logic:** repeated validation, parsing, or error-handling paths that can be unified into one shared helper.
- **Redundant work:** unnecessary serialization/deserialization, extra clones or heap allocations, coarse or repeated locking, and redundant I/O or subprocess spawns.
- **Slow build & runtime paths:** heavy compile-time fan-out (`crate_edges`, `module_edges`, incremental rebuild cost) and hot-path bottlenecks.
- **Security & gate integrity:** leaked secrets, unauthorized `unsafe`, missing auth/sandbox checks, and CI bypass patterns (`|| true`, `--no-verify`, `continue-on-error: true`).

Candidate improvements are scored across the six QPASSS axes (**Quality**, **Performance**, **Anti-fragility**, **Speed**, **Size**, **Security**), logged as structured `qpass.finding.v1` records via `qpass log append --kind finding`, verified for reproducibility via `qpass disprove --id <finding-id>`, and routed via `qpass route`.

Repositories can optionally wire house skills in `qpass.toml` under `[skills]` (`sweep`, `fix`, `escalate_via`, `lesson`, `notes`), or run `skill/qpass-audit/SKILL.md` standalone on any codebase.

## Part 2 — Quantitative Gate

### Install

From a checkout of this repository:

```text
cargo install --path .
```

That installs two binaries, `qpass` and `cargo-qpass`. `cargo qpass …` and `qpass …` take the same arguments.

`audit_type` in `qpass.toml` names what is audited. `software` is implemented; `model` and `ui` are reserved (a config may name them, its metrics run, and the report notes the type is not implemented). Any other name is refused. Every log row carries its type, and the gate never compares rows of two types.

### Quick start in any repository

```text
cd /path/to/repo
qpass init
qpass run --pass daily --lead iter-1        # run 1: baseline before changes
# ... run Part 1 discovery audit and apply an improvement ...
qpass run --pass daily --lead iter-1        # run 2: measure after changes
qpass gate --base previous --head latest
```

`qpass init` writes `qpass.toml` (without overwriting an existing one) and ensures `.qpass/` is listed in `.gitignore`. Every ecosystem template includes a generic security baseline (`secret_hits` hard floor + `gate_bypass_hits` in shadow mode), and Rust adds `unsafe_count`, `crate_cycle_members`, `module_cycle_members`, and `enabler = true` on structural cleanliness metrics:

- `Cargo.toml` → Rust config (`cargo fmt`, `cargo test`, `secret_hits`, `unsafe_count`, `gate_bypass_hits` shadow, `panic_count`, `crate_cycle_members`, `module_cycle_members`, `source_bytes`, TODO shadow scan, plus optional commented `cargo deny check` hook)
- `pyproject.toml` → Python config (`pytest`, `secret_hits`, `gate_bypass_hits` shadow, `source_bytes`, TODO shadow scan, plus optional commented `pip-audit` hook)
- `package.json` → Node config (`npm test`, `secret_hits`, `gate_bypass_hits` shadow, `source_bytes`, TODO shadow scan, plus optional commented `npm audit --omit=dev` hook)
- `go.mod` → Go config (`go vet`, `go test`, `secret_hits`, `gate_bypass_hits` shadow, `source_bytes`, TODO shadow scan, plus optional commented `govulncheck` hook)
- `Makefile` → Make config (`make test` when a `test:` target exists, otherwise portable `["true"]`, plus `secret_hits` and `gate_bypass_hits` shadow)
- Anything else → generic config (`source_bytes`, `secret_hits`, `gate_bypass_hits` shadow, and `["true"]` placeholder)

## Commands

Every command prints pretty JSON by default, accepts `--json` for a single-line `qpass.cli.v1` envelope, or accepts `--human` for a concise human-readable summary. Global flags `--root <PATH>` and `--offline` work across commands. The gate exits `0` pass, `1` fail, and `2` cannot judge.

```text
qpass init [--root PATH] [--json | --human]
qpass run [--pass daily|full] [--resume] [--fresh] [--budget-sec N] [--jobs N] [--tokens N] [--lead ID] [--hypothesis TEXT] [--offline] [--root PATH] [--json | --human]
qpass scope [--root PATH] [--json | --human]
qpass measure [--axis AXIS] [--tier N] [--jobs N] [--offline] [--root PATH] [--json | --human]
qpass gate --base RUN|previous --head RUN|latest [--mode audit|build] [--lead ID] [--root PATH] [--json | --human]
qpass log append --kind finding|metrics    # one JSON object on stdin
qpass log compact [--root PATH] [--json | --human]
qpass status [--root PATH] [--json | --human]
qpass check-outputs [--root PATH] [--json | --human]
qpass route [--facts FILE] [--root PATH] [--json | --human]
qpass disprove --id FINDING [--root PATH] [--json | --human]
qpass replay --candidate thresholds.toml [--root PATH] [--json | --human]
qpass complain "SENTENCE" [--session ID] [--project TAG] [--root PATH] [--json | --human]
```

`--lead` also falls back to `QPASS_LEAD_FOR_ITERATION` and then `[iteration].lead` in `qpass.toml`, tying every Pareto verdict and state checkpoint to one explicit owner.

## What is measured (v0.2.0)

Native, with no extra tools:

- **Security hard-floor scanners:**
  - `secret_hits` — scans non-ignored text files (skipping lockfiles, binaries, and `[scope].secret_ignore` globs) for Anthropic/OpenAI/AWS/GitHub/Slack/HuggingFace keys, PEM private key headers, and private `.ts.net` hostnames. **Always redacts matched secrets** in returned snippets (`<redacted:<rule>>`).
  - `unsafe_count` — scans non-test Rust files (skipping paths matching `[scope].unsafe_allow` globs) using the balanced `#[cfg(test)]`-stripping lexer for `unsafe {`, `unsafe fn`, `unsafe impl`, `unsafe trait`, `unsafe extern`, and `allow(unsafe_code)`.
  - `gate_bypass_hits` — scans CI workflows and check scripts for `|| true`, `--no-verify`, and `continue-on-error: true` (configured `shadow = true` in `init` templates, promotable to a hard floor).
- **Structural & Pareto metrics:** `source_bytes`, `file_count`, `panic_count`, `todo`, `crate_edges`, `crate_fan_in_max`, `crate_fan_out_max`, `crate_cycle_members`, `module_edges`, `module_cycle_members`.
- **Command parsers:** `exit_ok`, `exit_fail`, `wall`, `rss`, `regex`, `json`, and `artifact_bytes`. `wall`, `rss`, and `artifact_bytes` of a failed command are `unmeasured`. JSON `null` values resolve as `unmeasured` (never `0.0`).
- **Base-commit wrapper convention:** Command-metric wrappers checking newly added scripts can inspect `QPASS_MEASURING_BASE=1` so they never fail open on `HEAD`.

## Fair Noise-Banded Multi-Axis Pareto & Enabler Credit

- Counts and all `hard_floor` / `security` metrics use a strict **`0.0` regression band**.
- Continuous timings and sizes use `band = max(spread, percent% of baseline, tolerance)` (percentage applies strictly to the baseline value, default 5%).
- **Cleanliness / Enabler Credit:** Metrics marked `enabler = true` (e.g., `panic_count`, `crate_cycle_members`, `module_cycle_members`) earn explicit `cleanliness_credits` in `GateReport.pareto` when strictly reduced with zero regressions and `security == pass` + `quality == pass`, letting simplifying refactors pass `--mode audit` cleanly.
- **Expiring waivers:** `qpass.finding.v1` supports optional `waiver_expires` (`YYYY-MM-DD`); `qpass run` notes expired waivers and `qpass check-outputs` rejects them loudly.

## Host detection and memory

On macOS, QPASS reads performance/efficiency cores (`hw.perflevel0.*`, `hw.perflevel1.*`), unified memory (`hw.memsize`), and memory pressure (`kern.memorystatus_vm_pressure_level`: 1 normal, 2 warning, 4 critical). Peak memory uses `/usr/bin/time -l`. Linux samples `/proc/<pid>/status` (`VmHWM`) and `/proc/pressure/memory`.

Each metrics row stores a hostname-free `same_machine` fingerprint hashing OS, architecture, CPU model/chip, memory, and CPU counts so Wi-Fi/VPN hostname changes never invalidate local comparisons.

## Routing

`[routing]` in `qpass.toml` defines file/line/crate limits, forbidden globs, and escalation rules against `git diff HEAD`, including `hard_floor_metric` escalation when hard-floor security metrics or scanners are touched. An empty diff routes as `none`.

## Layout

```text
src/bin/qpass.rs            user-facing binary
src/bin/cargo-qpass.rs      cargo subcommand
src/gate.rs                 6-axis hard-floor security + noise-banded Pareto + enabler credit
src/engine.rs               run loop, resume, lock, lead tracking, waiver expiry, record
src/machine.rs              hostname-free fingerprint, sysctl, job cap
src/process.rs              timeouts, wall time, peak RSS, cargo policy
src/natives.rs              Rust lexer, secret/unsafe/gate-bypass/panic/TODO scans, crate & module graphs
src/parse.rs                exit, wall, rss, regex, json, artifact_bytes
src/audit_type.rs           supported and reserved audit types
src/init.rs                 ecosystem detection, security-baseline templates, .gitignore management
src/lock.rs                 one run per checkout
src/config.rs               qpass.toml (v1 & v2 schemas)
skill/qpass-audit/SKILL.md  6-axis QPASSS discovery + gate skill
tests/fixtures/rust-tiny    Rust daily fixture
tests/fixtures/plain        command-plugin fixture
```

There is no `unsafe` code (`#![forbid(unsafe_code)]`). Licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
