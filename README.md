# QPASSS

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

**QPASSS** (`v0.3.0`) helps you continuously improve **Quality**, **Performance**, **Anti-fragility**, **Speed**, **Size**, and **Security** on any codebase — locally, offline, with or without CI.

In plain English, a **Pareto gate** checks two simple rules before a change passes:
1. At least one metric gets genuinely better (bigger than normal measurement noise) — or you pass `--mode build` for a feature branch where holding steady is fine.
2. Nothing else gets worse — and **Security is a hard floor** (`band = 0`) that can never be traded away for speed, size, or convenience.

## Two Ways to Use QPASSS

1. **2-Second Pre-Push Diff Check (`qpass check`)** — works in any Git repo with **no config file**. Scans only your new or changed lines for leaked secrets, personal paths, AI-credit trailers, Rust panics, `unsafe` code, XSS sinks, CI bypasses (`|| true`, `--no-verify`, silent `exit 0` skips), and optional commit-email checks.
2. **Full 6-Axis Pareto Audit & Gate (`qpass init` / `run` / `gate`)** — sets up `qpass.toml`, finds bloat/structural/security wins, measures before and after, and gives you an objective pass/fail gate.

```text
  [Fast Loop]   qpass check --base origin/main --human    # ~1–2 s before pushing

  [Full Loop]   qpass init                                # auto-detects Rust/Python/Node/Go/Make
                qpass run --pass daily --lead iter-1      # run 1: baseline
                ... audit, simplify, fix ...
                qpass run --pass daily --lead iter-1      # run 2: measure after changes
                qpass gate --base previous --head latest  # objective 6-axis Pareto verdict
```

## Cross-Family Companion: Claudversarial

Pair QPASSS with **[Claudversarial](https://github.com/grantoverton/claudversarial)** for read-only adversarial code audits that catch hidden sabotage, silent capability caps, and shortcuts left by Claude (and other AI models).

> **Important:** Run `claudversarial` on an independent **non-Anthropic** model — never let Claude or Claude Code grade its own homework. Once a finding is confirmed, lock it into QPASSS permanently as a Layer A static check + Layer B runtime regression test so it can never silently come back.

## Install

From a checkout of this repository (requires Rust 1.85+):

```bash
cargo install --path .
```

That installs three equivalent binaries: `qpass`, `qpasss`, and `cargo-qpass` (`cargo qpass …`, `qpass …`, and `qpasss …` all accept the exact same flags).

## Quick Start

### Option 1: Instant Diff Check (Any Git Repo, Zero Config)

```bash
qpass check --base origin/main --human
qpass check --staged --human
qpass check --base origin/main --committed-only --check-commits --expected-email you@example.com --human
```

Exits `0` when clean, `1` when findings are detected, and `2` if the repo or ref cannot be inspected.

### Option 2: Full 6-Axis Pareto Gate

```bash
cd /path/to/repo
qpass init
qpass run --pass daily --lead iter-1        # baseline before changes
# ... fix a bug, remove bloat, speed up a hot path, or harden security ...
qpass run --pass daily --lead iter-1        # re-measure after changes
qpass gate --base previous --head latest --human
```

`qpass init` writes `qpass.toml` (never overwrites an existing file) and adds `.qpass/` to `.gitignore`. It auto-detects:

- **Rust (`Cargo.toml`):** `cargo fmt`, `cargo test`, `secret_hits`, `unsafe_count`, `gate_bypass_hits` (shadow), `hygiene_hits` (shadow), `panic_count`, `prod_test_dep_hits`, `dead_code_allow_hits`, `monolith_files`, `lockfile_duplicate_crates`, `crate_cycle_members`, `module_cycle_members`, `source_bytes`, and TODO shadow scan.
- **Node / JS / TS (`package.json`):** `npm test`, `secret_hits`, `xss_sink_hits` (hard floor), `gate_bypass_hits` (shadow), `hygiene_hits` (shadow), `source_bytes`, and TODO shadow scan.
- **Python (`pyproject.toml`):** `pytest`, `secret_hits`, `gate_bypass_hits` (shadow), `hygiene_hits` (shadow), `source_bytes`, and TODO shadow scan.
- **Go (`go.mod`):** `go vet`, `go test`, `secret_hits`, `gate_bypass_hits` (shadow), `hygiene_hits` (shadow), `source_bytes`, and TODO shadow scan.
- **Make / Generic:** `make test` (when a `test:` target exists) or placeholder `["true"]`, plus `secret_hits`, `gate_bypass_hits` (shadow), `hygiene_hits` (shadow), and `source_bytes`.

## Commands

Every command prints pretty JSON by default, `--json` for a single-line `qpass.cli.v1` envelope, or `--human` for a concise summary. Global flags `--root <PATH>` and `--offline` work everywhere.

```text
qpass check [--base REF] [--staged | --committed-only] [--check-commits] [--expected-email EMAIL]
            [--no-panics] [--no-secrets] [--no-hygiene] [--no-xss] [--no-unsafe] [--no-gate-bypass]
            [--root PATH] [--json | --human]
qpass init [--root PATH] [--json | --human]
qpass run [--pass daily|full] [--resume] [--fresh] [--budget-sec N] [--jobs N] [--tokens N]
          [--lead ID] [--hypothesis TEXT] [--offline] [--root PATH] [--json | --human]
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

`qpass gate` exits `0` pass, `1` fail, and `2` cannot judge. `--lead` also reads `QPASS_LEAD_FOR_ITERATION` and `[iteration].lead` in `qpass.toml` so every verdict ties back to one explicit owner.

## Built-In Native Measurements (`v0.3.0`, Zero Extra Tools)

| Category | Metrics | What They Catch |
| :--- | :--- | :--- |
| **Security hard floors** | `secret_hits`, `unsafe_count`, `xss_sink_hits` | API keys/tokens (Anthropic, OpenAI, AWS, Google `AIza`, Stripe live, GitHub, Slack, Hugging Face), JWTs, Bearer headers, `SECRET_KEY=`/`PRIVATE_KEY=`, PEM private keys, and `.ts.net` overlay hosts (always redacted as `<redacted:<rule>>`); non-test Rust `unsafe` and `allow(unsafe_code)`; web/UI `.innerHTML =`, `.outerHTML =`, `dangerouslySetInnerHTML`, `document.write`. |
| **Gate & hygiene** | `gate_bypass_hits`, `hygiene_hits` | `\|\| true`, `--no-verify`, `continue-on-error: true`, and silent missing-tool/skipped `exit 0` passes in CI scripts; leaked personal home/volume paths and AI-credit trailers (redacted in output). |
| **Anti-fragility & architecture** | `panic_count`, `dead_code_allow_hits`, `prod_test_dep_hits`, `monolith_files`, `crate_cycle_members`, `module_cycle_members` | Non-test `.unwrap()`/`.expect()`/`panic!()`, unconditional `allow(dead_code)`, test crates or `testing`/`test-util`/`mock` features leaking into normal `[dependencies]`, `>3,000`-line source monoliths, and crate/module dependency cycles. |
| **Size & coupling** | `source_bytes`, `file_count`, `lockfile_duplicate_crates`, `crate_edges`, `crate_fan_in_max`, `crate_fan_out_max`, `module_edges`, `todo` | Repo growth, multi-version duplicate crates in `Cargo.lock`, workspace coupling, and TODO/FIXME markers. |

Command plugins also support `exit_ok`, `exit_fail`, `wall`, `rss`, `regex`, `json`, and `artifact_bytes`. Failed commands report `wall`/`rss`/`artifact_bytes` as `unmeasured` (never `0.0`), and command wrappers can inspect `QPASS_MEASURING_BASE=1` so base-comparison fallbacks never fail open on `HEAD`.

## Fair Noise Bands, Enabler Credit & Custom Skills

- **Hard-floor `security` axis:** Always uses a `0.0` regression band (even when `noisy = true` or `--mode build`). Refuses `report_only_in_build = true` on security metrics and refuses `shadow = true` on `security_check` metrics.
- **Continuous metrics:** `band = max(spread, percent% of baseline, tolerance)` (default `5%`).
- **Cleanliness / Enabler credit:** Metrics marked `enabler = true` earn explicit `cleanliness_credits` when reduced with zero regressions and passing security/quality checks, so simplifying refactors pass `--mode audit` cleanly.
- **Expiring waivers:** `qpass.finding.v1` supports `waiver_expires` (`YYYY-MM-DD`); `qpass check-outputs` fails loudly once expired.
- **Custom repo skills:** Optionally wire repo-specific skills under `[skills]` (`sweep`, `fix`, `escalate_via`, `lesson`, `notes`) in `qpass.toml`, or use the bundled [`skill/qpass-audit/SKILL.md`](skill/qpass-audit/SKILL.md).

## Machine Detection & Compatibility

- Samples macOS performance/efficiency cores, unified memory, memory pressure, and `/usr/bin/time -l` peak RSS; on Linux, reads `/proc/<pid>/status` (`VmHWM`) and `/proc/pressure/memory`.
- Stores a **hostname-free** `same_machine` fingerprint (OS, arch, CPU model, RAM, core counts) so switching Wi-Fi/VPN hostnames never breaks local comparisons.
- Backward compatible with `qpass.config.v1` and `qpass.config.v2`, plus legacy `qpass.metrics.v1` / `qpass.state.v1` / `qpass.finding.v1` rows.
- `#![forbid(unsafe_code)]` across the entire crate.

## License

Licensed under **[MITNC-1.1](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)** (`MIT + No Capture License`, `LicenseRef-MITNC-1.1`) — see [`LICENSE`](./LICENSE). Free for individuals, startups, teams, and commercial use; reserves all rights (including text and data mining) against AI labs that train on public work while restricting public research or VIP-gating frontier capabilities. Not OSI-certified open source.
