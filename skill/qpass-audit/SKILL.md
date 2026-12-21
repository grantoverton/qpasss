---
name: qpass-audit
description: "Run a two-part 6-axis QPASSS continuous improvement and security audit on any repository (with or without CI): (1) systematic per-domain Pareto discovery hunting bloat, collapsible implicit state machines, duplicated logic, dead code, redundant serialization/allocations/locks, slow paths, and security boundary gaps; and (2) quantitative before/after gating via qpass init, qpass run, and qpass gate with a non-tradable security hard floor (band = 0), Cleanliness/Enabler credit, and LEAD_FOR_ITERATION tracking."
---

# QPASSS Audit (`cargo-qpass` v0.2.0+)

**QPASSS** extends 5-axis QPASS (**Quality**, **Performance**, **Anti-fragility**, **Speed**, **Size**) with a **non-tradable 6th axis: `security`** (`band = 0`, never tradable for Speed, Size, or convenience). It works locally and offline on any repository, with or without CI.

1. **Part 1 — Discovery Audit:** Sweep each domain in parallel read-only passes for bloat, implicit state machines, duplicated logic, dead code, redundant serialization/allocations/locks, slow build/runtime paths, and security/gate-integrity gaps.
2. **Part 2 — Quantitative Gate (`qpass init`, `qpass run`, `qpass gate`):** Prove before/after changes empirically with zero `security` regression, zero lost hard-floor metrics, passing quality checks, and Pareto improvement (or Cleanliness/Enabler credit in audit mode / hold in `--mode build`).

`audit_type` in `qpass.toml` is `software` (`model` and `ui` are reserved). See [README.md](../../README.md) and `qpass --help` for full CLI and schema details.

## Commands

`--json` prints `qpass.cli.v1`; `--human` prints a concise summary. Global flags `--root <PATH>` and `--offline` apply to any subcommand. `qpass gate` exits `0` pass, `1` fail, `2` cannot judge.

```text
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

## Workflow

### Part 2a — Initialize & Baseline

1. **Init (if needed).** Run `qpass init` to auto-detect the ecosystem and generate `qpass.toml` with the generic security baseline (`secret_hits`, `gate_bypass_hits` shadow, and on Rust `unsafe_count` + `enabler = true` structural metrics).
2. **Scope.** Run `qpass scope`. In a `daily` pass, unchanged scoped content is a no-op unless `--fresh` is set.
3. **Baseline run.** Run `qpass run --pass daily --lead <owner>` (or set `QPASS_LEAD_FOR_ITERATION` / `[iteration].lead`).

### Part 1 — Discovery Audit

4. **Per-domain sweep.**
   - Run `[skills].sweep` if configured, or brief read-only subagents per domain hunting:
     - Bloat & dead code, collapsible implicit state machines, duplicated logic, redundant serialization/allocations/locks, slow build/runtime paths.
     - Security & trust-boundary gaps: leaked credentials (`secret_hits`), unauthorized `unsafe` (`unsafe_count`), gate bypasses (`gate_bypass_hits`), missing auth/ACL/sandbox guards.
   - Log concrete findings via `qpass log append --kind finding` (include optional `waiver_expires` as `YYYY-MM-DD` for any temporary waiver).
5. **Disprove.** Run `qpass disprove --id <id>` to refute non-reproducible findings before implementing fixes.
6. **Route.** Run `qpass route`. Escalate any change touching `security_boundary`, `hard_floor_metric`, `gate_rule`, or `escalation_rule`.

### Part 2b — Apply & Quantitative Gate

7. **Fix & re-measure.** Apply routine improvements (or structural refactors targeting `enabler = true` metrics) and run `qpass run --pass daily --lead <owner>`.
8. **Gate.** Run `qpass gate --base previous --head latest [--mode audit|build]`.
   - Security hard floors always use `band = 0` (even when `noisy = true` or `--mode build`); a regression or unmeasured hard-floor metric on head is an immediate `FAIL`.
   - Audit mode credits `enabler = true` reductions cleanly when zero axes regress and security + quality pass.
9. **Verify.** Run `qpass check-outputs` (fails loudly on expired waivers or schema errors).

## Never

- Trade a `security` regression for Speed, Size, or convenience.
- Defer a `security` / hard-floor metric with `report_only_in_build = true` or shadow a `security_check`.
- Echo raw matched secrets into findings, logs, or reports (`secret_hits` redacts automatically).
- Treat an `unmeasured` metric as zero or as a pass.
- Compare runs from different machines (`same_machine` fingerprint mismatch) or different `audit_type`s.
- Auto-apply threshold or escalation-rule edits without `qpass replay` verification.
