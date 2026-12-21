//! The Pareto gate. A change passes when security hard floors hold (`band = 0`),
//! quality checks pass, one axis improves beyond its noise band (including
//! Cleanliness/Enabler Credit in audit mode), and no axis regresses beyond its band.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Movement {
    Improved,
    Regressed,
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quality {
    Pass,
    Fail,
    Unmeasured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityStatus {
    Pass,
    Fail,
    Unmeasured,
}

impl SecurityStatus {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unmeasured => "unmeasured",
        }
    }
}

/// Structured Fair Noise-Banded Multi-Axis Pareto summary returned with a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ParetoSummary {
    pub improved_axes: Vec<String>,
    pub held_axes: Vec<String>,
    pub within_band_axes: Vec<String>,
    pub cleanliness_credits: Vec<String>,
    pub security: String,
    pub hard_floor_failures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Pass { improved: Vec<String> },
    Fail { reasons: Vec<String> },
    CannotJudge { reasons: Vec<String> },
}

impl Verdict {
    pub fn code(&self) -> u8 {
        match self {
            Self::Pass { .. } => 0,
            Self::Fail { .. } => 1,
            Self::CannotJudge { .. } => 2,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Pass { .. } => "pass",
            Self::Fail { .. } => "fail",
            Self::CannotJudge { .. } => "cannot_judge",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Compared {
    pub id: String,
    pub axis: String,
    pub higher: bool,
    pub quality_check: bool,
    pub security_check: bool,
    pub hard_floor: bool,
    pub enabler: bool,
    pub shadow: bool,
    pub base: Option<f64>,
    pub head: Option<f64>,
    pub base_band: f64,
    pub head_band: f64,
    pub noisy: bool,
    /// `measured`, `cache`, or `unmeasured` on each side.
    pub base_src: String,
    pub head_src: String,
}

/// What the gate is judging. `Audit` is today's rule and the default: every
/// metric gates and one axis must improve. `Build` judges a feature build,
/// which adds code on purpose: the metrics in `report_only` (the config's
/// `report_only_in_build`) are shown but not judged, and the build passes when
/// quality holds and nothing that gates regressed or went unmeasured.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum GateMode {
    #[default]
    Audit,
    Build {
        report_only: BTreeSet<String>,
    },
}

impl GateMode {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Build { .. } => "build",
        }
    }

    /// False for a metric this mode reports without judging.
    pub fn gates(&self, id: &str) -> bool {
        match self {
            Self::Audit => true,
            Self::Build { report_only } => !report_only.contains(id),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GateInput {
    pub same_machine: bool,
    pub metrics: Vec<Compared>,
}

/// `band = max(spread, percent% of the baseline, tolerance)`. Counts use 0.
pub fn noise_band(spread: f64, baseline: f64, tolerance: f64, percent: f64, counted: bool) -> f64 {
    if counted {
        return 0.0;
    }
    let share = baseline.abs() * (percent / 100.0);
    spread.max(share).max(tolerance).max(0.0)
}

pub fn movement(base: f64, head: f64, band: f64, higher: bool) -> Movement {
    let delta = if higher { head - base } else { base - head };
    if delta > band {
        Movement::Improved
    } else if delta < -band {
        Movement::Regressed
    } else {
        Movement::Unchanged
    }
}

fn measured(src: &str, value: Option<f64>) -> bool {
    matches!(src, "measured" | "cache") && value.is_some()
}

fn quality_value_passes(higher: bool, value: f64) -> bool {
    if higher {
        value >= 1.0
    } else {
        value <= 0.0
    }
}

pub fn judge(input: &GateInput) -> Verdict {
    judge_detailed(input, &GateMode::Audit).0
}

#[cfg(test)]
pub fn judge_in(input: &GateInput, mode: &GateMode) -> Verdict {
    judge_detailed(input, mode).0
}

/// Evaluates security hard floors (`band = 0`, non-tradable) before quality and
/// multi-axis Pareto comparisons, returning both the verdict and structured summary.
pub fn judge_detailed(input: &GateInput, mode: &GateMode) -> (Verdict, ParetoSummary) {
    if !input.same_machine {
        return (
            Verdict::CannotJudge {
                reasons: vec!["different machines".to_string()],
            },
            ParetoSummary {
                security: SecurityStatus::Unmeasured.name().to_string(),
                ..ParetoSummary::default()
            },
        );
    }

    let mut security = SecurityStatus::Pass;
    let mut hard_floor_failures: Vec<String> = Vec::new();
    let mut quality = Quality::Pass;
    let mut saw_quality = false;
    let mut clean_improved: BTreeSet<String> = BTreeSet::new();
    let mut clean_regressed: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut within_band_axes: BTreeSet<String> = BTreeSet::new();
    let mut cleanliness_credits: Vec<String> = Vec::new();
    let mut noisy_improved = false;
    let mut noisy_regressed = false;
    let mut axis_measured: BTreeSet<String> = BTreeSet::new();
    let mut axis_seen: BTreeSet<String> = BTreeSet::new();
    let mut lost: Vec<String> = Vec::new();

    for metric in &input.metrics {
        let is_floor = metric.hard_floor || metric.security_check;
        if metric.shadow && !is_floor {
            continue;
        }
        // Hard-floor / security metrics can never be deferred by `--mode build`.
        if !is_floor && !mode.gates(&metric.id) {
            continue;
        }
        if metric.shadow {
            continue;
        }
        axis_seen.insert(metric.axis.clone());
        let base_ok = measured(&metric.base_src, metric.base);
        let head_ok = measured(&metric.head_src, metric.head);

        if is_floor {
            if !head_ok {
                if base_ok || metric.security_check {
                    security = SecurityStatus::Fail;
                    hard_floor_failures.push(format!("{} (unmeasured on head)", metric.id));
                }
                continue;
            }
            if metric.security_check {
                if let Some(value) = metric.head {
                    if !quality_value_passes(metric.higher, value) {
                        security = SecurityStatus::Fail;
                        hard_floor_failures.push(metric.id.clone());
                        continue;
                    }
                }
            }
            if base_ok {
                axis_measured.insert(metric.axis.clone());
                let base = metric.base.unwrap_or(0.0);
                let head = metric.head.unwrap_or(0.0);
                // Hard floors always enforce a strict zero band, even when `noisy = true`.
                match movement(base, head, 0.0, metric.higher) {
                    Movement::Regressed => {
                        security = SecurityStatus::Fail;
                        hard_floor_failures.push(metric.id.clone());
                    }
                    Movement::Improved => {
                        clean_improved.insert(metric.axis.clone());
                        if metric.enabler {
                            cleanliness_credits.push(metric.id.clone());
                        }
                    }
                    Movement::Unchanged => {}
                }
            }
            continue;
        }

        if base_ok && !head_ok {
            lost.push(metric.id.clone());
        }

        if metric.quality_check {
            saw_quality = true;
            if !head_ok {
                // An unmeasured check never hides one that failed.
                if quality != Quality::Fail {
                    quality = Quality::Unmeasured;
                }
            } else if let Some(value) = metric.head {
                if !quality_value_passes(metric.higher, value) {
                    quality = Quality::Fail;
                }
            }
        }

        if base_ok && head_ok {
            axis_measured.insert(metric.axis.clone());
            let base = metric.base.unwrap_or(0.0);
            let head = metric.head.unwrap_or(0.0);
            let band = metric.base_band.max(metric.head_band);
            match movement(base, head, band, metric.higher) {
                Movement::Improved => {
                    if metric.noisy {
                        noisy_improved = true;
                    } else {
                        clean_improved.insert(metric.axis.clone());
                        if metric.enabler {
                            cleanliness_credits.push(metric.id.clone());
                        }
                    }
                }
                Movement::Regressed => {
                    if metric.noisy {
                        noisy_regressed = true;
                    } else {
                        clean_regressed
                            .entry(metric.axis.clone())
                            .or_default()
                            .push(metric.id.clone());
                    }
                }
                Movement::Unchanged => {
                    if (head - base).abs() > f64::EPSILON {
                        within_band_axes.insert(metric.axis.clone());
                    }
                }
            }
        }
    }

    let mut held_axes: Vec<String> = axis_measured
        .iter()
        .filter(|axis| {
            !clean_improved.contains(*axis)
                && !clean_regressed.contains_key(*axis)
                && !within_band_axes.contains(*axis)
        })
        .cloned()
        .collect();
    held_axes.sort();
    cleanliness_credits.sort();
    cleanliness_credits.dedup();
    let improved_axes: Vec<String> = clean_improved.iter().cloned().collect();
    let summary = ParetoSummary {
        improved_axes: improved_axes.clone(),
        held_axes,
        within_band_axes: within_band_axes.into_iter().collect(),
        cleanliness_credits,
        security: security.name().to_string(),
        hard_floor_failures: hard_floor_failures.clone(),
    };

    // Security hard floor is non-tradable and evaluated strictly before quality and Pareto.
    if security == SecurityStatus::Fail {
        return (
            Verdict::Fail {
                reasons: vec![format!(
                    "security floor violated: {}",
                    hard_floor_failures.join(", ")
                )],
            },
            summary,
        );
    }

    if saw_quality && quality == Quality::Fail {
        return (
            Verdict::Fail {
                reasons: vec!["quality checks failed".to_string()],
            },
            summary,
        );
    }

    if !clean_regressed.is_empty() {
        let mut reasons = Vec::new();
        for (axis, ids) in &clean_regressed {
            reasons.push(format!("{axis} regressed ({})", ids.join(", ")));
        }
        return (Verdict::Fail { reasons }, summary);
    }

    // A metric the base measured and the head did not (a timeout, a crash, a
    // missing tool, a removed metric) could be hiding a regression, even when
    // a sibling on the same axis was measured.
    if !lost.is_empty() {
        return (
            Verdict::CannotJudge {
                reasons: vec![format!(
                    "measured on base, not on head: {}",
                    lost.join(", ")
                )],
            },
            summary,
        );
    }

    let mut unmeasured_axes = Vec::new();
    for axis in &axis_seen {
        if !axis_measured.contains(axis) {
            unmeasured_axes.push(axis.clone());
        }
    }

    if saw_quality && quality == Quality::Unmeasured {
        return (
            Verdict::CannotJudge {
                reasons: vec!["quality checks were not measured".to_string()],
            },
            summary,
        );
    }
    if noisy_regressed {
        return (
            Verdict::CannotJudge {
                reasons: vec!["a noisy row regressed; it cannot decide the gate".to_string()],
            },
            summary,
        );
    }
    if !unmeasured_axes.is_empty() && clean_improved.is_empty() {
        return (
            Verdict::CannotJudge {
                reasons: vec![format!("unmeasured: {}", unmeasured_axes.join(", "))],
            },
            summary,
        );
    }
    if !unmeasured_axes.is_empty() {
        return (
            Verdict::CannotJudge {
                reasons: vec![format!("unmeasured: {}", unmeasured_axes.join(", "))],
            },
            summary,
        );
    }
    // A feature build is not asked to improve anything, only to make nothing that gates worse.
    if clean_improved.is_empty() && matches!(mode, GateMode::Build { .. }) {
        return (
            Verdict::Pass {
                improved: Vec::new(),
            },
            summary,
        );
    }
    if clean_improved.is_empty() {
        if noisy_improved {
            return (
                Verdict::CannotJudge {
                    reasons: vec!["the only improvement is a noisy row".to_string()],
                },
                summary,
            );
        }
        return (
            Verdict::Fail {
                reasons: vec!["no axis improved beyond noise".to_string()],
            },
            summary,
        );
    }

    (
        Verdict::Pass {
            improved: improved_axes,
        },
        summary,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        judge, judge_in, movement, noise_band, Compared, GateInput, GateMode, Movement, Verdict,
    };

    fn row(
        id: &str,
        axis: &str,
        higher: bool,
        base: f64,
        head: f64,
        band: f64,
        quality: bool,
    ) -> Compared {
        Compared {
            id: id.into(),
            axis: axis.into(),
            higher,
            quality_check: quality,
            security_check: false,
            hard_floor: false,
            enabler: false,
            shadow: false,
            base: Some(base),
            head: Some(head),
            base_band: band,
            head_band: band,
            noisy: false,
            base_src: "measured".into(),
            head_src: "measured".into(),
        }
    }

    fn gate(metrics: Vec<Compared>) -> Verdict {
        judge(&GateInput {
            same_machine: true,
            metrics,
        })
    }

    #[test]
    fn noise_band_uses_the_widest_term_and_counts_have_none() {
        assert_eq!(noise_band(1.0, 100.0, 0.0, 5.0, false), 5.0);
        assert_eq!(noise_band(9.0, 100.0, 0.0, 5.0, false), 9.0);
        assert_eq!(noise_band(1.0, 100.0, 7.0, 5.0, false), 7.0);
        assert_eq!(noise_band(9.0, 100.0, 7.0, 5.0, true), 0.0);
    }

    #[test]
    fn movement_is_strictly_beyond_the_band() {
        assert_eq!(movement(100.0, 106.0, 5.0, true), Movement::Improved);
        assert_eq!(movement(100.0, 105.0, 5.0, true), Movement::Unchanged);
        assert_eq!(movement(100.0, 94.0, 5.0, true), Movement::Regressed);
        assert_eq!(movement(100.0, 90.0, 5.0, false), Movement::Improved);
        assert_eq!(movement(100.0, 110.0, 5.0, false), Movement::Regressed);
        assert_eq!(movement(3.0, 2.0, 0.0, false), Movement::Improved);
        assert_eq!(movement(3.0, 3.0, 0.0, false), Movement::Unchanged);
    }

    #[test]
    fn pass_fail_and_cannot_judge() {
        let pass = gate(vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            row("bytes", "size", false, 100.0, 90.0, 0.0, false),
        ]);
        assert!(matches!(pass, Verdict::Pass { .. }));

        let within = gate(vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            row("lat", "speed", false, 100.0, 104.0, 5.0, false),
        ]);
        assert!(matches!(within, Verdict::Fail { .. }));

        let regress = gate(vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            row("lat", "speed", false, 100.0, 120.0, 5.0, false),
            row("bytes", "size", false, 100.0, 80.0, 0.0, false),
        ]);
        assert!(matches!(regress, Verdict::Fail { .. }));

        let quality = gate(vec![row("fmt", "quality", true, 1.0, 0.0, 0.0, true)]);
        assert!(matches!(quality, Verdict::Fail { .. }));

        let mut missing = row("lat", "speed", false, 100.0, 80.0, 5.0, false);
        missing.head = None;
        missing.head_src = "unmeasured".into();
        let judged = gate(vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            missing,
        ]);
        assert!(matches!(judged, Verdict::CannotJudge { .. }));

        let other = judge(&GateInput {
            same_machine: false,
            metrics: vec![row("bytes", "size", false, 10.0, 9.0, 0.0, false)],
        });
        assert!(matches!(other, Verdict::CannotJudge { .. }));
    }

    #[test]
    fn noisy_and_shadow_do_not_grant_a_pass() {
        let mut noisy = row("lat", "speed", false, 100.0, 80.0, 5.0, false);
        noisy.noisy = true;
        let judged = gate(vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            noisy,
        ]);
        assert!(matches!(judged, Verdict::CannotJudge { .. }));

        let mut shadow = row("todo", "anti_fragility", false, 5.0, 1.0, 0.0, false);
        shadow.shadow = true;
        let judged = gate(vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            shadow,
        ]);
        assert!(matches!(judged, Verdict::Fail { .. }));
    }

    #[test]
    fn a_metric_measured_on_base_and_lost_on_head_withholds_judgement() {
        // A hang that times out on head must not hide behind a sibling on the same axis.
        let mut hung = row(
            "smoke_failed",
            "anti_fragility",
            false,
            0.0,
            0.0,
            0.0,
            false,
        );
        hung.head = None;
        hung.head_src = "unmeasured".into();
        let judged = gate(vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            row(
                "panic_count",
                "anti_fragility",
                false,
                10.0,
                5.0,
                0.0,
                false,
            ),
            hung,
        ]);
        assert!(
            matches!(judged, Verdict::CannotJudge { ref reasons } if reasons.iter().any(|r| r.contains("smoke_failed"))),
            "{judged:?}"
        );
    }

    #[test]
    fn a_failed_quality_check_is_not_downgraded_by_an_unmeasured_one() {
        let mut missing = row("clippy_ok", "quality", true, 1.0, 1.0, 0.0, true);
        missing.head = None;
        missing.head_src = "unmeasured".into();
        // Failing on both sides, so it is not a regression: only the quality rule can fail it.
        let judged = gate(vec![
            row("fmt", "quality", true, 0.0, 0.0, 0.0, true),
            missing,
            row("bytes", "size", false, 100.0, 90.0, 0.0, false),
        ]);
        assert!(matches!(judged, Verdict::Fail { .. }), "{judged:?}");
    }

    /// `crate_bytes` is the one metric marked `report_only_in_build`.
    fn grew(id: &str, axis: &str, base: f64, head: f64) -> Compared {
        row(id, axis, false, base, head, 0.0, false)
    }

    fn build() -> GateMode {
        GateMode::Build {
            report_only: ["crate_bytes".to_string()].into_iter().collect(),
        }
    }

    fn gate_in(mode: GateMode, metrics: Vec<Compared>) -> Verdict {
        judge_in(
            &GateInput {
                same_machine: true,
                metrics,
            },
            &mode,
        )
    }

    #[test]
    fn a_feature_build_that_only_grew_passes_in_build_mode_and_fails_in_audit_mode() {
        let feature = vec![
            row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
            grew("crate_bytes", "size", 1000.0, 1200.0),
            row("build_s", "speed", false, 100.0, 101.0, 5.0, false),
        ];
        assert!(
            matches!(gate_in(build(), feature.clone()), Verdict::Pass { .. }),
            "build"
        );
        assert!(
            matches!(gate_in(GateMode::Audit, feature), Verdict::Fail { .. }),
            "audit"
        );
    }

    #[test]
    fn build_mode_still_gates_quality_and_every_other_metric() {
        let quality = gate_in(
            build(),
            vec![
                row("fmt", "quality", true, 1.0, 0.0, 0.0, true),
                grew("crate_bytes", "size", 1000.0, 1200.0),
            ],
        );
        assert!(matches!(quality, Verdict::Fail { .. }), "{quality:?}");

        let slower = gate_in(
            build(),
            vec![
                row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
                grew("crate_bytes", "size", 1000.0, 1200.0),
                row("build_s", "speed", false, 100.0, 120.0, 5.0, false),
            ],
        );
        assert!(matches!(slower, Verdict::Fail { .. }), "{slower:?}");

        // A size metric that is not marked report-only still gates in build mode.
        let binary = gate_in(
            build(),
            vec![
                row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
                row("binary_bytes", "size", false, 100.0, 150.0, 5.0, false),
            ],
        );
        assert!(matches!(binary, Verdict::Fail { .. }), "{binary:?}");

        let mut hung = row("tests_failed", "quality", false, 0.0, 0.0, 0.0, false);
        hung.head = None;
        hung.head_src = "unmeasured".into();
        let lost = gate_in(
            build(),
            vec![row("fmt", "quality", true, 1.0, 1.0, 0.0, true), hung],
        );
        assert!(matches!(lost, Verdict::CannotJudge { .. }), "{lost:?}");
    }

    #[test]
    fn audit_mode_ignores_the_report_only_flag() {
        // Today's rule exactly: a size drop is still an improvement, a size growth a regression.
        let smaller = gate_in(
            GateMode::Audit,
            vec![
                row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
                grew("crate_bytes", "size", 1000.0, 900.0),
            ],
        );
        assert!(matches!(smaller, Verdict::Pass { .. }), "{smaller:?}");
    }

    #[test]
    fn boundary_equality_is_not_an_improvement() {
        assert_eq!(movement(10.0, 10.5, 0.5, true), Movement::Unchanged);
        assert_eq!(movement(10.0, 10.5001, 0.5, true), Movement::Improved);
    }

    #[test]
    fn security_hard_floor_uses_zero_band_and_cannot_be_traded_for_other_axes() {
        let mut sec = row("secret_hits", "security", false, 0.0, 1.0, 10.0, false);
        sec.hard_floor = true;
        sec.noisy = true;
        let (verdict, summary) = super::judge_detailed(
            &GateInput {
                same_machine: true,
                metrics: vec![
                    row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
                    row("speed_s", "speed", false, 100.0, 20.0, 5.0, false),
                    row("size_b", "size", false, 1000.0, 100.0, 5.0, false),
                    sec,
                ],
            },
            &GateMode::Audit,
        );
        assert_eq!(summary.security, "fail");
        assert!(
            matches!(verdict, Verdict::Fail { ref reasons } if reasons.iter().any(|r| r.contains("secret_hits"))),
            "{verdict:?}"
        );
    }

    #[test]
    fn security_hard_floor_missing_on_head_fails_immediately() {
        let mut sec = row("unsafe_count", "security", false, 0.0, 0.0, 0.0, false);
        sec.hard_floor = true;
        sec.head = None;
        sec.head_src = "unmeasured".into();
        let (verdict, summary) = super::judge_detailed(
            &GateInput {
                same_machine: true,
                metrics: vec![
                    row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
                    row("size_b", "size", false, 100.0, 50.0, 0.0, false),
                    sec,
                ],
            },
            &GateMode::Build {
                report_only: ["unsafe_count".to_string()].into_iter().collect(),
            },
        );
        assert_eq!(summary.security, "fail");
        assert!(
            matches!(verdict, Verdict::Fail { ref reasons } if reasons.iter().any(|r| r.contains("unsafe_count"))),
            "{verdict:?}"
        );
    }

    #[test]
    fn enabler_metric_earns_cleanliness_credit_in_audit_mode() {
        let mut cycles = row(
            "module_cycle_members",
            "anti_fragility",
            false,
            4.0,
            2.0,
            0.0,
            false,
        );
        cycles.enabler = true;
        let (verdict, summary) = super::judge_detailed(
            &GateInput {
                same_machine: true,
                metrics: vec![
                    row("fmt", "quality", true, 1.0, 1.0, 0.0, true),
                    row("speed_s", "speed", false, 100.0, 101.0, 5.0, false),
                    cycles,
                ],
            },
            &GateMode::Audit,
        );
        assert!(matches!(verdict, Verdict::Pass { .. }), "{verdict:?}");
        assert_eq!(summary.cleanliness_credits, vec!["module_cycle_members"]);
        assert_eq!(summary.within_band_axes, vec!["speed"]);
        assert_eq!(summary.security, "pass");
    }
}
