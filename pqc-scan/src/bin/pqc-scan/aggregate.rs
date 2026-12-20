//! Multi-repository report and evidence aggregation (ADR-047).
//!
//! Consolidates one or more `pqc-scan --format json` reports and/or
//! `pqc-scan evidence` bundle directories into a single cross-repository view
//! (`text`, `json`, `html`, `csv`, or unified CycloneDX 1.6 `cbom`).
//!
//! Strictness rules match the rest of `pqc-scan`:
//! - Unreadable files, malformed JSON, or non-`pqc-scan` documents fail with a
//!   clear error (exit code 2).
//! - Inputs evaluated under different compliance profiles or `--as-of` dates
//!   are never silently conflated: each source keeps its own profile and date,
//!   and explicit warnings are recorded in the consolidated output.
//! - Output is deterministic (no generation timestamp, no random UUID) so two
//!   aggregations of the same inputs produce byte-identical artefacts.

use crate::cbom;
use crate::json::Json;
use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry as _};
use pqc_rules::StaticRegistry;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Versioned schema identifier for `pqc-scan aggregate --format json`.
pub(crate) const SCHEMA: &str = "pqc-scan-aggregate/1";

/// Tool name emitted in consolidated documents.
const TOOL_NAME: &str = "pqc-scan";

/// Maximum number of entries carried in the executive `topFindings` highlight.
const TOP_FINDINGS_LIMIT: usize = 50;

/// Output formats supported by `pqc-scan aggregate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AggregateFormat {
    /// Executive terminal table and summary.
    Text,
    /// Versioned machine-readable JSON (`pqc-scan-aggregate/1`), reusable with `--previous`.
    Json,
    /// Standalone zero-server HTML report with `@media print`.
    Html,
    /// Flat CSV with a leading `source` column.
    Csv,
    /// Unified CycloneDX 1.6 CBOM across all inputs.
    Cbom,
}

impl AggregateFormat {
    /// Parse a CLI `--format` value.
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "html" => Ok(Self::Html),
            "csv" => Ok(Self::Csv),
            "cbom" => Ok(Self::Cbom),
            other => Err(format!(
                "unknown format '{other}' for aggregate (expected text, json, html, csv or cbom)"
            )),
        }
    }
}

/// Kind of input passed to `pqc-scan aggregate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputKind {
    /// A `report.json` file emitted by `pqc-scan --format json`.
    JsonReport,
    /// An `evidence/` directory emitted by `pqc-scan evidence`.
    EvidenceBundle,
}

impl InputKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::JsonReport => "json-report",
            Self::EvidenceBundle => "evidence-bundle",
        }
    }
}

/// Verdict counters, covering every `pqc-scan` verdict plus `not-evaluated`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VerdictCounts {
    pub(crate) non_compliant: usize,
    pub(crate) undetermined: usize,
    pub(crate) recommendation_not_met: usize,
    pub(crate) transitional: usize,
    pub(crate) compliant: usize,
    pub(crate) not_applicable: usize,
    pub(crate) not_evaluated: usize,
}

impl VerdictCounts {
    fn increment(&mut self, verdict: Option<&str>) {
        match verdict {
            Some("non-compliant") => self.non_compliant = self.non_compliant.saturating_add(1),
            Some("undetermined") => self.undetermined = self.undetermined.saturating_add(1),
            Some("recommendation-not-met") => {
                self.recommendation_not_met = self.recommendation_not_met.saturating_add(1);
            }
            Some("transitional") => self.transitional = self.transitional.saturating_add(1),
            Some("compliant") => self.compliant = self.compliant.saturating_add(1),
            Some("not-applicable") => self.not_applicable = self.not_applicable.saturating_add(1),
            _ => self.not_evaluated = self.not_evaluated.saturating_add(1),
        }
    }

    fn add_assign(&mut self, other: &Self) {
        self.non_compliant = self.non_compliant.saturating_add(other.non_compliant);
        self.undetermined = self.undetermined.saturating_add(other.undetermined);
        self.recommendation_not_met = self
            .recommendation_not_met
            .saturating_add(other.recommendation_not_met);
        self.transitional = self.transitional.saturating_add(other.transitional);
        self.compliant = self.compliant.saturating_add(other.compliant);
        self.not_applicable = self.not_applicable.saturating_add(other.not_applicable);
        self.not_evaluated = self.not_evaluated.saturating_add(other.not_evaluated);
    }

    fn write_json(&self, json: &mut Json) {
        json.begin_object();
        json.key("non-compliant");
        json.number(as_u64(self.non_compliant));
        json.key("undetermined");
        json.number(as_u64(self.undetermined));
        json.key("recommendation-not-met");
        json.number(as_u64(self.recommendation_not_met));
        json.key("transitional");
        json.number(as_u64(self.transitional));
        json.key("compliant");
        json.number(as_u64(self.compliant));
        json.key("not-applicable");
        json.number(as_u64(self.not_applicable));
        json.key("not-evaluated");
        json.number(as_u64(self.not_evaluated));
        json.end_object();
    }
}

/// Severity counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SeverityCounts {
    pub(crate) critical: usize,
    pub(crate) high: usize,
    pub(crate) medium: usize,
    pub(crate) low: usize,
    pub(crate) informational: usize,
}

impl SeverityCounts {
    fn increment(&mut self, severity: &str) {
        match severity {
            "critical" => self.critical = self.critical.saturating_add(1),
            "high" => self.high = self.high.saturating_add(1),
            "medium" => self.medium = self.medium.saturating_add(1),
            "low" => self.low = self.low.saturating_add(1),
            _ => self.informational = self.informational.saturating_add(1),
        }
    }

    fn add_assign(&mut self, other: &Self) {
        self.critical = self.critical.saturating_add(other.critical);
        self.high = self.high.saturating_add(other.high);
        self.medium = self.medium.saturating_add(other.medium);
        self.low = self.low.saturating_add(other.low);
        self.informational = self.informational.saturating_add(other.informational);
    }

    fn write_json(&self, json: &mut Json) {
        json.begin_object();
        json.key("critical");
        json.number(as_u64(self.critical));
        json.key("high");
        json.number(as_u64(self.high));
        json.key("medium");
        json.number(as_u64(self.medium));
        json.key("low");
        json.number(as_u64(self.low));
        json.key("informational");
        json.number(as_u64(self.informational));
        json.end_object();
    }
}

/// Risk priority counters (P1 to P4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PriorityCounts {
    pub(crate) p1: usize,
    pub(crate) p2: usize,
    pub(crate) p3: usize,
    pub(crate) p4: usize,
}

impl PriorityCounts {
    fn increment(&mut self, priority: Option<&str>) {
        match priority {
            Some("P1") => self.p1 = self.p1.saturating_add(1),
            Some("P2") => self.p2 = self.p2.saturating_add(1),
            Some("P3") => self.p3 = self.p3.saturating_add(1),
            Some("P4") => self.p4 = self.p4.saturating_add(1),
            _ => {}
        }
    }

    fn add_assign(&mut self, other: &Self) {
        self.p1 = self.p1.saturating_add(other.p1);
        self.p2 = self.p2.saturating_add(other.p2);
        self.p3 = self.p3.saturating_add(other.p3);
        self.p4 = self.p4.saturating_add(other.p4);
    }

    fn any(&self) -> bool {
        self.p1 > 0 || self.p2 > 0 || self.p3 > 0 || self.p4 > 0
    }

    fn write_json(&self, json: &mut Json) {
        json.begin_object();
        json.key("P1");
        json.number(as_u64(self.p1));
        json.key("P2");
        json.number(as_u64(self.p2));
        json.key("P3");
        json.number(as_u64(self.p3));
        json.key("P4");
        json.number(as_u64(self.p4));
        json.end_object();
    }
}

/// Per-source summary in the consolidated report.
#[derive(Clone, Debug)]
pub(crate) struct SourceSummary {
    pub(crate) source: String,
    pub(crate) input_path: String,
    pub(crate) input_kind: InputKind,
    pub(crate) root: Option<String>,
    pub(crate) profile: String,
    pub(crate) as_of: Option<String>,
    pub(crate) tool_version: Option<String>,
    pub(crate) rules_sha256: Option<String>,
    pub(crate) file_count: Option<u64>,
    pub(crate) total_findings: usize,
    pub(crate) verdicts: VerdictCounts,
    pub(crate) severities: SeverityCounts,
    pub(crate) priorities: PriorityCounts,
    pub(crate) component_count: usize,
}

/// One finding attributed to its source repository/bundle.
#[derive(Clone, Debug)]
pub(crate) struct AggregatedFinding {
    pub(crate) source: String,
    pub(crate) profile: String,
    pub(crate) as_of: Option<String>,
    pub(crate) id: String,
    pub(crate) fingerprint: Option<String>,
    pub(crate) detector: String,
    pub(crate) algorithm: String,
    pub(crate) strength_bits: Option<u64>,
    pub(crate) strength_curve: Option<String>,
    pub(crate) severity: String,
    pub(crate) score: u64,
    pub(crate) path: String,
    pub(crate) line: Option<u64>,
    pub(crate) column: Option<u64>,
    pub(crate) verdict: Option<String>,
    pub(crate) verdict_reference: Option<String>,
    pub(crate) verdict_rationale: Option<String>,
    pub(crate) verdict_basis: Option<String>,
    pub(crate) verdict_deadline: Option<String>,
    pub(crate) risk_priority: Option<String>,
    pub(crate) component: Option<String>,
    pub(crate) mosca_exposed: Option<bool>,
    pub(crate) mosca_margin_years: Option<i64>,
    pub(crate) evidence: Option<String>,
}

impl AggregatedFinding {
    fn location_display(&self) -> String {
        match (self.line, self.column) {
            (Some(line), Some(col)) => format!("{}:{line}:{col}", self.path),
            (Some(line), None) => format!("{}:{line}", self.path),
            _ => self.path.clone(),
        }
    }

    fn identity_key(&self) -> FindingKey {
        if let Some(fp) = &self.fingerprint {
            FindingKey::Fingerprint {
                source: self.source.clone(),
                fingerprint: fp.clone(),
            }
        } else {
            FindingKey::Fallback {
                source: self.source.clone(),
                algorithm: self.algorithm.clone(),
                path: self.path.clone(),
                line: self.line,
                id: self.id.clone(),
            }
        }
    }

    fn verdict_label(&self) -> &str {
        self.verdict.as_deref().unwrap_or("not-evaluated")
    }
}

/// Readiness fact copied from a library component entry.
#[derive(Clone, Debug)]
pub(crate) struct LibraryReadiness {
    pub(crate) capability: String,
    pub(crate) since: String,
    pub(crate) status: String,
    pub(crate) statement: String,
    pub(crate) condition: Option<String>,
    pub(crate) source: String,
    pub(crate) published: Option<String>,
    pub(crate) retrieved: String,
}

/// Library component deduplicated across all inputs.
#[derive(Clone, Debug)]
pub(crate) struct AggregatedLibrary {
    pub(crate) ecosystem: String,
    pub(crate) name: String,
    pub(crate) version: Option<String>,
    pub(crate) category: String,
    pub(crate) sources: Vec<String>,
    pub(crate) readiness: Vec<LibraryReadiness>,
}

/// Identity key used for `--previous` delta calculation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FindingKey {
    Fingerprint {
        source: String,
        fingerprint: String,
    },
    Fallback {
        source: String,
        algorithm: String,
        path: String,
        line: Option<u64>,
        id: String,
    },
}

/// Minimal finding projection read from a `--previous` aggregated JSON file.
struct PreviousFinding {
    source: String,
    verdict: String,
    key: FindingKey,
}

/// Per-bucket delta counts (verdict or source).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BucketDelta {
    pub(crate) label: String,
    pub(crate) previous: usize,
    pub(crate) current: usize,
    pub(crate) delta: i64,
    pub(crate) new: usize,
    pub(crate) resolved: usize,
}

/// Consolidated trend/delta against a previous `pqc-scan aggregate --format json`.
#[derive(Clone, Debug)]
pub(crate) struct AggregateDelta {
    pub(crate) previous_file: String,
    pub(crate) previous_total: usize,
    pub(crate) current_total: usize,
    pub(crate) total_delta: i64,
    pub(crate) new_findings: usize,
    pub(crate) resolved_findings: usize,
    pub(crate) unchanged_findings: usize,
    pub(crate) by_verdict: Vec<BucketDelta>,
    pub(crate) by_source: Vec<BucketDelta>,
}

/// Consolidated multi-repository report.
#[derive(Clone, Debug)]
pub(crate) struct AggregatedReport {
    pub(crate) profiles: Vec<String>,
    pub(crate) as_of_dates: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) sources: Vec<SourceSummary>,
    pub(crate) total_findings: usize,
    pub(crate) total_verdicts: VerdictCounts,
    pub(crate) total_severities: SeverityCounts,
    pub(crate) total_priorities: PriorityCounts,
    pub(crate) top_findings: Vec<AggregatedFinding>,
    pub(crate) findings: Vec<AggregatedFinding>,
    pub(crate) libraries: Vec<AggregatedLibrary>,
    pub(crate) delta: Option<AggregateDelta>,
}

/// Raw parsed single source before label disambiguation.
struct RawSource {
    input_path: String,
    input_kind: InputKind,
    base_label: String,
    root: Option<String>,
    profile: String,
    as_of: Option<String>,
    tool_version: Option<String>,
    rules_sha256: Option<String>,
    file_count: Option<u64>,
    findings: Vec<AggregatedFinding>,
    libraries: Vec<RawLibrary>,
}

struct RawLibrary {
    ecosystem: String,
    name: String,
    version: Option<String>,
    category: String,
    readiness: Vec<LibraryReadiness>,
}

impl AggregatedReport {
    /// Load every `<INPUT>` (report JSON or evidence directory), optionally
    /// compare against `--previous`, and return the consolidated model.
    pub(crate) fn load_and_aggregate(
        inputs: &[PathBuf],
        previous: Option<&Path>,
    ) -> Result<Self, String> {
        if inputs.is_empty() {
            return Err("aggregate expects at least one input".to_owned());
        }

        let mut raw_sources = Vec::with_capacity(inputs.len());
        for path in inputs {
            raw_sources.push(load_input(path)?);
        }

        let labels = disambiguate_labels(
            &raw_sources
                .iter()
                .map(|s| s.base_label.clone())
                .collect::<Vec<_>>(),
        );

        let mut profiles_set: BTreeSet<String> = BTreeSet::new();
        let mut as_of_set: BTreeSet<String> = BTreeSet::new();
        let mut sources = Vec::with_capacity(raw_sources.len());
        let mut all_findings = Vec::new();
        let mut total_verdicts = VerdictCounts::default();
        let mut total_severities = SeverityCounts::default();
        let mut total_priorities = PriorityCounts::default();

        type LibKey = (String, String, Option<String>);
        let mut lib_map: BTreeMap<LibKey, (String, BTreeSet<String>, Vec<LibraryReadiness>)> =
            BTreeMap::new();

        for (mut raw, label) in raw_sources.into_iter().zip(labels) {
            profiles_set.insert(raw.profile.clone());
            if let Some(date) = &raw.as_of {
                as_of_set.insert(date.clone());
            }

            let mut verdicts = VerdictCounts::default();
            let mut severities = SeverityCounts::default();
            let mut priorities = PriorityCounts::default();

            for finding in &mut raw.findings {
                finding.source = label.clone();
                verdicts.increment(finding.verdict.as_deref());
                severities.increment(&finding.severity);
                priorities.increment(finding.risk_priority.as_deref());
            }

            let finding_count = raw.findings.len();
            let component_count = raw.libraries.len();
            total_verdicts.add_assign(&verdicts);
            total_severities.add_assign(&severities);
            total_priorities.add_assign(&priorities);

            for lib in raw.libraries {
                let key = (lib.ecosystem, lib.name, lib.version);
                let entry = lib_map
                    .entry(key)
                    .or_insert_with(|| (lib.category, BTreeSet::new(), lib.readiness));
                entry.1.insert(label.clone());
            }

            sources.push(SourceSummary {
                source: label,
                input_path: raw.input_path,
                input_kind: raw.input_kind,
                root: raw.root,
                profile: raw.profile,
                as_of: raw.as_of,
                tool_version: raw.tool_version,
                rules_sha256: raw.rules_sha256,
                file_count: raw.file_count,
                total_findings: finding_count,
                verdicts,
                severities,
                priorities,
                component_count,
            });
            all_findings.extend(raw.findings);
        }

        let profiles: Vec<String> = profiles_set.into_iter().collect();
        let as_of_dates: Vec<String> = as_of_set.into_iter().collect();
        let mut warnings = Vec::new();
        if profiles.len() > 1 {
            warnings.push(format!(
                "mixed compliance profiles across inputs ({}): verdict totals combine different rule sets; inspect per-source profiles",
                profiles.join(", ")
            ));
        }
        if as_of_dates.len() > 1 {
            warnings.push(format!(
                "mixed --as-of reference dates across inputs ({}): dated verdicts were evaluated at different dates",
                as_of_dates.join(", ")
            ));
        }

        let top_findings = select_top_findings(&all_findings);

        let libraries: Vec<AggregatedLibrary> = lib_map
            .into_iter()
            .map(
                |((ecosystem, name, version), (category, srcs, readiness))| AggregatedLibrary {
                    ecosystem,
                    name,
                    version,
                    category,
                    sources: srcs.into_iter().collect(),
                    readiness,
                },
            )
            .collect();

        let delta = match previous {
            Some(prev_path) => Some(compute_delta(prev_path, &sources, &all_findings)?),
            None => None,
        };

        let total_findings = all_findings.len();
        Ok(Self {
            profiles,
            as_of_dates,
            warnings,
            sources,
            total_findings,
            total_verdicts,
            total_severities,
            total_priorities,
            top_findings,
            findings: all_findings,
            libraries,
            delta,
        })
    }

    /// Render the consolidated report in the requested format.
    pub(crate) fn render(&self, format: AggregateFormat) -> String {
        match format {
            AggregateFormat::Text => self.render_text(),
            AggregateFormat::Json => self.render_json(),
            AggregateFormat::Html => self.render_html(),
            AggregateFormat::Csv => self.render_csv(),
            AggregateFormat::Cbom => self.render_cbom(),
        }
    }

    fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "pqc-scan aggregate: {} repositories, {} findings",
            self.sources.len(),
            self.total_findings
        );
        if !self.profiles.is_empty() {
            let _ = writeln!(out, "profiles: {}", self.profiles.join(", "));
        }
        if !self.as_of_dates.is_empty() {
            let _ = writeln!(out, "as-of: {}", self.as_of_dates.join(", "));
        }
        for warning in &self.warnings {
            let _ = writeln!(out, "warning: {warning}");
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "repositories:");
        let _ = writeln!(
            out,
            "  {:<24} {:<16} {:>6} {:>9} {:>6} {:>6} {:>6} {:>6} {:>4} {:>4}",
            "SOURCE",
            "PROFILE",
            "TOTAL",
            "NON-COMPL",
            "UNDET",
            "RECO",
            "TRANS",
            "COMPL",
            "P1",
            "P2"
        );
        for src in &self.sources {
            let _ = writeln!(
                out,
                "  {:<24} {:<16} {:>6} {:>9} {:>6} {:>6} {:>6} {:>6} {:>4} {:>4}",
                truncate_label(&src.source, 24),
                truncate_label(&src.profile, 16),
                src.total_findings,
                src.verdicts.non_compliant,
                src.verdicts.undetermined,
                src.verdicts.recommendation_not_met,
                src.verdicts.transitional,
                src.verdicts.compliant,
                src.priorities.p1,
                src.priorities.p2
            );
        }

        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "verdicts: {} non-compliant, {} undetermined, {} recommendation-not-met, {} transitional, {} compliant, {} not-applicable{}",
            self.total_verdicts.non_compliant,
            self.total_verdicts.undetermined,
            self.total_verdicts.recommendation_not_met,
            self.total_verdicts.transitional,
            self.total_verdicts.compliant,
            self.total_verdicts.not_applicable,
            if self.total_verdicts.not_evaluated > 0 {
                format!(", {} not-evaluated", self.total_verdicts.not_evaluated)
            } else {
                String::new()
            }
        );
        let _ = writeln!(
            out,
            "priorities: P1={}, P2={}, P3={}, P4={}",
            self.total_priorities.p1,
            self.total_priorities.p2,
            self.total_priorities.p3,
            self.total_priorities.p4
        );
        let _ = writeln!(
            out,
            "severities: {} critical, {} high, {} medium, {} low, {} informational",
            self.total_severities.critical,
            self.total_severities.high,
            self.total_severities.medium,
            self.total_severities.low,
            self.total_severities.informational
        );

        if let Some(delta) = &self.delta {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "delta vs {}: {} -> {} ({}, +{} new, -{} resolved, {} unchanged)",
                delta.previous_file,
                delta.previous_total,
                delta.current_total,
                format_signed(delta.total_delta),
                delta.new_findings,
                delta.resolved_findings,
                delta.unchanged_findings
            );
            for bucket in &delta.by_verdict {
                if bucket.previous > 0 || bucket.current > 0 {
                    let _ = writeln!(
                        out,
                        "  verdict {:<24} {} -> {} ({}, +{} new, -{} resolved)",
                        bucket.label,
                        bucket.previous,
                        bucket.current,
                        format_signed(bucket.delta),
                        bucket.new,
                        bucket.resolved
                    );
                }
            }
            for bucket in &delta.by_source {
                let _ = writeln!(
                    out,
                    "  source  {:<24} {} -> {} ({}, +{} new, -{} resolved)",
                    truncate_label(&bucket.label, 24),
                    bucket.previous,
                    bucket.current,
                    format_signed(bucket.delta),
                    bucket.new,
                    bucket.resolved
                );
            }
        }

        if !self.top_findings.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "top P1 / non-compliant findings ({}):",
                self.top_findings.len()
            );
            for finding in &self.top_findings {
                let prio = finding
                    .risk_priority
                    .as_deref()
                    .map(|p| format!("[{p}] "))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  {prio}[{}] {}: {} ({}, score {})",
                    finding.source,
                    finding.location_display(),
                    finding.algorithm,
                    finding.verdict_label(),
                    finding.score
                );
            }
        }

        if !self.libraries.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "consolidated cryptographic libraries ({} unique):",
                self.libraries.len()
            );
            for lib in &self.libraries {
                let version = lib.version.as_deref().unwrap_or("-");
                let _ = writeln!(
                    out,
                    "  {} {} {} ({}) -- sources: {}",
                    lib.ecosystem,
                    lib.name,
                    version,
                    lib.category,
                    lib.sources.join(", ")
                );
            }
        }

        out
    }

    fn render_json(&self) -> String {
        let mut json = Json::new();
        json.begin_object();

        json.key("schema");
        json.string(SCHEMA);
        json.key("tool");
        json.string(TOOL_NAME);
        json.key("version");
        json.string(env!("CARGO_PKG_VERSION"));

        json.key("profiles");
        json.begin_array();
        for profile in &self.profiles {
            json.string(profile);
        }
        json.end_array();

        json.key("asOfDates");
        json.begin_array();
        for date in &self.as_of_dates {
            json.string(date);
        }
        json.end_array();

        json.key("warnings");
        json.begin_array();
        for warning in &self.warnings {
            json.string(warning);
        }
        json.end_array();

        json.key("summary");
        json.begin_object();
        json.key("repositories");
        json.number(as_u64(self.sources.len()));
        json.key("findings");
        json.number(as_u64(self.total_findings));
        json.key("verdicts");
        self.total_verdicts.write_json(&mut json);
        json.key("severities");
        self.total_severities.write_json(&mut json);
        json.key("priorities");
        self.total_priorities.write_json(&mut json);
        json.key("uniqueLibraries");
        json.number(as_u64(self.libraries.len()));
        json.end_object();

        json.key("sources");
        json.begin_array();
        for src in &self.sources {
            json.begin_object();
            json.key("source");
            json.string(&src.source);
            json.key("inputPath");
            json.string(&src.input_path);
            json.key("inputKind");
            json.string(src.input_kind.as_str());
            json.key("root");
            json.optional_string(src.root.as_deref());
            json.key("profile");
            json.string(&src.profile);
            json.key("asOf");
            json.optional_string(src.as_of.as_deref());
            json.key("toolVersion");
            json.optional_string(src.tool_version.as_deref());
            json.key("rulesSha256");
            json.optional_string(src.rules_sha256.as_deref());
            json.key("fileCount");
            match src.file_count {
                Some(n) => json.number(n),
                None => json.null(),
            }
            json.key("findings");
            json.number(as_u64(src.total_findings));
            json.key("verdicts");
            src.verdicts.write_json(&mut json);
            json.key("severities");
            src.severities.write_json(&mut json);
            json.key("priorities");
            src.priorities.write_json(&mut json);
            json.key("components");
            json.number(as_u64(src.component_count));
            json.end_object();
        }
        json.end_array();

        if let Some(delta) = &self.delta {
            json.key("delta");
            write_delta_json(&mut json, delta);
        }

        json.key("topFindings");
        json.begin_array();
        for finding in &self.top_findings {
            write_finding_json(&mut json, finding);
        }
        json.end_array();

        json.key("findings");
        json.begin_array();
        for finding in &self.findings {
            write_finding_json(&mut json, finding);
        }
        json.end_array();

        json.key("libraries");
        json.begin_array();
        for lib in &self.libraries {
            json.begin_object();
            json.key("ecosystem");
            json.string(&lib.ecosystem);
            json.key("name");
            json.string(&lib.name);
            json.key("version");
            json.optional_string(lib.version.as_deref());
            json.key("category");
            json.string(&lib.category);
            json.key("sources");
            json.begin_array();
            for src in &lib.sources {
                json.string(src);
            }
            json.end_array();
            json.key("readiness");
            json.begin_array();
            for fact in &lib.readiness {
                json.begin_object();
                json.key("capability");
                json.string(&fact.capability);
                json.key("since");
                json.string(&fact.since);
                json.key("status");
                json.string(&fact.status);
                json.key("statement");
                json.string(&fact.statement);
                json.key("condition");
                json.optional_string(fact.condition.as_deref());
                json.key("source");
                json.string(&fact.source);
                json.key("published");
                json.optional_string(fact.published.as_deref());
                json.key("retrieved");
                json.string(&fact.retrieved);
                json.end_object();
            }
            json.end_array();
            json.end_object();
        }
        json.end_array();

        json.end_object();
        let mut text = json.finish();
        text.push('\n');
        text
    }

    fn render_html(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n\
             <meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;\">\n\
             <title>{TOOL_NAME} aggregated report</title>\n\
             <style>\n{HTML_STYLE}\n</style>\n\
             </head>\n<body>"
        );

        let _ = writeln!(out, "<h1>Consolidated cryptographic inventory</h1>");
        let _ = write!(
            out,
            "<p class=\"provenance\">{} repositories &middot; {} findings &middot; profiles: {}",
            self.sources.len(),
            self.total_findings,
            escape(&self.profiles.join(", "))
        );
        if !self.as_of_dates.is_empty() {
            let _ = write!(
                out,
                " &middot; as-of: {}",
                escape(&self.as_of_dates.join(", "))
            );
        }
        let _ = writeln!(out, "</p>");

        if !self.warnings.is_empty() {
            let _ = writeln!(out, "<div class=\"warnings\" role=\"alert\">");
            for warning in &self.warnings {
                let _ = writeln!(out, "<p><strong>Warning:</strong> {}</p>", escape(warning));
            }
            let _ = writeln!(out, "</div>");
        }

        let _ = writeln!(out, "<ul class=\"headline\">");
        write_kpi(
            &mut out,
            &self.sources.len().to_string(),
            "Repositories",
            "",
        );
        write_kpi(
            &mut out,
            &self.total_findings.to_string(),
            "Total findings",
            "",
        );
        write_kpi(
            &mut out,
            &self.total_verdicts.non_compliant.to_string(),
            "Non-compliant",
            "non-compliant",
        );
        write_kpi(
            &mut out,
            &self.total_verdicts.undetermined.to_string(),
            "Undetermined",
            "undetermined",
        );
        write_kpi(
            &mut out,
            &self.total_verdicts.transitional.to_string(),
            "Transitional",
            "transitional",
        );
        write_kpi(
            &mut out,
            &self.total_verdicts.compliant.to_string(),
            "Compliant",
            "compliant",
        );
        if self.total_priorities.any() {
            write_kpi(
                &mut out,
                &self.total_priorities.p1.to_string(),
                "Priority P1",
                "non-compliant",
            );
            write_kpi(
                &mut out,
                &self.total_priorities.p2.to_string(),
                "Priority P2",
                "undetermined",
            );
        }
        let _ = writeln!(out, "</ul>");

        if let Some(delta) = &self.delta {
            let _ = writeln!(out, "<h2>Trend vs previous aggregate</h2>");
            let _ = writeln!(
                out,
                "<p class=\"provenance\">Previous: <code>{}</code> &middot; {} &rarr; {} ({}, +{} new, &minus;{} resolved, {} unchanged)</p>",
                escape(&delta.previous_file),
                delta.previous_total,
                delta.current_total,
                escape(&format_signed(delta.total_delta)),
                delta.new_findings,
                delta.resolved_findings,
                delta.unchanged_findings
            );
            let _ = writeln!(
                out,
                "<table><thead><tr><th>Repository</th><th>Previous</th><th>Current</th><th>Delta</th><th>New</th><th>Resolved</th></tr></thead><tbody>"
            );
            for bucket in &delta.by_source {
                let _ = writeln!(
                    out,
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>+{}</td><td>&minus;{}</td></tr>",
                    escape(&bucket.label),
                    bucket.previous,
                    bucket.current,
                    escape(&format_signed(bucket.delta)),
                    bucket.new,
                    bucket.resolved
                );
            }
            let _ = writeln!(out, "</tbody></table>");
        }

        let _ = writeln!(out, "<h2>Repositories</h2>");
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Source</th><th>Kind</th><th>Profile</th><th>As-of</th><th>Total</th><th>Non-compliant</th><th>Undetermined</th><th>Transitional</th><th>Compliant</th><th>P1</th><th>P2</th></tr></thead><tbody>"
        );
        for src in &self.sources {
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"non-compliant\">{}</td><td class=\"undetermined\">{}</td><td class=\"transitional\">{}</td><td class=\"compliant\">{}</td><td>{}</td><td>{}</td></tr>",
                escape(&src.source),
                escape(src.input_kind.as_str()),
                escape(&src.profile),
                escape(src.as_of.as_deref().unwrap_or("-")),
                src.total_findings,
                src.verdicts.non_compliant,
                src.verdicts.undetermined,
                src.verdicts.transitional,
                src.verdicts.compliant,
                src.priorities.p1,
                src.priorities.p2
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(out, "<h2>Top P1 &amp; non-compliant findings</h2>");
        if self.top_findings.is_empty() {
            let _ = writeln!(
                out,
                "<p class=\"empty\">No P1 or non-compliant findings.</p>"
            );
        } else {
            let _ = writeln!(
                out,
                "<table><thead><tr><th>Source</th><th>Priority</th><th>Algorithm</th><th>Location</th><th>Verdict</th><th>Citation</th></tr></thead><tbody>"
            );
            for finding in &self.top_findings {
                let verdict_text = finding.verdict_label();
                let _ = writeln!(
                    out,
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono location\">{}</td><td><span class=\"badge {}\">{}</span></td><td>{}</td></tr>",
                    escape(&finding.source),
                    escape(finding.risk_priority.as_deref().unwrap_or("-")),
                    escape(&finding.algorithm),
                    escape(&finding.location_display()),
                    escape(verdict_text),
                    escape(verdict_text),
                    escape(finding.verdict_reference.as_deref().unwrap_or("-"))
                );
            }
            let _ = writeln!(out, "</tbody></table>");
        }

        if !self.libraries.is_empty() {
            let _ = writeln!(out, "<h2>Consolidated cryptographic libraries</h2>");
            let _ = writeln!(
                out,
                "<table><thead><tr><th>Ecosystem</th><th>Library</th><th>Version</th><th>Category</th><th>Sources</th></tr></thead><tbody>"
            );
            for lib in &self.libraries {
                let _ = writeln!(
                    out,
                    "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                    escape(&lib.ecosystem),
                    escape(&lib.name),
                    escape(lib.version.as_deref().unwrap_or("-")),
                    escape(&lib.category),
                    escape(&lib.sources.join(", "))
                );
            }
            let _ = writeln!(out, "</tbody></table>");
        }

        let _ = writeln!(out, "<h2>All findings ({})</h2>", self.findings.len());
        if self.findings.is_empty() {
            let _ = writeln!(out, "<p class=\"empty\">No findings.</p>");
        } else {
            let _ = writeln!(
                out,
                "<table><thead><tr><th>Source</th><th>Severity</th><th>Algorithm</th><th>Location</th><th>Verdict</th><th>Priority</th></tr></thead><tbody>"
            );
            for finding in &self.findings {
                let verdict_text = finding.verdict_label();
                let _ = writeln!(
                    out,
                    "<tr><td class=\"mono\">{}</td><td><span class=\"badge {}\">{}</span></td><td class=\"mono\">{}</td><td class=\"mono location\">{}</td><td><span class=\"badge {}\">{}</span></td><td>{}</td></tr>",
                    escape(&finding.source),
                    escape(&finding.severity),
                    escape(&finding.severity),
                    escape(&finding.algorithm),
                    escape(&finding.location_display()),
                    escape(verdict_text),
                    escape(verdict_text),
                    escape(finding.risk_priority.as_deref().unwrap_or("-"))
                );
            }
            let _ = writeln!(out, "</tbody></table>");
        }

        let _ = writeln!(
            out,
            "<footer>Generated by {TOOL_NAME} {} ({SCHEMA}). Self-contained offline document.</footer>\n</body>\n</html>",
            env!("CARGO_PKG_VERSION")
        );
        out
    }

    fn render_csv(&self) -> String {
        let mut out = String::from("\u{feff}");
        let header = [
            "source",
            "id",
            "detector",
            "algorithm",
            "strength_bits",
            "strength_curve",
            "severity",
            "score",
            "path",
            "line",
            "column",
            "verdict",
            "verdict_reference",
            "verdict_basis",
            "verdict_deadline",
            "risk_priority",
            "component",
            "mosca_exposed",
            "mosca_margin_years",
            "profile",
            "as_of",
        ];
        write_csv_record(&mut out, header.iter().copied());

        for finding in &self.findings {
            let bits = finding
                .strength_bits
                .map(|n| n.to_string())
                .unwrap_or_default();
            let score = finding.score.to_string();
            let line = finding.line.map(|n| n.to_string()).unwrap_or_default();
            let column = finding.column.map(|n| n.to_string()).unwrap_or_default();
            let mosca_exposed = finding
                .mosca_exposed
                .map(|b| if b { "true" } else { "false" })
                .unwrap_or("");
            let mosca_margin = finding
                .mosca_margin_years
                .map(|n| n.to_string())
                .unwrap_or_default();
            let cells = [
                finding.source.as_str(),
                finding.id.as_str(),
                finding.detector.as_str(),
                finding.algorithm.as_str(),
                bits.as_str(),
                finding.strength_curve.as_deref().unwrap_or(""),
                finding.severity.as_str(),
                score.as_str(),
                finding.path.as_str(),
                line.as_str(),
                column.as_str(),
                finding.verdict_label(),
                finding.verdict_reference.as_deref().unwrap_or(""),
                finding.verdict_basis.as_deref().unwrap_or(""),
                finding.verdict_deadline.as_deref().unwrap_or(""),
                finding.risk_priority.as_deref().unwrap_or(""),
                finding.component.as_deref().unwrap_or(""),
                mosca_exposed,
                mosca_margin.as_str(),
                finding.profile.as_str(),
                finding.as_of.as_deref().unwrap_or(""),
            ];
            write_csv_record(&mut out, cells.iter().copied());
        }
        out
    }

    fn render_cbom(&self) -> String {
        let mut out = Json::new();
        out.begin_object();

        out.key("$schema");
        out.string(cbom::SCHEMA_URL);
        out.key("bomFormat");
        out.string("CycloneDX");
        out.key("specVersion");
        out.string(cbom::SPEC_VERSION);
        out.key("version");
        out.number(1);

        out.key("metadata");
        out.begin_object();
        out.key("properties");
        out.begin_array();
        write_cbom_prop(&mut out, "pqc-scan:aggregate-schema", SCHEMA);
        write_cbom_prop(
            &mut out,
            "pqc-scan:repositories",
            &self.sources.len().to_string(),
        );
        for src in &self.sources {
            write_cbom_prop(
                &mut out,
                &format!("pqc-scan:source:{}:profile", src.source),
                &src.profile,
            );
            if let Some(as_of) = &src.as_of {
                write_cbom_prop(
                    &mut out,
                    &format!("pqc-scan:source:{}:as-of", src.source),
                    as_of,
                );
            }
        }
        for (index, warning) in self.warnings.iter().enumerate() {
            write_cbom_prop(
                &mut out,
                &format!("pqc-scan:warning-{}", index.saturating_add(1)),
                warning,
            );
        }
        out.end_array();

        out.key("tools");
        out.begin_object();
        out.key("components");
        out.begin_array();
        out.begin_object();
        out.key("type");
        out.string("application");
        out.key("name");
        out.string(TOOL_NAME);
        out.key("version");
        out.string(env!("CARGO_PKG_VERSION"));
        out.end_object();
        out.end_array();
        out.end_object();
        out.end_object();

        struct UnifiedAsset {
            sites: usize,
            sources: BTreeSet<String>,
            verdicts: BTreeSet<String>,
        }
        let mut assets: BTreeMap<String, UnifiedAsset> = BTreeMap::new();
        for finding in &self.findings {
            let entry = assets
                .entry(finding.algorithm.clone())
                .or_insert_with(|| UnifiedAsset {
                    sites: 0,
                    sources: BTreeSet::new(),
                    verdicts: BTreeSet::new(),
                });
            entry.sites = entry.sites.saturating_add(1);
            entry.sources.insert(finding.source.clone());
            if let Some(verdict) = &finding.verdict {
                entry.verdicts.insert(verdict.clone());
            }
        }

        let registry = StaticRegistry::new();
        out.key("components");
        out.begin_array();

        for (algo_id, asset) in &assets {
            let protocol = cbom::protocol_of(algo_id);
            let sources_joined = asset.sources.iter().cloned().collect::<Vec<_>>().join(", ");
            out.begin_object();
            out.key("type");
            out.string("cryptographic-asset");
            out.key("bom-ref");
            out.string(&format!(
                "crypto/{}/{}",
                if protocol.is_some() {
                    "protocol"
                } else {
                    "algorithm"
                },
                algo_id
            ));
            out.key("name");
            out.string(algo_id);
            out.key("description");
            out.string(&format!(
                "{} site(s) across {} source(s): {}",
                asset.sites,
                asset.sources.len(),
                sources_joined
            ));

            out.key("cryptoProperties");
            out.begin_object();
            out.key("assetType");
            if let Some((kind, version)) = protocol {
                out.string("protocol");
                out.key("protocolProperties");
                out.begin_object();
                out.key("type");
                out.string(kind);
                out.key("version");
                out.string(version);
                out.end_object();
            } else {
                out.string("algorithm");
            }

            if protocol.is_none() {
                if let Some(primitive) = cbom::primitive_of(algo_id) {
                    out.key("algorithmProperties");
                    out.begin_object();
                    out.key("primitive");
                    out.string(primitive);
                    if let Some(category) = cbom::nist_category_of(algo_id) {
                        out.key("nistQuantumSecurityLevel");
                        out.number(category);
                    }
                    out.end_object();
                }
            }

            if let Some(entry) = registry.get(&AlgorithmId::new(algo_id)) {
                if let Some(oid) = entry.oid {
                    out.key("oid");
                    out.string(oid);
                }
            }
            out.end_object();

            out.key("properties");
            out.begin_array();
            write_cbom_prop(&mut out, "pqc-scan:sources", &sources_joined);
            write_cbom_prop(&mut out, "pqc-scan:sites", &asset.sites.to_string());
            match asset.verdicts.len() {
                0 => {}
                1 => {
                    if let Some(verdict) = asset.verdicts.iter().next() {
                        write_cbom_prop(&mut out, "pqc-scan:verdict", verdict);
                    }
                }
                _ => {
                    write_cbom_prop(&mut out, "pqc-scan:verdict", "varies");
                    for (index, verdict) in asset.verdicts.iter().enumerate() {
                        write_cbom_prop(
                            &mut out,
                            &format!("pqc-scan:verdict-{}", index.saturating_add(1)),
                            verdict,
                        );
                    }
                }
            }
            out.end_array();
            out.end_object();
        }

        for lib in &self.libraries {
            let version_slug = lib.version.as_deref().unwrap_or("unversioned");
            out.begin_object();
            out.key("type");
            out.string("library");
            out.key("bom-ref");
            out.string(&format!(
                "pkg/{}/{}@{}",
                lib.ecosystem, lib.name, version_slug
            ));
            out.key("name");
            out.string(&lib.name);
            if let Some(version) = &lib.version {
                out.key("version");
                out.string(version);
            }
            out.key("properties");
            out.begin_array();
            write_cbom_prop(&mut out, "pqc-scan:ecosystem", &lib.ecosystem);
            write_cbom_prop(&mut out, "pqc-scan:category", &lib.category);
            write_cbom_prop(&mut out, "pqc-scan:sources", &lib.sources.join(", "));
            for (index, fact) in lib.readiness.iter().enumerate() {
                let prefix = format!("pqc-scan:readiness-{}", index.saturating_add(1));
                write_cbom_prop(&mut out, &format!("{prefix}:capability"), &fact.capability);
                write_cbom_prop(&mut out, &format!("{prefix}:since"), &fact.since);
                write_cbom_prop(&mut out, &format!("{prefix}:status"), &fact.status);
                write_cbom_prop(&mut out, &format!("{prefix}:source"), &fact.source);
                write_cbom_prop(&mut out, &format!("{prefix}:retrieved"), &fact.retrieved);
            }
            out.end_array();
            out.end_object();
        }

        out.end_array();
        out.end_object();
        let mut text = out.finish();
        text.push('\n');
        text
    }
}

fn load_input(path: &Path) -> Result<RawSource, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("cannot read input {}: {error}", path.display()))?;

    let (input_kind, report_path, manifest_path) = if metadata.is_dir() {
        let report = path.join("report.json");
        if !report.is_file() {
            return Err(format!(
                "evidence directory {} does not contain report.json",
                path.display()
            ));
        }
        let manifest = path.join("manifest.json");
        let manifest_opt = if manifest.is_file() {
            Some(manifest)
        } else {
            None
        };
        (InputKind::EvidenceBundle, report, manifest_opt)
    } else if metadata.is_file() {
        (InputKind::JsonReport, path.to_path_buf(), None)
    } else {
        return Err(format!(
            "input {} is neither a file nor a directory",
            path.display()
        ));
    };

    let report_text = std::fs::read_to_string(&report_path)
        .map_err(|error| format!("cannot read {}: {error}", report_path.display()))?;
    let report_val: Value = serde_json::from_str(&report_text)
        .map_err(|error| format!("invalid JSON in {}: {error}", report_path.display()))?;
    let report_obj = report_val
        .as_object()
        .ok_or_else(|| format!("{} must be a JSON object", report_path.display()))?;

    match report_obj.get("tool").and_then(Value::as_str) {
        Some(TOOL_NAME) => {}
        Some(other) => {
            return Err(format!(
                "{} was produced by '{other}', expected '{TOOL_NAME}'",
                report_path.display()
            ));
        }
        None => {
            return Err(format!(
                "{} is not a pqc-scan JSON report (missing \"tool\": \"pqc-scan\")",
                report_path.display()
            ));
        }
    }

    let mut manifest_root: Option<String> = None;
    let mut manifest_profile: Option<String> = None;
    let mut manifest_as_of: Option<String> = None;
    let mut rules_sha256: Option<String> = None;
    let mut file_count: Option<u64> = None;

    if let Some(mpath) = manifest_path {
        let mtext = std::fs::read_to_string(&mpath)
            .map_err(|error| format!("cannot read {}: {error}", mpath.display()))?;
        let mval: Value = serde_json::from_str(&mtext)
            .map_err(|error| format!("invalid JSON in {}: {error}", mpath.display()))?;
        let mobj = mval
            .as_object()
            .ok_or_else(|| format!("{} must be a JSON object", mpath.display()))?;
        if let Some(scan) = mobj.get("scan").and_then(Value::as_object) {
            manifest_root = scan.get("root").and_then(Value::as_str).map(str::to_owned);
            manifest_profile = scan
                .get("profile")
                .and_then(Value::as_str)
                .map(str::to_owned);
            manifest_as_of = scan.get("asOf").and_then(Value::as_str).map(str::to_owned);
        }
        if let Some(tool) = mobj.get("tool").and_then(Value::as_object) {
            rules_sha256 = tool
                .get("rulesSha256")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        if let Some(inputs_obj) = mobj.get("inputs").and_then(Value::as_object) {
            file_count = inputs_obj.get("fileCount").and_then(Value::as_u64);
        }
    }

    let root = report_obj
        .get("root")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or(manifest_root);
    let compliance = report_obj.get("compliance").and_then(Value::as_object);
    let profile = report_obj
        .get("profile")
        .and_then(Value::as_str)
        .or_else(|| {
            compliance
                .and_then(|c| c.get("profile"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
        .or(manifest_profile)
        .unwrap_or_else(|| "unknown".to_owned());
    let as_of = compliance
        .and_then(|c| c.get("asOf"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or(manifest_as_of);
    let tool_version = report_obj
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let findings_arr = report_obj
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{} is missing a \"findings\" array", report_path.display()))?;

    let mut findings = Vec::with_capacity(findings_arr.len());
    for (index, item) in findings_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            format!(
                "{}: findings[{index}] must be a JSON object",
                report_path.display()
            )
        })?;
        let id = require_str(obj, "id", &report_path, index)?;
        let algorithm = require_str(obj, "algorithm", &report_path, index)?;
        let severity = require_str(obj, "severity", &report_path, index)?;
        let path_str = require_str(obj, "path", &report_path, index)?;
        let detector = obj
            .get("detector")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let score = obj.get("score").and_then(Value::as_u64).unwrap_or(0);
        let strength_obj = obj.get("strength").and_then(Value::as_object);
        let strength_bits = strength_obj
            .and_then(|s| s.get("bits"))
            .and_then(Value::as_u64);
        let strength_curve = strength_obj
            .and_then(|s| s.get("curve"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let context_obj = obj.get("context").and_then(Value::as_object);
        let mosca_obj = obj.get("mosca").and_then(Value::as_object);

        findings.push(AggregatedFinding {
            source: String::new(),
            profile: profile.clone(),
            as_of: as_of.clone(),
            id,
            fingerprint: opt_str(obj, "fingerprint"),
            detector,
            algorithm,
            strength_bits,
            strength_curve,
            severity,
            score,
            path: path_str,
            line: obj.get("line").and_then(Value::as_u64),
            column: obj.get("column").and_then(Value::as_u64),
            verdict: opt_str(obj, "verdict"),
            verdict_reference: opt_str(obj, "verdictReference"),
            verdict_rationale: opt_str(obj, "verdictRationale"),
            verdict_basis: opt_str(obj, "verdictBasis"),
            verdict_deadline: opt_str(obj, "verdictDeadline"),
            risk_priority: opt_str(obj, "riskPriority"),
            component: context_obj.and_then(|c| opt_str(c, "component")),
            mosca_exposed: mosca_obj
                .and_then(|m| m.get("exposed"))
                .and_then(Value::as_bool),
            mosca_margin_years: mosca_obj
                .and_then(|m| m.get("marginYears"))
                .and_then(Value::as_i64),
            evidence: opt_str(obj, "evidence"),
        });
    }

    let mut libraries = Vec::new();
    if let Some(items) = report_obj
        .get("components")
        .and_then(Value::as_object)
        .and_then(|c| c.get("items"))
        .and_then(Value::as_array)
    {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(ecosystem) = opt_str(obj, "ecosystem") else {
                continue;
            };
            let Some(name) = opt_str(obj, "name") else {
                continue;
            };
            let version = opt_str(obj, "version");
            let category = opt_str(obj, "category").unwrap_or_else(|| "unknown".to_owned());
            let mut readiness = Vec::new();
            if let Some(facts) = obj.get("readiness").and_then(Value::as_array) {
                for fact in facts {
                    let Some(fobj) = fact.as_object() else {
                        continue;
                    };
                    readiness.push(LibraryReadiness {
                        capability: opt_str(fobj, "capability").unwrap_or_default(),
                        since: opt_str(fobj, "since").unwrap_or_default(),
                        status: opt_str(fobj, "status").unwrap_or_default(),
                        statement: opt_str(fobj, "statement").unwrap_or_default(),
                        condition: opt_str(fobj, "condition"),
                        source: opt_str(fobj, "source").unwrap_or_default(),
                        published: opt_str(fobj, "published"),
                        retrieved: opt_str(fobj, "retrieved").unwrap_or_default(),
                    });
                }
            }
            libraries.push(RawLibrary {
                ecosystem,
                name,
                version,
                category,
                readiness,
            });
        }
    }

    let base_label = derive_base_label(path, input_kind, root.as_deref());

    Ok(RawSource {
        input_path: path.display().to_string(),
        input_kind,
        base_label,
        root,
        profile,
        as_of,
        tool_version,
        rules_sha256,
        file_count,
        findings,
        libraries,
    })
}

fn require_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    path: &Path,
    index: usize,
) -> Result<String, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            format!(
                "{}: findings[{index}] is missing string field \"{key}\"",
                path.display()
            )
        })
}

fn opt_str(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn derive_base_label(path: &Path, kind: InputKind, root: Option<&str>) -> String {
    if let Some(root_str) = root {
        let trimmed = root_str.trim().trim_end_matches(['/', '\\']);
        if !trimmed.is_empty() && trimmed != "." && trimmed != "<anonymized>" {
            if let Some(name) = Path::new(trimmed).file_name().and_then(|n| n.to_str()) {
                if !name.is_empty() && name != "." {
                    return name.to_owned();
                }
            }
        }
    }

    match kind {
        InputKind::EvidenceBundle => path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| path.display().to_string()),
        InputKind::JsonReport => {
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file_name == "report.json" {
                if let Some(parent_name) = path
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|n| n.to_str())
                {
                    if !parent_name.is_empty() {
                        return parent_name.to_owned();
                    }
                }
            }
            path.file_stem()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| path.display().to_string())
        }
    }
}

fn disambiguate_labels(base_labels: &[String]) -> Vec<String> {
    let mut totals: BTreeMap<&str, usize> = BTreeMap::new();
    for label in base_labels {
        let count = totals.entry(label.as_str()).or_insert(0);
        *count = count.saturating_add(1);
    }

    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut result = Vec::with_capacity(base_labels.len());
    for label in base_labels {
        let total = totals.get(label.as_str()).copied().unwrap_or(1);
        if total <= 1 {
            result.push(label.clone());
        } else {
            let next = seen.entry(label.as_str()).or_insert(0);
            *next = next.saturating_add(1);
            result.push(format!("{label}#{next}"));
        }
    }
    result
}

fn select_top_findings(findings: &[AggregatedFinding]) -> Vec<AggregatedFinding> {
    let mut selected: Vec<AggregatedFinding> = findings
        .iter()
        .filter(|f| {
            f.risk_priority.as_deref() == Some("P1")
                || f.verdict.as_deref() == Some("non-compliant")
        })
        .cloned()
        .collect();

    selected.sort_by(|left, right| {
        let left_p1 = left.risk_priority.as_deref() == Some("P1");
        let right_p1 = right.risk_priority.as_deref() == Some("P1");
        let left_nc = left.verdict.as_deref() == Some("non-compliant");
        let right_nc = right.verdict.as_deref() == Some("non-compliant");
        right_p1
            .cmp(&left_p1)
            .then_with(|| right_nc.cmp(&left_nc))
            .then_with(|| right.score.cmp(&left.score))
            .then_with(|| left.source.cmp(&right.source))
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.algorithm.cmp(&right.algorithm))
    });
    selected.truncate(TOP_FINDINGS_LIMIT);
    selected
}

fn compute_delta(
    previous_path: &Path,
    sources: &[SourceSummary],
    current_findings: &[AggregatedFinding],
) -> Result<AggregateDelta, String> {
    let text = std::fs::read_to_string(previous_path).map_err(|error| {
        format!(
            "cannot read --previous {}: {error}",
            previous_path.display()
        )
    })?;
    let val: Value = serde_json::from_str(&text).map_err(|error| {
        format!(
            "invalid JSON in --previous {}: {error}",
            previous_path.display()
        )
    })?;
    let obj = val.as_object().ok_or_else(|| {
        format!(
            "--previous {} must be a JSON object",
            previous_path.display()
        )
    })?;

    match obj.get("schema").and_then(Value::as_str) {
        Some(SCHEMA) => {}
        Some(other) => {
            return Err(format!(
                "--previous {} has schema '{other}', expected '{SCHEMA}'",
                previous_path.display()
            ));
        }
        None => {
            return Err(format!(
                "--previous {} is not a pqc-scan aggregate JSON report (missing \"schema\": \"{SCHEMA}\")",
                previous_path.display()
            ));
        }
    }

    let prev_arr = obj
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            format!(
                "--previous {} is missing a \"findings\" array",
                previous_path.display()
            )
        })?;

    let mut prev_findings = Vec::with_capacity(prev_arr.len());
    let mut prev_sources: BTreeSet<String> = BTreeSet::new();
    if let Some(srcs) = obj.get("sources").and_then(Value::as_array) {
        for src in srcs {
            if let Some(name) = src
                .as_object()
                .and_then(|s| s.get("source"))
                .and_then(Value::as_str)
            {
                prev_sources.insert(name.to_owned());
            }
        }
    }

    for (index, item) in prev_arr.iter().enumerate() {
        let fobj = item.as_object().ok_or_else(|| {
            format!(
                "--previous {}: findings[{index}] must be an object",
                previous_path.display()
            )
        })?;
        let source = require_str(fobj, "source", previous_path, index)?;
        let id = require_str(fobj, "id", previous_path, index)?;
        let algorithm = require_str(fobj, "algorithm", previous_path, index)?;
        let path_str = require_str(fobj, "path", previous_path, index)?;
        let line = fobj.get("line").and_then(Value::as_u64);
        let verdict = opt_str(fobj, "verdict").unwrap_or_else(|| "not-evaluated".to_owned());
        let key = match opt_str(fobj, "fingerprint") {
            Some(fingerprint) => FindingKey::Fingerprint {
                source: source.clone(),
                fingerprint,
            },
            None => FindingKey::Fallback {
                source: source.clone(),
                algorithm,
                path: path_str,
                line,
                id,
            },
        };
        prev_sources.insert(source.clone());
        prev_findings.push(PreviousFinding {
            source,
            verdict,
            key,
        });
    }

    let mut prev_counts: BTreeMap<FindingKey, usize> = BTreeMap::new();
    for item in &prev_findings {
        let c = prev_counts.entry(item.key.clone()).or_insert(0);
        *c = c.saturating_add(1);
    }
    let mut curr_counts: BTreeMap<FindingKey, usize> = BTreeMap::new();
    for item in current_findings {
        let c = curr_counts.entry(item.identity_key()).or_insert(0);
        *c = c.saturating_add(1);
    }
    let (new_findings, resolved_findings, unchanged_findings) =
        diff_multisets(&prev_counts, &curr_counts);

    let verdict_order = [
        "non-compliant",
        "undetermined",
        "recommendation-not-met",
        "transitional",
        "compliant",
        "not-applicable",
        "not-evaluated",
    ];
    let mut by_verdict = Vec::with_capacity(verdict_order.len());
    for verdict in verdict_order {
        let mut pv: BTreeMap<FindingKey, usize> = BTreeMap::new();
        let mut prev_n = 0_usize;
        for item in &prev_findings {
            if item.verdict == verdict {
                prev_n = prev_n.saturating_add(1);
                let c = pv.entry(item.key.clone()).or_insert(0);
                *c = c.saturating_add(1);
            }
        }
        let mut cv: BTreeMap<FindingKey, usize> = BTreeMap::new();
        let mut curr_n = 0_usize;
        for item in current_findings {
            if item.verdict_label() == verdict {
                curr_n = curr_n.saturating_add(1);
                let c = cv.entry(item.identity_key()).or_insert(0);
                *c = c.saturating_add(1);
            }
        }
        let (new_n, resolved_n, _) = diff_multisets(&pv, &cv);
        by_verdict.push(BucketDelta {
            label: verdict.to_owned(),
            previous: prev_n,
            current: curr_n,
            delta: signed_diff(curr_n, prev_n),
            new: new_n,
            resolved: resolved_n,
        });
    }

    let mut all_sources = prev_sources;
    for src in sources {
        all_sources.insert(src.source.clone());
    }
    let mut by_source = Vec::with_capacity(all_sources.len());
    for source_name in all_sources {
        let mut ps: BTreeMap<FindingKey, usize> = BTreeMap::new();
        let mut prev_n = 0_usize;
        for item in &prev_findings {
            if item.source == source_name {
                prev_n = prev_n.saturating_add(1);
                let c = ps.entry(item.key.clone()).or_insert(0);
                *c = c.saturating_add(1);
            }
        }
        let mut cs: BTreeMap<FindingKey, usize> = BTreeMap::new();
        let mut curr_n = 0_usize;
        for item in current_findings {
            if item.source == source_name {
                curr_n = curr_n.saturating_add(1);
                let c = cs.entry(item.identity_key()).or_insert(0);
                *c = c.saturating_add(1);
            }
        }
        let (new_n, resolved_n, _) = diff_multisets(&ps, &cs);
        by_source.push(BucketDelta {
            label: source_name,
            previous: prev_n,
            current: curr_n,
            delta: signed_diff(curr_n, prev_n),
            new: new_n,
            resolved: resolved_n,
        });
    }

    let previous_total = prev_findings.len();
    let current_total = current_findings.len();
    Ok(AggregateDelta {
        previous_file: previous_path.display().to_string(),
        previous_total,
        current_total,
        total_delta: signed_diff(current_total, previous_total),
        new_findings,
        resolved_findings,
        unchanged_findings,
        by_verdict,
        by_source,
    })
}

fn diff_multisets(
    previous: &BTreeMap<FindingKey, usize>,
    current: &BTreeMap<FindingKey, usize>,
) -> (usize, usize, usize) {
    let mut keys: BTreeSet<&FindingKey> = BTreeSet::new();
    keys.extend(previous.keys());
    keys.extend(current.keys());

    let mut new_n = 0_usize;
    let mut resolved_n = 0_usize;
    let mut unchanged_n = 0_usize;
    for key in keys {
        let p = previous.get(key).copied().unwrap_or(0);
        let c = current.get(key).copied().unwrap_or(0);
        unchanged_n = unchanged_n.saturating_add(p.min(c));
        new_n = new_n.saturating_add(c.saturating_sub(p));
        resolved_n = resolved_n.saturating_add(p.saturating_sub(c));
    }
    (new_n, resolved_n, unchanged_n)
}

fn write_finding_json(json: &mut Json, finding: &AggregatedFinding) {
    json.begin_object();
    json.key("source");
    json.string(&finding.source);
    json.key("profile");
    json.string(&finding.profile);
    json.key("asOf");
    json.optional_string(finding.as_of.as_deref());
    json.key("id");
    json.string(&finding.id);
    json.key("fingerprint");
    json.optional_string(finding.fingerprint.as_deref());
    json.key("detector");
    json.string(&finding.detector);
    json.key("algorithm");
    json.string(&finding.algorithm);
    json.key("strength");
    match (finding.strength_bits, &finding.strength_curve) {
        (None, None) => json.null(),
        (bits, curve) => {
            json.begin_object();
            json.key("bits");
            match bits {
                Some(b) => json.number(b),
                None => json.null(),
            }
            json.key("curve");
            json.optional_string(curve.as_deref());
            json.end_object();
        }
    }
    json.key("severity");
    json.string(&finding.severity);
    json.key("score");
    json.number(finding.score);
    json.key("path");
    json.string(&finding.path);
    json.key("line");
    match finding.line {
        Some(n) => json.number(n),
        None => json.null(),
    }
    json.key("column");
    match finding.column {
        Some(n) => json.number(n),
        None => json.null(),
    }
    json.key("verdict");
    json.optional_string(finding.verdict.as_deref());
    json.key("verdictReference");
    json.optional_string(finding.verdict_reference.as_deref());
    json.key("verdictRationale");
    json.optional_string(finding.verdict_rationale.as_deref());
    json.key("verdictBasis");
    json.optional_string(finding.verdict_basis.as_deref());
    json.key("verdictDeadline");
    json.optional_string(finding.verdict_deadline.as_deref());
    json.key("riskPriority");
    json.optional_string(finding.risk_priority.as_deref());
    json.key("component");
    json.optional_string(finding.component.as_deref());
    json.key("moscaExposed");
    match finding.mosca_exposed {
        Some(b) => json.boolean(b),
        None => json.null(),
    }
    json.key("moscaMarginYears");
    match finding.mosca_margin_years {
        Some(m) => json.signed(m),
        None => json.null(),
    }
    json.key("evidence");
    json.optional_string(finding.evidence.as_deref());
    json.end_object();
}

fn write_delta_json(json: &mut Json, delta: &AggregateDelta) {
    json.begin_object();
    json.key("previousFile");
    json.string(&delta.previous_file);
    json.key("previousTotal");
    json.number(as_u64(delta.previous_total));
    json.key("currentTotal");
    json.number(as_u64(delta.current_total));
    json.key("totalDelta");
    json.signed(delta.total_delta);
    json.key("newFindings");
    json.number(as_u64(delta.new_findings));
    json.key("resolvedFindings");
    json.number(as_u64(delta.resolved_findings));
    json.key("unchangedFindings");
    json.number(as_u64(delta.unchanged_findings));

    json.key("byVerdict");
    json.begin_object();
    for bucket in &delta.by_verdict {
        json.key(&bucket.label);
        write_bucket_delta_json(json, bucket);
    }
    json.end_object();

    json.key("bySource");
    json.begin_array();
    for bucket in &delta.by_source {
        json.begin_object();
        json.key("source");
        json.string(&bucket.label);
        json.key("previous");
        json.number(as_u64(bucket.previous));
        json.key("current");
        json.number(as_u64(bucket.current));
        json.key("delta");
        json.signed(bucket.delta);
        json.key("new");
        json.number(as_u64(bucket.new));
        json.key("resolved");
        json.number(as_u64(bucket.resolved));
        json.end_object();
    }
    json.end_array();
    json.end_object();
}

fn write_bucket_delta_json(json: &mut Json, bucket: &BucketDelta) {
    json.begin_object();
    json.key("previous");
    json.number(as_u64(bucket.previous));
    json.key("current");
    json.number(as_u64(bucket.current));
    json.key("delta");
    json.signed(bucket.delta);
    json.key("new");
    json.number(as_u64(bucket.new));
    json.key("resolved");
    json.number(as_u64(bucket.resolved));
    json.end_object();
}

fn write_cbom_prop(out: &mut Json, name: &str, value: &str) {
    out.begin_object();
    out.key("name");
    out.string(name);
    out.key("value");
    out.string(value);
    out.end_object();
}

fn write_kpi(out: &mut String, value: &str, label: &str, class: &str) {
    if class.is_empty() {
        let _ = writeln!(
            out,
            "<li><span class=\"value\">{}</span><span class=\"label\">{}</span></li>",
            escape(value),
            escape(label)
        );
    } else {
        let _ = writeln!(
            out,
            "<li><span class=\"value {}\">{}</span><span class=\"label\">{}</span></li>",
            escape(class),
            escape(value),
            escape(label)
        );
    }
}

fn write_csv_record<'a>(out: &mut String, cells: impl Iterator<Item = &'a str>) {
    for (index, cell) in cells.enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_csv_cell(out, cell);
    }
    out.push_str("\r\n");
}

/// Characters that make Excel or LibreOffice treat a CSV cell as a formula.
/// Matches csv.rs so aggregated exports share the same spreadsheet safety guarantee.
const CSV_FORMULA_INTRODUCERS: [char; 6] = ['=', '+', '-', '@', '\t', '\r'];

fn write_csv_cell(out: &mut String, value: &str) {
    let neutralised: std::borrow::Cow<'_, str> = match value.chars().next() {
        Some(first) if CSV_FORMULA_INTRODUCERS.contains(&first) => {
            std::borrow::Cow::Owned(format!("'{value}"))
        }
        _ => std::borrow::Cow::Borrowed(value),
    };
    let needs_quotes = neutralised
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\r' | b'\n'))
        || neutralised.starts_with(' ')
        || neutralised.ends_with(' ');
    if !needs_quotes {
        out.push_str(&neutralised);
        return;
    }
    out.push('"');
    for ch in neutralised.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn truncate_label(label: &str, max_chars: usize) -> String {
    let count = label.chars().count();
    if count <= max_chars {
        return label.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = label.chars().take(keep).collect();
    out.push('…');
    out
}

fn format_signed(value: i64) -> String {
    if value > 0 {
        format!("+{value}")
    } else {
        value.to_string()
    }
}

fn signed_diff(current: usize, previous: usize) -> i64 {
    let c = i64::try_from(current).unwrap_or(i64::MAX);
    let p = i64::try_from(previous).unwrap_or(i64::MAX);
    c.saturating_sub(p)
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Self-contained CSS matching `html.rs` (dark screen palette + `@media print`).
const HTML_STYLE: &str = "\
:root {
  --bg: #0a0e1a; --panel: #111827; --raised: #1a2332; --border: #1e293b;
  --text: #e2e8f0; --muted: #94a3b8;
  --cyan: #00d4ff; --green: #10b981; --amber: #f59e0b; --red: #ef4444;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 2rem;
  background: var(--bg); color: var(--text);
  font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  line-height: 1.5;
}
code, .mono {
  font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
}
h1 { font-size: 1.5rem; margin: 0 0 0.25rem; }
h2 { font-size: 1.05rem; margin: 2rem 0 0.75rem; color: var(--muted);
     text-transform: uppercase; letter-spacing: 0.05em; }
.provenance { color: var(--muted); margin: 0 0 1.25rem; }
.warnings { background: var(--panel); border: 1px solid var(--amber);
            border-radius: 4px; padding: 0.75rem 1rem; margin: 0 0 1.25rem;
            color: var(--amber); }
.warnings p { margin: 0.25rem 0; }
.headline { display: flex; flex-wrap: wrap; gap: 0.75rem; padding: 0; margin: 0;
            list-style: none; }
.headline li { background: var(--panel); border: 1px solid var(--border);
               border-radius: 4px; padding: 0.75rem 1rem; min-width: 8.5rem; }
.headline .value { display: block; font-size: 1.65rem; font-weight: 600;
                   line-height: 1.2; }
.headline .label { color: var(--muted); font-size: 0.85rem; }
table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
th, td { text-align: left; padding: 0.5rem; border-bottom: 1px solid var(--border);
         vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 0.85rem;
     text-transform: uppercase; letter-spacing: 0.04em; }
tbody tr:nth-child(even) { background: var(--panel); }
.location { word-break: break-all; }
.badge { display: inline-block; padding: 0.1rem 0.4rem; border-radius: 3px;
         font-size: 0.8rem; border: 1px solid currentColor; white-space: nowrap; }
.critical, .high, .non-compliant { color: var(--red); }
.medium, .undetermined { color: var(--amber); }
.low, .recommendation-not-met, .transitional { color: var(--cyan); }
.informational, .not-applicable, .not-evaluated { color: var(--muted); }
.compliant { color: var(--green); }
.empty { color: var(--muted); font-style: italic; }
footer { margin-top: 2rem; padding-top: 1rem; border-top: 1px solid var(--border);
         color: var(--muted); font-size: 0.85rem; }
@media print {
  :root { --bg: #ffffff; --panel: #f5f5f5; --raised: #eeeeee;
          --border: #cccccc; --text: #111111; --muted: #444444;
          --cyan: #005f7a; --green: #0f6b4f; --amber: #8a5200; --red: #a11; }
  body { padding: 0; font-size: 10.5pt; }
  h2 { margin-top: 1.4rem; }
  tr { break-inside: avoid; }
}";

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn disambiguates_colliding_labels_deterministically() {
        let labels = vec![
            "api".to_owned(),
            "web".to_owned(),
            "api".to_owned(),
            "api".to_owned(),
        ];
        assert_eq!(
            disambiguate_labels(&labels),
            vec!["api#1", "web", "api#2", "api#3"]
        );
    }

    #[test]
    fn multiset_diff_preserves_totals_and_handles_duplicates() {
        let k1 = FindingKey::Fingerprint {
            source: "a".to_owned(),
            fingerprint: "fp1".to_owned(),
        };
        let k2 = FindingKey::Fingerprint {
            source: "a".to_owned(),
            fingerprint: "fp2".to_owned(),
        };
        let mut prev = BTreeMap::new();
        prev.insert(k1.clone(), 2);
        let mut curr = BTreeMap::new();
        curr.insert(k1, 1);
        curr.insert(k2, 3);
        let (new_n, resolved_n, unchanged_n) = diff_multisets(&prev, &curr);
        assert_eq!(unchanged_n, 1);
        assert_eq!(resolved_n, 1);
        assert_eq!(new_n, 3);
    }

    #[test]
    fn html_escape_neutralizes_script_tags() {
        assert_eq!(
            escape("<script>alert(\"x\")</script>"),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
        );
    }

    #[test]
    fn csv_cell_quotes_commas_and_doubles_quotes() {
        let mut out = String::new();
        write_csv_cell(&mut out, "a, \"b\"");
        assert_eq!(out, "\"a, \"\"b\"\"\"");
    }

    #[test]
    fn csv_cell_neutralizes_formula_introducers_and_quotes_edge_spaces() {
        for raw in ["=CMD()", "+1+1", "-2+3", "@SUM(A1)", "\t=1+1"] {
            let mut out = String::new();
            write_csv_cell(&mut out, raw);
            assert!(
                out.starts_with('\''),
                "formula cell {raw:?} should be prefixed with apostrophe, got {out:?}"
            );
        }
        let mut spaced = String::new();
        write_csv_cell(&mut spaced, " padded ");
        assert_eq!(spaced, "\" padded \"");
    }

    #[test]
    fn format_parser_accepts_all_five_and_rejects_unknown() {
        assert_eq!(AggregateFormat::parse("text"), Ok(AggregateFormat::Text));
        assert_eq!(AggregateFormat::parse("json"), Ok(AggregateFormat::Json));
        assert_eq!(AggregateFormat::parse("html"), Ok(AggregateFormat::Html));
        assert_eq!(AggregateFormat::parse("csv"), Ok(AggregateFormat::Csv));
        assert_eq!(AggregateFormat::parse("cbom"), Ok(AggregateFormat::Cbom));
        assert!(AggregateFormat::parse("xml").is_err());
    }
}
