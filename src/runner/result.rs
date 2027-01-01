//! The result contract: exactly one NDJSON line, last on stdout.
//!
//! The worker reads the Pod log once, at the end, and looks for the last line carrying
//! `coding_result`. Everything before that line is ordinary job output and is never parsed.
//!
//! **Exit-code rule.** The runner exits 0 whenever it wrote a result, even when the job's checks
//! failed: a failing test is data about the code, not a broken runner. A non-zero exit from this
//! process therefore means the runner itself crashed, and the worker reports `runner_failed`
//! instead of inventing a verdict.

use std::collections::BTreeMap;
use std::io::Write;

use serde::Serialize;
use serde_json::Value;

use crate::domain::{DuplicationMode, JobInput, JobKind};
use crate::runner::coverage::CoverageReport;
use crate::runner::discovery::TestListReport;

/// The job's overall verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Every check passed.
    Succeeded,
    /// At least one check ran and failed.
    Failed,
    /// This runner has no plan for the kind (a later milestone owns it).
    Unsupported,
    /// The job deadline was reached; the child was killed.
    Timeout,
    /// SIGTERM arrived (the Pod is being deleted, usually a cancel); the child was killed.
    Cancelled,
    /// The spec could not be used at all.
    InvalidSpec,
}

/// One command's outcome.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    /// The source this check ran against, for a multi-source job. Absent for a single-source job,
    /// whose result has exactly the shape it had before multi-source existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Human name of the step, e.g. `cargo test`.
    pub name: String,
    /// Whether it passed.
    pub status: CheckStatus,
    /// The child's exit code when it exited normally.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// The terminating signal when the kernel killed the child instead of it exiting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    /// Wall time for this step.
    pub duration_ms: u64,
    /// The tail of the check's own output, last [`MAX_CHECK_OUTPUT_BYTES`] bytes, on a failure
    /// only. Without it a verdict is a check name and an exit code: a developer cannot act on
    /// "clippy failed, 101".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tail: Option<String>,
    /// Structured findings, for a security scan or static analysis. Present only on report
    /// checks; a green report means the tool ran, not that the tree is clean.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Findings>,
    /// Why an `unavailable` check did not run (for example: no dependency scanner for this
    /// ecosystem). Never a substitute for a verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// How much of one check's output travels back in the result.
///
/// 32 KiB, not 8: a failing `cargo` step ends with its own failing-command echo, which for a
/// crate with a large dependency set is ~8 KiB *on one line* — at the old 8 KiB cap that echo
/// was the entire tail and the compiler's diagnostics were dropped (measured 2026-11-19: a
/// SIGKILL of `agent-api` arrived as `output_tail` containing nothing but the rustc argv).
pub const MAX_CHECK_OUTPUT_BYTES: usize = 32 * 1024;

/// The most bytes of the first error lines carried in a failed check's `output_tail` when the
/// step's output exceeded [`MAX_CHECK_OUTPUT_BYTES`].
pub const MAX_FIRST_ERROR_BYTES: usize = 4 * 1024;

/// Put in front of a failed check's `output_tail` when the step wrote more than
/// [`MAX_CHECK_OUTPUT_BYTES`]: the first error lines and the tail are kept, the middle is cut.
pub const OUTPUT_TRUNCATED_MARKER: &str =
    "...[output truncated: showing the first error lines and the tail of the output]...\n";

/// Separator between the first-error excerpt and the tail in a truncated `output_tail`.
const OUTPUT_TAIL_SEPARATOR: &str = "\n...[tail]...\n";

/// Build the bounded `output_tail` for a failed check.
///
/// A tail that was not truncated is returned unchanged. When the step's output exceeded
/// [`MAX_CHECK_OUTPUT_BYTES`], the result says so explicitly and carries the first error lines
/// (or the head of the output when no error line was found) before the tail, so the first error
/// is visible even when the tail had to drop the beginning of the output.
#[must_use]
pub fn failed_output_tail(
    tail: &str,
    truncated: bool,
    first_error: Option<&str>,
) -> Option<String> {
    if !truncated {
        return (!tail.is_empty()).then(|| tail.to_owned());
    }
    let mut out = String::new();
    out.push_str(OUTPUT_TRUNCATED_MARKER);
    if let Some(first) = first_error
        .map(str::trim_end)
        .filter(|text| !text.is_empty())
    {
        out.push_str(&head_excerpt(first, MAX_FIRST_ERROR_BYTES));
        out.push_str(OUTPUT_TAIL_SEPARATOR);
    }
    let remaining = MAX_CHECK_OUTPUT_BYTES.saturating_sub(out.len());
    if remaining > 0 {
        out.push_str(&tail_excerpt(tail, remaining));
    }
    Some(out)
}

/// At most the first `max` bytes of `text` on a UTF-8 character boundary.
fn head_excerpt(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// At most the last `max` bytes of `text` on a UTF-8 character boundary.
fn tail_excerpt(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut start = text.len() - max;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

/// The largest result line this process will write. The worker reads the Pod log with a 256 KiB
/// cap, and a result line cut in half is a line the worker cannot read — which must never be
/// mistaken for a pass. A multi-source job can produce several dozen checks, so the line is
/// bounded here, at the producer, instead of trusting the consumer's cap.
pub const RESULT_LINE_BUDGET: usize = 192 * 1024;

/// What replaces a tail dropped to keep the line inside [`RESULT_LINE_BUDGET`].
const TAIL_DROPPED: &str = "...[output tail dropped: the job result must stay inside the runner's \
                             result-line budget]";

/// A check's own outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Exit status 0, or a report that ran and parsed.
    Passed,
    /// Non-zero exit status, or a scanner that could not produce a readable report.
    Failed,
    /// This check did not run: no scanner applies here (no dependency scanner for the tree's
    /// ecosystem), or the runner image lacks the tool or interpreter it needs. The reason is on
    /// [`Check::reason`]. An unavailable check never decides the verdict by itself.
    Unavailable,
}

/// One finding from a security scanner or analyzer.
///
/// Bounded by construction: identifiers, names and locations only — never a matched secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable identifier: advisory id, secret rule id, lint code or ruff rule code.
    pub id: String,
    /// A short human statement.
    pub title: String,
    /// `high`/`medium`/`low` when the tool states one; ruff and clippy do not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// File the finding is in, relative to the tree root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// 1-based line, when the tool reports one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Package name (dependency findings only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Resolved package version (dependency findings only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The newest version the package can move to, when the scanner states one (dependency
    /// findings only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    /// The version that fixes the finding, when the scanner states one (dependency and image
    /// findings only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
}

/// How many findings a single check carries in the result line.
pub const MAX_FINDING_ITEMS: usize = 100;

/// A check's findings, bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Findings {
    /// The scanner's total count, even when `items` was truncated.
    pub count: usize,
    /// Whether `items` is shorter than `count`.
    pub truncated: bool,
    pub items: Vec<Finding>,
}

impl Findings {
    /// Build a bounded set from the scanner's full list.
    #[must_use]
    pub fn bounded(all: Vec<Finding>) -> Self {
        let count = all.len();
        let mut items = all;
        items.truncate(MAX_FINDING_ITEMS);
        Self {
            count,
            truncated: count > items.len(),
            items,
        }
    }
}

/// How many `PyPI`→crate entries one crate-map report carries: mapped plus unmapped. A map for a
/// large tree would otherwise dominate the result line before [`bounded_line`] could trim it.
pub const MAX_CRATE_MAP_ENTRIES: usize = 256;

/// One `PyPI` package mapping: the package, and the crate(s)/tool(s) that replace it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrateMapping {
    /// The `PyPI` distribution name.
    pub pypi: String,
    /// The version the mapping applies to, when the map is version-specific.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Whether the dependency is development-only in the mapped tree.
    pub dev: bool,
    /// The crate(s) that replace the package.
    pub crates: Vec<String>,
    /// Non-crate tools the package maps onto.
    pub tools: Vec<String>,
    /// A human note about the mapping (a caveat, a partial replacement).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The computed `PyPI` package → crate map for one `crate_map` job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrateMapReport {
    /// The source the map was computed for, for a multi-source job. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The mapping table's version, so a consumer can tell which map produced this report.
    pub map_version: String,
    /// Packages with at least one crate/tool mapping.
    pub mapped: Vec<CrateMapping>,
    /// Packages the map does not know.
    pub unmapped: Vec<String>,
    /// The true mapped+unmapped total, even when the lists were trimmed.
    pub count: usize,
    /// Whether `mapped`/`unmapped` were trimmed to fit [`MAX_CRATE_MAP_ENTRIES`].
    pub truncated: bool,
}

impl CrateMapReport {
    /// Build a report bounded to [`MAX_CRATE_MAP_ENTRIES`] mapped+unmapped entries.
    ///
    /// The mapped entries are the report's point and keep their place first; unmapped names fill
    /// whatever budget remains. `count` and `truncated` always describe the full input.
    #[must_use]
    pub fn bounded(
        source: Option<String>,
        map_version: String,
        mapped: Vec<CrateMapping>,
        unmapped: Vec<String>,
    ) -> Self {
        let count = mapped.len().saturating_add(unmapped.len());
        let mut mapped = mapped;
        mapped.truncate(MAX_CRATE_MAP_ENTRIES);
        let mut unmapped = unmapped;
        unmapped.truncate(MAX_CRATE_MAP_ENTRIES.saturating_sub(mapped.len()));
        let truncated = count > mapped.len() + unmapped.len();
        Self {
            source,
            map_version,
            mapped,
            unmapped,
            count,
            truncated,
        }
    }
}

/// How many dependency inventory entries one analyze family report carries.
pub const MAX_DEPENDENCY_ITEMS: usize = 200;
/// How many top-complexity function entries one analyze family report carries.
pub const MAX_COMPLEXITY_TOP: usize = 20;
/// How many distinct languages one structure summary names.
pub const MAX_STRUCTURE_LANGUAGES: usize = 32;

/// A static-analysis family's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyStatus {
    /// The family ran to completion (findings are data, not a failure).
    Ran,
    /// The family ran partially: a cap or incomplete scan degraded it; never reported clean.
    Degraded,
    /// The tool started but failed or produced an unreadable report.
    Failed,
    /// The family cannot run for this ecosystem or the tool is absent; see `reason`.
    Unsupported,
}

/// The `structure` family's bounded summary of the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructureSummary {
    /// Files read (bounded by the analysis file cap).
    pub files: u64,
    /// Symbols found by the same tree-sitter outline as `/api/workspaces/symbols`.
    pub symbols: u64,
    /// Lines of code across the files read.
    pub loc: u64,
    /// File counts per detected language (bounded).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub languages: BTreeMap<String, u64>,
    /// Whether a cap cut the walk short.
    pub truncated: bool,
}

/// One function's bounded complexity entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionComplexity {
    /// Target path relative to the tree root.
    pub path: String,
    pub name: String,
    pub kind: String,
    pub line: u32,
    pub lines: u32,
    pub complexity: u32,
}

/// The `complexity` family's bounded top-N report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComplexityReport {
    /// Functions analyzed (bounded by the analysis function cap).
    pub functions: usize,
    /// Highest-complexity functions first, at most [`MAX_COMPLEXITY_TOP`].
    pub top: Vec<FunctionComplexity>,
    /// Whether a cap cut the function set or top list.
    pub truncated: bool,
}

/// How many duplication clusters one analyze family report carries.
pub const MAX_DUPLICATION_CLUSTERS: usize = 30;
/// How many locations one duplication cluster carries.
pub const MAX_DUPLICATION_LOCATIONS: usize = 10;

/// One source location participating in a duplication cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationLocation {
    /// Target path relative to the tree root.
    pub path: String,
    /// 1-based first line of the unit.
    pub start_line: u32,
    /// 1-based last line of the unit.
    pub end_line: u32,
    /// Enclosing symbol name when the unit came from the tree-sitter outline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Path role: `production`, `test` or `generated`.
    pub role: String,
}

/// One cluster of duplicated code units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationCluster {
    /// Stable fingerprint of the cluster (kind, language, granularity and canonical full member
    /// locations): identical across re-scans of the same tree and shared by the inline item and
    /// artifact entry.
    pub cluster_id: String,
    /// `exact`, `normalized` or `near`. Ordered by kind priority exact -> normalized -> near for
    /// inline items; the artifact keeps the same deterministic order.
    pub kind: String,
    /// Source language of the cloned units (`Rust`, `Python`, `JavaScript`, …).
    pub language: String,
    /// Normalised token count of the largest location in the cluster.
    pub tokens: u32,
    /// Maximum line span in the cluster (largest location's `end_line - start_line + 1`).
    /// Individual locations carry their own start/end spans.
    pub lines: u32,
    /// Similarity in basis points (`0..=10_000`). The metric is named by `similarity_metric`:
    /// `content_identity` (exact), `token_sequence_identity` (normalized) or the sequence-aware
    /// near metric id (`token_sequence_shingle_jaccard_v2` for `/5`).
    pub similarity: u16,
    /// Name of the similarity metric used.
    pub similarity_metric: String,
    /// Unit granularity of the cluster: `symbol` (function/container/whole-file unit) or
    /// `block` (AST statement window). Clusters never mix granularities.
    pub granularity: String,
    /// Whether every member location is in one file.
    pub same_file: bool,
    /// Lines covered by more than one member span on the same path (`0` when disjoint).
    pub overlap_lines: u64,
    /// Minimum pairwise similarity in basis points across the cluster's member pairs.
    pub min_pairwise_similarity_bp: u16,
    /// Whether the cluster is actionable duplication (cross-file with at least one production
    /// location and no same-file overlap).
    pub actionable: bool,
    /// Total member locations the engine clustered (`locations.len() + locations_omitted`).
    pub locations_total: usize,
    /// Member locations omitted from this projection (0 in the artifact; inline items truncate
    /// at [`MAX_DUPLICATION_LOCATIONS`]).
    pub locations_omitted: usize,
    /// Participating locations (inline bounded at [`MAX_DUPLICATION_LOCATIONS`]; the artifact
    /// carries every retained location).
    pub locations: Vec<DuplicationLocation>,
}

/// The duplication engine's stable identity.
pub const DUPLICATION_ENGINE_NAME: &str = "coding-duplication";
/// The engine implementation version.
pub const DUPLICATION_ENGINE_VERSION: &str = "6.0.0";
/// The report/artifact contract version.
pub const DUPLICATION_CONTRACT: &str = "coding.duplication/6";

/// Identity of the duplication engine that produced a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationEngine {
    pub name: &'static str,
    pub version: &'static str,
    pub contract: &'static str,
}

impl Default for DuplicationEngine {
    fn default() -> Self {
        Self {
            name: DUPLICATION_ENGINE_NAME,
            version: DUPLICATION_ENGINE_VERSION,
            contract: DUPLICATION_CONTRACT,
        }
    }
}

/// Whether a truncation reason cut discovery (the census) or only delivery/report retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicationTruncationScope {
    /// The reason made `discovery.complete` false: an enumeration, representation, candidate
    /// or verification cut (or an exhausted discovery budget).
    Discovery,
    /// The reason only omitted retained/output detail (clusters, locations, inline items,
    /// result line or artifact transport); discovery remains complete.
    Delivery,
}

/// Why a duplication report is not complete. Closed set; every cap, analysis gap, item
/// omission or bounded-line trim adds its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicationTruncationReason {
    /// The raw walk hit the file-walk cap before classifying every file.
    WalkCap,
    /// Eligible files beyond [`crate::runner::analysis::MAX_ANALYSIS_FILES`] were not analyzed.
    FileCap,
    /// A file was over [`crate::runner::analysis::MAX_ANALYZE_FILE_BYTES`].
    FileTooLarge,
    /// A file's metadata or UTF-8 text could not be read.
    Unreadable,
    /// The symbol/outline caps cut a file's outline or function metrics.
    SymbolsCap,
    /// The unit cap cut unit collection.
    UnitCap,
    /// The per-file block candidate cap or the block unit budget cut block collection.
    BlockCap,
    /// The shingle cap cut shingle retention.
    ShingleCap,
    /// The near-candidate cap cut candidate collection.
    NearCandidateCap,
    /// The engine cluster retention cap cut the cluster list.
    ClusterCap,
    /// A cluster carried more locations than the location cap.
    LocationCap,
    /// The inline report omits clusters beyond the top-N item cap.
    ItemCap,
    /// The bounded result line trimmed duplication detail to stay inside the budget.
    ResultLineBudget,
    /// The complete report artifact hit its transport cap.
    ArtifactCap,
    /// An explicit exhaustive-mode `budget.max_pairs_verified` stopped verification early; the
    /// result is a deterministic resumable partial with `discovery.cursor`.
    BudgetExhausted,
}

impl DuplicationTruncationReason {
    /// Whether this reason cuts discovery (the census guarantee) or only delivery retention.
    #[must_use]
    pub fn scope(self) -> DuplicationTruncationScope {
        match self {
            Self::WalkCap
            | Self::FileCap
            | Self::FileTooLarge
            | Self::Unreadable
            | Self::SymbolsCap
            | Self::UnitCap
            | Self::BlockCap
            | Self::ShingleCap
            | Self::NearCandidateCap
            | Self::BudgetExhausted => DuplicationTruncationScope::Discovery,
            Self::ClusterCap
            | Self::LocationCap
            | Self::ItemCap
            | Self::ResultLineBudget
            | Self::ArtifactCap => DuplicationTruncationScope::Delivery,
        }
    }

    /// Whether this reason makes `discovery.complete` false.
    #[must_use]
    pub fn is_discovery(self) -> bool {
        self.scope() == DuplicationTruncationScope::Discovery
    }
}

/// Per-reason file skip counts for the duplication family's coverage block. All seven keys are
/// always serialized so consumers see a stable schema. `outside_scope` lives beside
/// `files_eligible`, never inside this block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DuplicationSkipCounts {
    /// Files excluded by the repo config's `path` scope (intersected with the request scope).
    pub excluded_scope: u64,
    /// Files excluded by `.jscpd.json` `ignore` rules.
    pub excluded_config: u64,
    /// Files excluded by the built-in generated/snapshot/locale/minified rules.
    pub excluded_default: u64,
    pub unsupported_language: u64,
    pub too_large: u64,
    pub unreadable: u64,
    pub cap: u64,
}

impl DuplicationSkipCounts {
    /// Sum of every skip bucket.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.excluded_scope
            .saturating_add(self.excluded_config)
            .saturating_add(self.excluded_default)
            .saturating_add(self.unsupported_language)
            .saturating_add(self.too_large)
            .saturating_add(self.unreadable)
            .saturating_add(self.cap)
    }
}

/// One extension counted among `unsupported_language` skips.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationUnsupportedExtension {
    /// Lowercased extension without the leading dot (empty when the path has none).
    pub extension: String,
    pub files: u64,
}

/// File coverage of one duplication analysis.
///
/// Partition invariant (asserted in code and tests):
/// `files_walked == files_eligible + files_outside_scope` and
/// `files_eligible == files_analyzed + files_skipped.total()`.
///
/// `complete` here is **file-coverage completeness only**: it says every eligible file was
/// walked, read and analyzed without a file-coverage gap. It is NOT cluster-list completeness:
/// it stays `true` when the cluster, location or item caps or the result-line budget truncate
/// the reported cluster list (`unit_cap`, `near_candidate_cap`, `location_cap`, `item_cap`, …).
/// Consumers asking whether `items` lists every duplicate cluster must use
/// [`DuplicationReport::complete`], `truncated` and `truncation_reasons`, never this field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationCoverage {
    /// Files seen by the raw walk (bounded by the walk cap).
    pub files_walked: u64,
    /// Files inside the request scope and config path scope (before exclusions and language).
    pub files_eligible: u64,
    /// Files outside the request scope (prefix/include/exclude/languages).
    pub files_outside_scope: u64,
    /// Files the detector actually analyzed.
    pub files_analyzed: u64,
    /// Mutually exclusive skip counts over eligible files.
    pub files_skipped: DuplicationSkipCounts,
    /// Extensions of eligible files skipped as `unsupported_language`, sorted by count desc then
    /// extension asc.
    pub unsupported_extensions: Vec<DuplicationUnsupportedExtension>,
    /// Whether every eligible file was walked, read and analyzed without a file-coverage gap
    /// (`walk_cap`, `file_cap`, `file_too_large` or `unreadable`). Only the file walk/read phase:
    /// `true` does not mean the reported cluster list is complete — use
    /// [`DuplicationReport::complete`] for that.
    pub complete: bool,
}

impl Default for DuplicationCoverage {
    fn default() -> Self {
        Self {
            files_walked: 0,
            files_eligible: 0,
            files_outside_scope: 0,
            files_analyzed: 0,
            files_skipped: DuplicationSkipCounts::default(),
            unsupported_extensions: Vec::new(),
            complete: true,
        }
    }
}

impl DuplicationCoverage {
    /// Whether the coverage partition invariants hold:
    /// `files_walked == files_eligible + files_outside_scope` and
    /// `files_eligible == files_analyzed + files_skipped.total()`.
    #[must_use]
    pub fn partition_valid(&self) -> bool {
        self.files_walked == self.files_eligible.saturating_add(self.files_outside_scope)
            && self.files_eligible
                == self
                    .files_analyzed
                    .saturating_add(self.files_skipped.total())
    }
}

/// Requested and effective scope of a duplication report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DuplicationScopeReport {
    /// The scope as requested (`{}` when none).
    pub requested: Value,
    /// The scope actually applied (including repo config `path` when used).
    pub effective: Value,
}

/// One exclusion rule and how many files it matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationExclusion {
    pub pattern: String,
    /// `default` or `repo_config`.
    pub source: String,
    pub matched_files: u64,
}

/// One `.jscpd.json` key and its provenance status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationConfigKey {
    pub key: String,
    /// `applied`, `superseded`, `ignored`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Provenance of the duplication family's `.jscpd.json` read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationConfigReport {
    pub path: String,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub keys: Vec<DuplicationConfigKey>,
    /// Recognized `.jscpd.json` keys this engine does not implement (e.g. `gitignore`), so
    /// consumers never assume full config parity.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unimplemented: Vec<String>,
}

impl Default for DuplicationConfigReport {
    fn default() -> Self {
        Self {
            path: ".jscpd.json".to_owned(),
            present: false,
            sha256: None,
            keys: Vec::new(),
            unimplemented: Vec::new(),
        }
    }
}

/// Effective duplication options and per-field provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationOptionsReport {
    pub min_tokens: u32,
    pub min_lines: u32,
    pub min_similarity_bp: u16,
    pub granularity: String,
    pub block_min_tokens: u32,
    pub block_min_lines: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold_bp: Option<u32>,
    pub kinds: Vec<String>,
    pub use_default_excludes: bool,
    /// Similarity metric id used for `near` clusters (`/5`).
    pub near_metric: String,
    /// True when the request lowered `min_similarity_bp` below the 6500 bp default.
    pub min_similarity_bp_lowered: bool,
    /// `field -> request | repo_config | default`.
    pub sources: BTreeMap<String, String>,
}

impl Default for DuplicationOptionsReport {
    fn default() -> Self {
        let mut sources = BTreeMap::new();
        for key in [
            "config",
            "min_tokens",
            "min_lines",
            "min_similarity_bp",
            "kinds",
            "threshold_bp",
            "report",
            "granularity",
            "block_min_tokens",
            "block_min_lines",
            "use_default_excludes",
        ] {
            sources.insert(key.to_owned(), "default".to_owned());
        }
        Self {
            min_tokens: 10,
            min_lines: 1,
            min_similarity_bp: 6_500,
            granularity: "symbol".to_owned(),
            block_min_tokens: 30,
            block_min_lines: 3,
            threshold_bp: None,
            kinds: vec![
                "exact".to_owned(),
                "normalized".to_owned(),
                "near".to_owned(),
            ],
            use_default_excludes: true,
            near_metric: crate::runner::duplication::NEAR_METRIC_ID.to_owned(),
            min_similarity_bp_lowered: false,
            sources,
        }
    }
}

/// One metric inside [`DuplicationGate::metrics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationGateMetric {
    /// Metric id: `exact-normalized-duplicated-lines/v1` or `near-duplicated-lines/v1`.
    pub id: String,
    /// Kinds counted by this metric.
    pub kinds: Vec<String>,
    /// Rounded ratio in basis points (`0..=10_000`).
    pub value_bp: u16,
    /// Exact (unrounded) pass verdict against the threshold.
    pub passed: bool,
    /// `pass`, `fail` or `indeterminate`.
    pub verdict: String,
    /// True when the metric is advisory (near is advisory; the primary metric is not).
    pub advisory: bool,
}

/// The duplication-ratio gate verdict; present only when a threshold was configured.
///
/// The primary verdict is `exact-normalized-duplicated-lines/v1` over the requested
/// exact/normalized kinds, computed from the complete discovered cluster set before delivery
/// retention. `near-duplicated-lines/v1` is advisory and never drives the primary verdict.
/// `verdict` is `indeterminate` while `discovery.complete == false` (the wire reason stays
/// `indeterminate_reason: "clustering_truncated"` for compatibility) or when only `near` was
/// requested (`indeterminate_reason: "no_primary_metric"`). Delivery retention (cluster cap,
/// location cap, inline item cap, result-line trim, artifact cap) never makes the verdict
/// indeterminate. The gate is reported; with `enforced: false` a failing verdict never marks
/// the `analysis:duplication` check failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)] // reason: independent verdict flags (passed, exact_normalized_passed, comparable, enforced).
pub struct DuplicationGate {
    /// Primary metric id (`exact-normalized-duplicated-lines/v1`, or `none` when only `near` was
    /// requested).
    pub metric: String,
    /// Explicit metric basis so the verdict is never mistaken for jscpd's own percentage.
    pub basis: String,
    /// Kinds as requested (`exact`, `normalized`, `near`).
    pub kinds: Vec<String>,
    pub threshold_bp: u32,
    /// Where the threshold came from (`request` or `repo_config`).
    pub threshold_origin: String,
    /// Primary metric's rounded ratio in basis points (display).
    pub value_bp: u16,
    /// Primary metric's exact (unrounded) pass verdict.
    pub passed: bool,
    /// The same threshold evaluated over exact+normalized clusters only.
    pub exact_normalized_value_bp: u16,
    pub exact_normalized_passed: bool,
    /// Always false: this engine is not jscpd and the metric is not jscpd's.
    pub comparable_to_jscpd: bool,
    /// Always false: the gate is reported, the analyze job still succeeds when the family ran.
    pub enforced: bool,
    /// `pass`, `fail` or `indeterminate`.
    pub verdict: String,
    /// `clustering_truncated` or `no_primary_metric` when `verdict == "indeterminate"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indeterminate_reason: Option<String>,
    /// Per-metric verdicts: the primary exact/normalized metric and, when requested, the advisory
    /// near metric.
    pub metrics: Vec<DuplicationGateMetric>,
}

/// Unit extraction accounting for the duplication family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DuplicationUnitStats {
    /// Symbol unit collection cap.
    pub cap: usize,
    /// Symbol units collected (parsed into candidate units before clustering).
    pub collected: usize,
    /// Block unit budget (only used when `granularity` includes `block`).
    pub block_cap: usize,
    /// Block units collected.
    pub block_collected: usize,
    /// Files parsed for units/seeds.
    pub files_parsed: u64,
    /// Files that reached the unit cap and were not parsed for units (always 0 under fair
    /// round-robin allocation; kept for schema stability).
    pub files_unit_skipped: u64,
    /// Lines in files parsed for units (the ratio denominator).
    pub loc_parsed: u64,
    /// Lines in files skipped because of the unit cap.
    pub loc_unit_skipped: u64,
    /// Candidate seeds across all parsed files (symbol + block).
    pub seeds_total: u64,
    /// Seeds not attempted because a unit budget was exhausted.
    pub seeds_unattempted: u64,
}

/// Per-kind totals computed from the retained clusters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationKindSummary {
    pub kind: String,
    pub clusters: usize,
    pub locations: usize,
    pub files: usize,
    pub duplicated_lines: u64,
    /// Lines in this kind's retained clusters excluding the first canonical member of each.
    pub removable_lines: u64,
    pub ratio_bp: u16,
}

/// Per-kind × granularity × role totals computed from the retained clusters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationKindDetail {
    pub kind: String,
    pub granularity: String,
    pub role: String,
    pub clusters: usize,
    pub locations: usize,
    pub files: usize,
    pub duplicated_lines: u64,
    pub removable_lines: u64,
    pub ratio_bp: u16,
}

/// Report-level seed sampling accounting (`/5`, unchanged fields under `/6`).
///
/// `exhaustive` is true only when `mode == exhaustive` **and** `discovery.complete` (never
/// inferred from seeds alone). In exhaustive mode `seeds_total` is the full enumerated universe
/// and `seeds_attempted == seeds_total` when complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationSampling {
    /// `mode == exhaustive` and `discovery.complete`.
    pub exhaustive: bool,
    pub seeds_total: u64,
    pub seeds_attempted: u64,
    pub seeds_unattempted: u64,
}

/// Enumeration stage of exhaustive (and bounded) discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationDiscoveryEnumeration {
    pub complete: bool,
    pub units_total: u64,
    pub units_eligible: u64,
    pub units_represented: u64,
    pub units_unrepresentable: u64,
}

impl Default for DuplicationDiscoveryEnumeration {
    fn default() -> Self {
        Self {
            complete: true,
            units_total: 0,
            units_eligible: 0,
            units_represented: 0,
            units_unrepresentable: 0,
        }
    }
}

/// Shingle representation stage of discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationDiscoveryRepresentation {
    pub complete: bool,
    pub units_with_complete_shingles: u64,
    pub shingles_total: u64,
}

impl Default for DuplicationDiscoveryRepresentation {
    fn default() -> Self {
        Self {
            complete: true,
            units_with_complete_shingles: 0,
            shingles_total: 0,
        }
    }
}

/// Candidate generation stage of discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationDiscoveryCandidates {
    pub complete: bool,
    pub candidate_pairs: u64,
}

impl Default for DuplicationDiscoveryCandidates {
    fn default() -> Self {
        Self {
            complete: true,
            candidate_pairs: 0,
        }
    }
}

/// Pair verification stage of discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationDiscoveryVerification {
    pub complete: bool,
    pub pairs_verified: u64,
    pub pairs_remaining: u64,
}

impl Default for DuplicationDiscoveryVerification {
    fn default() -> Self {
        Self {
            complete: true,
            pairs_verified: 0,
            pairs_remaining: 0,
        }
    }
}

/// Clustering stage of discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationDiscoveryClustering {
    pub complete: bool,
    pub clusters_derived: u64,
}

impl Default for DuplicationDiscoveryClustering {
    fn default() -> Self {
        Self {
            complete: true,
            clusters_derived: 0,
        }
    }
}

/// Discovery-stage completeness and counters (`coding.duplication/6`).
///
/// `complete` is the census guarantee: every eligible unit was enumerated, represented with its
/// complete shingle set, joined into candidates and verified; `budget_exhausted` with `cursor`
/// marks a deterministic resumable partial. Delivery retention (cluster/location/item caps,
/// result-line trimming, artifact transport cap) never changes `complete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationDiscovery {
    pub complete: bool,
    pub budget_exhausted: bool,
    /// Opaque cursor for the next pair ordinal when verification stopped on a budget; `null`
    /// otherwise (always serialized).
    pub cursor: Option<String>,
    pub enumeration: DuplicationDiscoveryEnumeration,
    pub representation: DuplicationDiscoveryRepresentation,
    pub candidates: DuplicationDiscoveryCandidates,
    pub verification: DuplicationDiscoveryVerification,
    pub clustering: DuplicationDiscoveryClustering,
}

impl Default for DuplicationDiscovery {
    fn default() -> Self {
        Self {
            complete: true,
            budget_exhausted: false,
            cursor: None,
            enumeration: DuplicationDiscoveryEnumeration::default(),
            representation: DuplicationDiscoveryRepresentation::default(),
            candidates: DuplicationDiscoveryCandidates::default(),
            verification: DuplicationDiscoveryVerification::default(),
            clustering: DuplicationDiscoveryClustering::default(),
        }
    }
}

/// Delivery (retention/transport) accounting separate from discovery completeness (`/6`).
///
/// `complete` is true when every cluster and inline item was retained and no delivery-scoped
/// truncation reason applies. A complete delivery is not required for discovery to be complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationDelivery {
    pub clusters_retained: usize,
    pub clusters_omitted: usize,
    pub items_returned: usize,
    pub items_omitted: usize,
    pub complete: bool,
}

impl Default for DuplicationDelivery {
    fn default() -> Self {
        Self {
            clusters_retained: 0,
            clusters_omitted: 0,
            items_returned: 0,
            items_omitted: 0,
            complete: true,
        }
    }
}

impl Default for DuplicationSampling {
    fn default() -> Self {
        Self {
            exhaustive: true,
            seeds_total: 0,
            seeds_attempted: 0,
            seeds_unattempted: 0,
        }
    }
}

/// Per-file seed accounting carried in the artifact payload's `units.per_file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationFileSeeds {
    pub path: String,
    pub seeds_total: u64,
    pub seeds_attempted: u64,
    pub seeds_omitted: u64,
    /// Shingles dropped from this file's units by a shingle budget.
    pub shingles_truncated: u64,
}

/// Numeric detail for one truncation reason. Every reason gets distinct typed fields rather than
/// an overloaded `affected` counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationTruncationDetail {
    pub reason: DuplicationTruncationReason,
    /// Whether this truncation cut discovery (census) or only delivery retention. Always
    /// serialized so consumers separate `discovery.complete` from `delivery.complete`.
    pub scope: DuplicationTruncationScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cap: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub omitted: Option<u64>,
    /// Files affected by a symbol/unit/file cap or a shingle-budget truncation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<u64>,
    /// Seeds affected (unattempted or saturated) by a seed/unit/candidate cap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seeds: Option<u64>,
    /// The separate per-file block seed cap (`256`) when it applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_file_seed_cap: Option<u64>,
    /// Files whose block seed list hit the per-file seed cap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_file_seed_cap_files: Option<u64>,
    /// Shingles dropped by the shingle budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shingles_dropped: Option<u64>,
}

impl DuplicationTruncationDetail {
    /// A detail carrying only the reason and its discovery/delivery scope.
    #[must_use]
    pub fn bare(reason: DuplicationTruncationReason) -> Self {
        Self {
            reason,
            scope: reason.scope(),
            cap: None,
            retained: None,
            omitted: None,
            files: None,
            seeds: None,
            per_file_seed_cap: None,
            per_file_seed_cap_files: None,
            shingles_dropped: None,
        }
    }
}

/// Manifest of a complete duplication report uploaded to the job artifact transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationArtifactManifest {
    pub format: String,
    pub encoding: String,
    pub sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub clusters: usize,
    pub locations: usize,
    /// Identity of the duplication engine that produced the artifact.
    pub engine: DuplicationEngine,
    /// Whether the artifact holds the full retained cluster/location list the engine produced:
    /// engine/coverage truncation only, per [`duplication_artifact_complete`]. Inline-only
    /// truncation (`item_cap`, `result_line_budget`) does not make the artifact incomplete.
    pub complete: bool,
}

/// The `duplication` family's report: bounded inline items plus scope, coverage, provenance and
/// the optional complete-report artifact manifest.
///
/// The report-level completeness field is [`Self::complete`]: use it (with `truncated` and
/// `truncation_reasons`) to decide whether the reported cluster list is complete. Do not use
/// `coverage.complete`, which only covers the file walk/read phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicationReport {
    pub engine: DuplicationEngine,
    /// Discovery mode requested: `bounded` (default, exact `/5` behavior) or `exhaustive`.
    pub mode: DuplicationMode,
    /// Discovery-stage completeness and counters. `complete` is the census guarantee.
    pub discovery: DuplicationDiscovery,
    /// Delivery (retention/transport) accounting, separate from discovery completeness.
    pub delivery: DuplicationDelivery,
    /// Source files analysed (bounded by the analysis file cap).
    pub files: u64,
    /// Lines of code across the analysed files.
    pub loc: u64,
    /// True number of duplication clusters produced by the engine.
    pub clusters: usize,
    /// Clusters retained for the report/artifact (bounded by the engine retention cap).
    pub clusters_retained: usize,
    /// True clusters omitted from retention (`clusters - clusters_retained`).
    pub clusters_omitted: usize,
    /// Inline clusters returned in `items`.
    pub items_returned: usize,
    /// Clusters omitted from the inline `items` list (`clusters - items_returned`).
    pub items_omitted: usize,
    /// Deduplicated union of unit line spans across all retained clusters
    /// (`duplicated-lines-union/v1`): per path, the union of inclusive line ranges covered by
    /// every retained cluster member, so overlapping spans are counted once. Computed from the
    /// full retained membership carried by the artifact, so a verifier can reproduce it exactly.
    pub duplicated_lines: u64,
    /// `duplicated_lines / units.loc_parsed` in basis points, half-up rounded and clamped to
    /// `0..=10_000`. Uses the `duplicated-lines-union/v1` metric.
    pub ratio_bp: u16,
    /// Union of member spans counted as removable code (all members except the first canonical
    /// member of each retained cluster; the first copy stays).
    pub removable_lines: u64,
    /// `removable_lines / units.loc_parsed` in basis points.
    pub removable_ratio_bp: u16,
    /// Union of spans over retained exact + normalized clusters only (the jscpd-adjacent subset;
    /// not jscpd's metric).
    pub exact_normalized_duplicated_lines: u64,
    /// `exact_normalized_duplicated_lines / units.loc_parsed` in basis points.
    pub exact_normalized_ratio_bp: u16,
    /// Distinct files with at least one retained cluster member.
    pub files_with_duplicates: u64,
    /// Unit extraction accounting (cap, collected, parsed/skipped LOC, block budget, seeds).
    pub units: DuplicationUnitStats,
    /// Report-level seed sampling accounting (`exhaustive`, seed totals).
    pub sampling: DuplicationSampling,
    /// Per-kind totals over retained clusters (always three entries: exact, normalized, near).
    pub by_kind: Vec<DuplicationKindSummary>,
    /// Per-kind × granularity × role totals over retained clusters.
    pub by_kind_detail: Vec<DuplicationKindDetail>,
    /// Numeric detail for each truncation reason present (one entry per reason).
    pub truncation_details: Vec<DuplicationTruncationDetail>,
    /// Whether any truncation reason applies or inline items were omitted (`complete == !truncated`).
    pub truncated: bool,
    /// Whether this report is complete: `true` only when there are no `truncation_reasons` and
    /// `items_omitted == 0` — the inline report contains every cluster the engine produced, each
    /// with all its locations, with no cap (equivalent to `!truncated`). Any truncation reason
    /// (`unit_cap`, `near_candidate_cap`, `location_cap`, `item_cap`, `result_line_budget`, …)
    /// or any omitted item makes it `false`. Always serialized.
    ///
    /// Distinct from `coverage.complete` (file walk/read coverage only) and from
    /// `artifact.complete` (the artifact's engine/coverage caps only, ignoring inline `item_cap`
    /// and `result_line_budget`).
    pub complete: bool,
    pub truncation_reasons: Vec<DuplicationTruncationReason>,
    pub coverage: DuplicationCoverage,
    pub scope: DuplicationScopeReport,
    pub exclusions: Vec<DuplicationExclusion>,
    pub config: DuplicationConfigReport,
    pub options: DuplicationOptionsReport,
    /// Optional `duplicated-lines-union/v1` threshold verdict; reported even when the analyze
    /// job succeeds (`passed: false` is a verdict, not a job failure).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<DuplicationGate>,
    /// Inline top-N clusters: kind priority exact -> normalized -> near, then size (lines desc,
    /// tokens desc, locations desc, path); locations per item bounded at
    /// [`MAX_DUPLICATION_LOCATIONS`] with `locations_omitted` carrying the difference.
    pub items: Vec<DuplicationCluster>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<DuplicationArtifactManifest>,
    /// Severity histogram over every cluster the report counts (`clusters`), including clusters
    /// omitted from the inline `items` list; omitted unlocked clusters are counted as `unknown`.
    #[serde(default)]
    pub severity_counts: BTreeMap<String, u64>,
}

impl Default for DuplicationReport {
    fn default() -> Self {
        Self {
            engine: DuplicationEngine::default(),
            mode: DuplicationMode::Bounded,
            discovery: DuplicationDiscovery::default(),
            delivery: DuplicationDelivery::default(),
            files: 0,
            loc: 0,
            clusters: 0,
            clusters_retained: 0,
            clusters_omitted: 0,
            items_returned: 0,
            items_omitted: 0,
            duplicated_lines: 0,
            ratio_bp: 0,
            removable_lines: 0,
            removable_ratio_bp: 0,
            exact_normalized_duplicated_lines: 0,
            exact_normalized_ratio_bp: 0,
            files_with_duplicates: 0,
            units: DuplicationUnitStats::default(),
            sampling: DuplicationSampling::default(),
            by_kind: Vec::new(),
            by_kind_detail: Vec::new(),
            truncation_details: Vec::new(),
            truncated: false,
            complete: true,
            truncation_reasons: Vec::new(),
            coverage: DuplicationCoverage::default(),
            scope: DuplicationScopeReport::default(),
            exclusions: Vec::new(),
            config: DuplicationConfigReport::default(),
            options: DuplicationOptionsReport::default(),
            gate: None,
            items: Vec::new(),
            artifact: None,
            severity_counts: BTreeMap::new(),
        }
    }
}

impl DuplicationReport {
    /// Add a truncation reason once, keeping the closed enum's order, and ensure exactly one
    /// typed detail entry exists for it.
    pub fn add_truncation_reason(&mut self, reason: DuplicationTruncationReason) {
        if !self.truncation_reasons.contains(&reason) {
            self.truncation_reasons.push(reason);
            self.truncation_reasons.sort();
        }
        if !self
            .truncation_details
            .iter()
            .any(|detail| detail.reason == reason)
        {
            self.truncation_details
                .push(DuplicationTruncationDetail::bare(reason));
            self.truncation_details.sort_by_key(|detail| detail.reason);
        }
    }

    /// Recompute `truncated` and `complete` from the invariants
    /// `truncated == (!truncation_reasons.is_empty() || items_omitted > 0)` and
    /// `complete == !truncated`, keep the inline counts in step with `items`, keep `delivery`
    /// in step with the retention counts/reasons, and clear `discovery.complete` when a
    /// discovery-scoped truncation reason applies or a budget was exhausted.
    pub fn refresh_counts(&mut self) {
        self.items_returned = self.items.len();
        self.items_omitted = self.clusters.saturating_sub(self.items_returned);
        self.truncated = !self.truncation_reasons.is_empty() || self.items_omitted > 0;
        self.complete = !self.truncated;
        if self.discovery.budget_exhausted
            || self
                .truncation_reasons
                .iter()
                .any(|reason| reason.is_discovery())
        {
            self.discovery.complete = false;
        }
        let delivery_truncated = self
            .truncation_reasons
            .iter()
            .any(|reason| reason.scope() == DuplicationTruncationScope::Delivery);
        self.delivery = DuplicationDelivery {
            clusters_retained: self.clusters_retained,
            clusters_omitted: self.clusters_omitted,
            items_returned: self.items_returned,
            items_omitted: self.items_omitted,
            complete: self.clusters_omitted == 0 && self.items_omitted == 0 && !delivery_truncated,
        };
    }

    /// Whether discovery itself is incomplete: `discovery.complete == false` or any
    /// discovery-scoped truncation reason applies. Delivery retention never makes it true.
    #[must_use]
    pub fn discovery_incomplete(&self) -> bool {
        !self.discovery.complete
            || self
                .truncation_reasons
                .iter()
                .any(|reason| reason.is_discovery())
    }

    /// Whether discovery-stage truncation makes the discovered cluster set incomplete: any
    /// discovery-scoped reason (`walk_cap`, `file_cap`, `file_too_large`, `unreadable`,
    /// `symbols_cap`, `unit_cap`, `block_cap`, `shingle_cap`, `near_candidate_cap`,
    /// `budget_exhausted`) or an incomplete `discovery` block. Delivery retention
    /// (`cluster_cap`, `location_cap`, `item_cap`, `result_line_budget`, `artifact_cap`) does
    /// not. Kept as an alias of [`Self::discovery_incomplete`] for `/5` callers.
    #[must_use]
    pub fn clustering_truncated(&self) -> bool {
        self.discovery_incomplete()
    }
}

/// Whether the engine/coverage truncation reasons allow a complete report artifact: `false` on
/// any engine or coverage cap/gap (`unit_cap`, `cluster_cap`, `file_cap`, …), ignoring
/// inline-only truncation (`item_cap`, `location_cap`, `result_line_budget`): the artifact
/// carries every retained location and is not limited by the inline location cap.
#[must_use]
pub fn duplication_artifact_complete(reasons: &[DuplicationTruncationReason]) -> bool {
    !reasons.iter().any(|reason| {
        !matches!(
            reason,
            DuplicationTruncationReason::ItemCap
                | DuplicationTruncationReason::LocationCap
                | DuplicationTruncationReason::ResultLineBudget
        )
    })
}

/// A complete report payload staged by an analyze run for the job artifact transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportArtifact {
    /// Artifact kind (`duplication_report` or `clean_code_findings_<aspect>`).
    pub kind: &'static str,
    /// Payload format (`coding.duplication/6` or `coding.clean_code/1`).
    pub format: &'static str,
    /// Engine identity recorded in the artifact manifest, for duplication reports only.
    pub engine: Option<DuplicationEngine>,
    /// Named source key; empty for a single-source job.
    pub source_key: String,
    /// Uncompressed UTF-8 JSON bytes.
    pub bytes: Vec<u8>,
    /// Clusters retained in the payload (`duplication_report` only; 0 otherwise).
    pub clusters: usize,
    /// Locations retained in the payload (`duplication_report` only; 0 otherwise).
    pub locations: usize,
    /// Findings retained in the payload (`clean_code_findings_*` only; 0 otherwise).
    pub findings: usize,
    /// Whether the payload holds the complete list its manifest claims.
    pub complete: bool,
}

/// Manifest of an uploaded complete finding-list artifact for one clean-code aspect.
///
/// Attached to the family report whose inline finding list was truncated and surfaced in the
/// `coding.clean_code/1` summary as an artifact pointer. The artifact payload is the
/// `coding.clean_code/1` findings document carrying the complete list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingsArtifactManifest {
    /// Artifact kind (`clean_code_findings_design`, `clean_code_findings_documentation`,
    /// `clean_code_findings_data_architecture` or `clean_code_findings_tests`).
    pub kind: String,
    /// Payload format (`coding.clean_code/1`).
    pub format: String,
    /// Only `gzip+json`.
    pub encoding: String,
    /// SHA-256 hex of the uncompressed payload.
    pub sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    /// Complete findings carried by the artifact.
    pub findings: u64,
    /// Whether the artifact holds the complete finding list.
    pub complete: bool,
}

/// One dependency found in a lockfile or manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DependencyItem {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `locked`, `direct`, `dev`, `build`, `optional`, `peer`, `indirect`, `requirement`, …
    pub kind: String,
    /// The target path (lockfile or manifest) that declares it.
    pub path: String,
}

/// The `dependency` family's bounded lockfile/manifest inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DependencyInventory {
    pub ecosystem: String,
    /// Target paths that were read, e.g. `["Cargo.lock"]`.
    pub sources: Vec<String>,
    /// True entry total before the bound.
    pub count: usize,
    pub truncated: bool,
    pub items: Vec<DependencyItem>,
}

/// The documentation family's stable engine identity.
pub const DOCUMENTATION_ENGINE_NAME: &str = "coding-documentation";
/// The documentation family's engine implementation version.
pub const DOCUMENTATION_ENGINE_VERSION: &str = "1.0.0";
/// The documentation family's report contract version.
pub const DOCUMENTATION_CONTRACT: &str = "coding.documentation/1";

/// Identity of the documentation engine that produced a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentationEngine {
    pub name: &'static str,
    pub version: &'static str,
    pub contract: &'static str,
}

impl Default for DocumentationEngine {
    fn default() -> Self {
        Self {
            name: DOCUMENTATION_ENGINE_NAME,
            version: DOCUMENTATION_ENGINE_VERSION,
            contract: DOCUMENTATION_CONTRACT,
        }
    }
}

/// Per-file public-symbol documentation coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentationFileMetric {
    pub path: String,
    pub documented_symbols: u64,
    pub total_symbols: u64,
    /// `documented_symbols / total_symbols` in basis points (half-up, `0..=10_000`).
    pub doc_coverage_bp: u32,
}

/// The documentation family's metrics: public-symbol doc coverage repo-wide and per file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentationMetrics {
    /// Public symbols with a doc comment or docstring.
    pub documented_symbols: u64,
    /// Public symbols found in the analyzed source files.
    pub total_symbols: u64,
    /// `documented_symbols / total_symbols` in basis points (half-up, `0..=10_000`; `10_000`
    /// when there are no public symbols).
    pub doc_coverage_bp: u32,
    /// The same coverage rounded down to a whole percentage (`0..=100`).
    pub doc_coverage_percent: u32,
    /// Source and markdown files analyzed.
    pub files_analyzed: u64,
    /// Per-file coverage rows for files with at least one public symbol (bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<DocumentationFileMetric>,
}

/// One documentation-family finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentationFinding {
    /// Stable rule id: `missing_doc`, `todo_comment`, `commented_code`, `stale_reference`,
    /// `broken_relative_link` or `docs_out_of_sync`.
    pub rule: String,
    /// `warning` or `low`.
    pub severity: String,
    /// A short human statement naming the symbol, token or missing target.
    pub message: String,
    /// File the finding is in, relative to the tree root.
    pub path: String,
    /// 1-based first line.
    pub start_line: u32,
    /// 1-based last line.
    pub end_line: u32,
    /// Bounded evidence snippet (comment text, token or symbol).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// `true` for heuristic findings (stale references); absent/false for exact findings.
    #[serde(default, skip_serializing_if = "is_false")]
    pub heuristic: bool,
    /// Deterministic fix hint; never a generated patch.
    pub hint: String,
}

/// Coverage skip counts over eligible documentation-family files (mutually exclusive).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DocumentationSkipCounts {
    /// Files whose extension the documentation family does not inspect.
    pub unsupported_language: u64,
    /// Files larger than the analyze per-file read cap.
    pub too_large: u64,
    /// Files that could not be read as UTF-8.
    pub unreadable: u64,
    /// Files skipped because the file-count or byte read cap was reached.
    pub cap: u64,
}

impl DocumentationSkipCounts {
    /// Total skipped eligible files across every exclusive reason.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.unsupported_language
            .saturating_add(self.too_large)
            .saturating_add(self.unreadable)
            .saturating_add(self.cap)
    }
}

/// File-coverage partition of one documentation scan.
#[allow(clippy::struct_field_names)] // reason: mirrors the duplication coverage partition field names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DocumentationCoveragePartition {
    /// Files seen by the raw walk (bounded by the walk cap).
    pub files_walked: u64,
    /// Files inside the request scope.
    pub files_eligible: u64,
    /// Files rejected by the request scope.
    pub files_outside_scope: u64,
    /// Files the family analyzed.
    pub files_analyzed: u64,
    /// Mutually exclusive skip counts over eligible files.
    pub files_skipped: DocumentationSkipCounts,
}

impl DocumentationCoveragePartition {
    /// Whether the partition balances:
    /// `files_walked == files_eligible + files_outside_scope` and
    /// `files_eligible == files_analyzed + files_skipped.total()`.
    #[must_use]
    pub fn partition_valid(&self) -> bool {
        self.files_walked == self.files_eligible.saturating_add(self.files_outside_scope)
            && self.files_eligible
                == self
                    .files_analyzed
                    .saturating_add(self.files_skipped.total())
    }
}

/// Coverage completeness and balancing partition of one documentation scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DocumentationCoverage {
    /// `true` only when every eligible in-scope file was analyzed with no cap or read gap.
    pub complete: bool,
    /// The balancing file partition.
    pub partition: DocumentationCoveragePartition,
}

/// Tri-state status of one documentation-family check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyCheckStatus {
    /// The check ran to completion.
    Computed,
    /// The check ran but part of its input was unavailable or truncated.
    Unverified,
    /// The check did not run because an optional input was absent.
    NotComputed,
}

impl FamilyCheckStatus {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Computed => "computed",
            Self::Unverified => "unverified",
            Self::NotComputed => "not_computed",
        }
    }
}

/// One named check in a family's check list with its tri-state status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyCheck {
    pub name: String,
    pub status: FamilyCheckStatus,
    /// Why the check was unverified or not computed; never empty for those states.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The `documentation` family's report (`coding.documentation/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentationReport {
    pub engine: DocumentationEngine,
    /// Public-symbol documentation coverage.
    pub metrics: DocumentationMetrics,
    /// Bounded findings, deterministic order.
    pub findings: Vec<DocumentationFinding>,
    /// True finding total before the inline bound.
    pub findings_total: usize,
    /// Whether `findings` is shorter than `findings_total`.
    pub findings_truncated: bool,
    /// Coverage completeness and the balancing file partition.
    pub coverage: DocumentationCoverage,
    /// Per-check tri-state (`doc_coverage`, `inventories`, `stale_references`,
    /// `broken_links`, `docs_sync`).
    pub checks: Vec<FamilyCheck>,
    /// Severity histogram over every finding before the inline bound.
    #[serde(default)]
    pub severity_counts: BTreeMap<String, u64>,
    /// Complete finding-list artifact manifest, attached when the inline list was truncated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_artifact: Option<FindingsArtifactManifest>,
}

/// One finding from a clean-code family (`design`, `tests`, `data_architecture`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyFinding {
    /// Stable rule id.
    pub rule: String,
    /// `warning`, `low` or `error`.
    pub severity: String,
    /// A short human statement naming the symbol, token or defect.
    pub message: String,
    /// File the finding is in, relative to the tree root.
    pub path: String,
    /// 1-based first line.
    pub start_line: u32,
    /// 1-based last line.
    pub end_line: u32,
    /// Bounded evidence snippet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// `true` for heuristic findings; absent/false for exact findings.
    #[serde(default, skip_serializing_if = "is_false")]
    pub heuristic: bool,
    /// Deterministic fix hint; never a generated patch.
    pub hint: String,
    /// The `@verify` ids of the acceptance criteria this finding is about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify_ids: Vec<String>,
}

/// Coverage skip counts over eligible family files (mutually exclusive).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FamilySkipCounts {
    /// Files whose extension the family does not inspect.
    pub unsupported_language: u64,
    /// Files larger than the analyze per-file read cap.
    pub too_large: u64,
    /// Files that could not be read as UTF-8.
    pub unreadable: u64,
    /// Files skipped because the file-count or byte read cap was reached.
    pub cap: u64,
}

impl FamilySkipCounts {
    /// Total skipped eligible files across every exclusive reason.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.unsupported_language
            .saturating_add(self.too_large)
            .saturating_add(self.unreadable)
            .saturating_add(self.cap)
    }
}

/// File-coverage partition of one clean-code family scan.
#[allow(clippy::struct_field_names)] // reason: mirrors the duplication coverage partition field names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FamilyCoveragePartition {
    /// Files seen by the raw walk (bounded by the walk cap).
    pub files_walked: u64,
    /// Files inside the request scope.
    pub files_eligible: u64,
    /// Files rejected by the request scope.
    pub files_outside_scope: u64,
    /// Files the family analyzed.
    pub files_analyzed: u64,
    /// Mutually exclusive skip counts over eligible files.
    pub files_skipped: FamilySkipCounts,
}

impl FamilyCoveragePartition {
    /// Whether the partition balances:
    /// `files_walked == files_eligible + files_outside_scope` and
    /// `files_eligible == files_analyzed + files_skipped.total()`.
    #[must_use]
    pub fn partition_valid(&self) -> bool {
        self.files_walked == self.files_eligible.saturating_add(self.files_outside_scope)
            && self.files_eligible
                == self
                    .files_analyzed
                    .saturating_add(self.files_skipped.total())
    }
}

/// Coverage completeness and balancing partition of one clean-code family scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FamilyCoverage {
    /// `true` only when every eligible in-scope file was analyzed with no cap or read gap.
    pub complete: bool,
    /// The balancing file partition.
    pub partition: FamilyCoveragePartition,
}

// ── design family ───────────────────────────────────────────────────────────────────────────

/// The design family's stable engine identity.
pub const DESIGN_ENGINE_NAME: &str = "coding-design";
/// The design family's engine implementation version.
pub const DESIGN_ENGINE_VERSION: &str = "1.0.0";
/// The design family's report contract version.
pub const DESIGN_CONTRACT: &str = "coding.design/1";

/// Identity of the design engine that produced a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesignEngine {
    pub name: &'static str,
    pub version: &'static str,
    pub contract: &'static str,
}

impl Default for DesignEngine {
    fn default() -> Self {
        Self {
            name: DESIGN_ENGINE_NAME,
            version: DESIGN_ENGINE_VERSION,
            contract: DESIGN_CONTRACT,
        }
    }
}

/// Suppression occurrences of one rule in one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesignSuppressionCount {
    pub path: String,
    /// `type_ignore`, `ts_ignore`, `as_any` or `allow_attribute`.
    pub rule: String,
    pub count: u64,
}

/// The design family's metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DesignMetrics {
    pub functions_analyzed: u64,
    pub functions_over_length: u64,
    pub functions_over_parameters: u64,
    pub functions_over_nesting: u64,
    pub boolean_flag_parameters: u64,
    pub wildcard_imports: u64,
    pub typing_hygiene_issues: u64,
    pub missing_annotations: u64,
    /// Total suppression occurrences inventoried.
    pub suppressions_total: u64,
    /// Suppression occurrences by rule id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub suppressions_by_rule: BTreeMap<String, u64>,
    /// Per-file and per-rule suppression counts (bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<DesignSuppressionCount>,
    pub suppressions_truncated: bool,
    /// Module import cycles found in the recomputed graph.
    pub cycles: u64,
    /// Dead-code candidates reported by the recomputed graph.
    pub dead_code_candidates: u64,
    /// Architecture-rule offending edges found by the recomputed graph.
    pub architecture_violations: u64,
    /// Modules over the fan-out bound.
    pub high_fan_out_modules: u64,
    pub graph_nodes: u64,
    pub graph_edges: u64,
    pub graph_truncated: bool,
    pub files_analyzed: u64,
}

/// The `design` family's report (`coding.design/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesignReport {
    pub engine: DesignEngine,
    pub metrics: DesignMetrics,
    /// Bounded findings, deterministic order.
    pub findings: Vec<FamilyFinding>,
    /// True finding total before the inline bound.
    pub findings_total: usize,
    /// Whether `findings` is shorter than `findings_total`.
    pub findings_truncated: bool,
    /// Coverage completeness and the balancing file partition.
    pub coverage: FamilyCoverage,
    /// Per-check tri-state (`structure_rules`, `suppressions`, `new_suppressions`,
    /// `circular_import`, `dead_code`, `architecture_rules`, `fan_out`).
    pub checks: Vec<FamilyCheck>,
    /// Severity histogram over every finding before the inline bound.
    #[serde(default)]
    pub severity_counts: BTreeMap<String, u64>,
    /// Complete finding-list artifact manifest, attached when the inline list was truncated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_artifact: Option<FindingsArtifactManifest>,
}

// ── tests family ────────────────────────────────────────────────────────────────────────────

/// The tests family's stable engine identity.
pub const TESTS_ENGINE_NAME: &str = "coding-tests";
/// The tests family's engine implementation version.
pub const TESTS_ENGINE_VERSION: &str = "1.1.0";
/// The tests family's report contract version.
pub const TESTS_CONTRACT: &str = "coding.tests/1";

/// Identity of the tests engine that produced a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestsEngine {
    pub name: &'static str,
    pub version: &'static str,
    pub contract: &'static str,
}

impl Default for TestsEngine {
    fn default() -> Self {
        Self {
            name: TESTS_ENGINE_NAME,
            version: TESTS_ENGINE_VERSION,
            contract: TESTS_CONTRACT,
        }
    }
}

/// One threshold metric evaluated by the coverage gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestsGateMetric {
    /// `lines`, `functions` or `branches`.
    pub metric: String,
    /// Observed coverage in basis points, when the metric is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_bp: Option<u32>,
    /// Configured threshold in basis points.
    pub threshold_bp: u32,
    /// Whether the observed value met the threshold (`None` when indeterminate).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passed: Option<bool>,
    /// `pass`, `fail` or `indeterminate`.
    pub verdict: String,
}

/// The tri-state coverage gate. Advisory by default; a failing verdict fails the family check
/// only when `enforced` is true.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestsGate {
    pub enforced: bool,
    /// `pass`, `fail` or `indeterminate`.
    pub verdict: String,
    /// Why the gate is indeterminate; never empty for `indeterminate`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<TestsGateMetric>,
}

/// Patch-coverage result over the shared `changed.changed_lines` ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestsPatchCoverage {
    /// `computed`, `indeterminate` or `not_computed`.
    pub status: String,
    /// Why patch coverage is indeterminate or not computed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub covered_lines: u64,
    pub total_lines: u64,
    /// Uncovered changed-line findings emitted.
    pub findings: u64,
}

impl TestsPatchCoverage {
    #[must_use]
    pub(crate) fn not_computed(reason: impl Into<String>) -> Self {
        Self {
            status: "not_computed".to_owned(),
            reason: Some(reason.into()),
            covered_lines: 0,
            total_lines: 0,
            findings: 0,
        }
    }

    #[must_use]
    pub(crate) fn indeterminate(reason: impl Into<String>) -> Self {
        Self {
            status: "indeterminate".to_owned(),
            reason: Some(reason.into()),
            covered_lines: 0,
            total_lines: 0,
            findings: 0,
        }
    }
}

/// Coverage delta against the caller-supplied base report (`None` when not computed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestsCoverageDelta {
    /// `computed` or `not_computed`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines_delta_bp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions_delta_bp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branches_delta_bp: Option<i64>,
}

impl TestsCoverageDelta {
    #[must_use]
    pub(crate) fn not_computed(reason: impl Into<String>) -> Self {
        Self {
            status: "not_computed".to_owned(),
            reason: Some(reason.into()),
            lines_delta_bp: None,
            functions_delta_bp: None,
            branches_delta_bp: None,
        }
    }
}

/// The tests family's metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TestsMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_lines_bp: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_functions_bp: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_branches_bp: Option<u32>,
    pub files_analyzed: u64,
    /// Tests the scanner recognised; zero means there was nothing to judge.
    pub tests_found: u64,
    pub skipped_tests: u64,
    pub assertion_free_tests: u64,
    /// Tests with no code at all.
    pub empty_tests: u64,
    /// Tests with an assertion that is always true.
    pub tautological_tests: u64,
    /// Tests that search their own source for text the assertion itself contains.
    pub self_referential_tests: u64,
    /// Tests with a promise assertion nothing waits for.
    pub unawaited_tests: u64,
    /// Tests that can return before their first assertion.
    pub silent_return_tests: u64,
    /// Scenarios read from feature files, counting an outline once.
    pub scenarios_found: u64,
    /// Scenarios without a Then step that checks anything.
    pub scenarios_without_check: u64,
    /// Then steps that check nothing, counted once per definition.
    pub steps_without_check: u64,
    /// Scenarios that only check that something is absent.
    pub absence_only_scenarios: u64,
    /// Steps no step definition matches.
    pub unbound_steps: u64,
    /// `@verify` ids of scenarios that no test carries.
    pub unverified_scenarios: u64,
    pub flaky_tests: u64,
    pub patch_covered_lines: u64,
    pub patch_total_lines: u64,
}

/// The `tests` family's report (`coding.tests/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestsReport {
    pub engine: TestsEngine,
    pub metrics: TestsMetrics,
    pub findings: Vec<FamilyFinding>,
    pub findings_total: usize,
    pub findings_truncated: bool,
    pub coverage: FamilyCoverage,
    pub checks: Vec<FamilyCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<TestsGate>,
    pub patch_coverage: TestsPatchCoverage,
    pub coverage_delta: TestsCoverageDelta,
    /// Severity histogram over every finding before the inline bound.
    #[serde(default)]
    pub severity_counts: BTreeMap<String, u64>,
    /// Complete finding-list artifact manifest, attached when the inline list was truncated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_artifact: Option<FindingsArtifactManifest>,
}

// ── data_architecture family ────────────────────────────────────────────────────────────────

/// The data-architecture family's stable engine identity.
pub const DATA_ARCHITECTURE_ENGINE_NAME: &str = "coding-data-architecture";
/// The data-architecture family's engine implementation version.
pub const DATA_ARCHITECTURE_ENGINE_VERSION: &str = "1.0.0";
/// The data-architecture family's report contract version.
pub const DATA_ARCHITECTURE_CONTRACT: &str = "coding.data_architecture/1";

/// Identity of the data-architecture engine that produced a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataArchitectureEngine {
    pub name: &'static str,
    pub version: &'static str,
    pub contract: &'static str,
}

impl Default for DataArchitectureEngine {
    fn default() -> Self {
        Self {
            name: DATA_ARCHITECTURE_ENGINE_NAME,
            version: DATA_ARCHITECTURE_ENGINE_VERSION,
            contract: DATA_ARCHITECTURE_CONTRACT,
        }
    }
}

/// The data-architecture family's metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DataArchitectureMetrics {
    pub migrations: u64,
    pub tables: u64,
    pub models: u64,
    pub foreign_keys: u64,
    pub migrations_replayed: u64,
    pub immutability_compared: u64,
    pub files_analyzed: u64,
}

/// The `data_architecture` family's report (`coding.data_architecture/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataArchitectureReport {
    pub engine: DataArchitectureEngine,
    pub metrics: DataArchitectureMetrics,
    pub findings: Vec<FamilyFinding>,
    pub findings_total: usize,
    pub findings_truncated: bool,
    pub coverage: FamilyCoverage,
    /// Per-check tri-state (`missing_primary_key`, `fk_without_index`, `naming_convention`,
    /// `nullability`, `orphan_table`, `migration_gap`, `destructive_migration`,
    /// `migration_immutability`, `schema_drift`).
    pub checks: Vec<FamilyCheck>,
    /// Severity histogram over every finding before the inline bound.
    #[serde(default)]
    pub severity_counts: BTreeMap<String, u64>,
    /// Complete finding-list artifact manifest, attached when the inline list was truncated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_artifact: Option<FindingsArtifactManifest>,
}

/// Work one analyze family skipped outside the effective scope, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyScopeSkip {
    /// What was not analyzed (e.g. `Rust targets outside path_prefix \`scripts/ci\``).
    pub what: String,
    /// Why it was skipped; never a timeout.
    pub reason: String,
}

/// The effective analyze scope applied to one family and what it skipped outside that scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyScopeReport {
    /// Whether this family honored the requested scope (`false` = the family ran over the whole
    /// tree).
    pub applied: bool,
    /// Effective path prefix; present when the family honored it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Effective include globs.
    pub include: Vec<String>,
    /// Effective exclude globs.
    pub exclude: Vec<String>,
    /// What this family skipped outside the effective scope, with a reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_outside_scope: Vec<FamilyScopeSkip>,
}

/// One static-analysis family's report inside an `analyze` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyReport {
    /// `structure`, `complexity`, `duplication`, `dependency`, `quality`, `hunts` or
    /// `documentation`.
    pub family: String,
    pub status: FamilyStatus,
    /// Why the family failed, degraded or is unsupported; never a silent status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Bounded findings for `quality`, `hunts`, `dependency` and `documentation`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Findings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structure: Option<StructureSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub complexity: Option<ComplexityReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplication: Option<DuplicationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<DependencyInventory>,
    /// The `documentation` family's typed report (`coding.documentation/1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<DocumentationReport>,
    /// The `design` family's typed report (`coding.design/1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub design: Option<DesignReport>,
    /// The `tests` family's typed report (`coding.tests/1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tests: Option<TestsReport>,
    /// The `data_architecture` family's typed report (`coding.data_architecture/1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_architecture: Option<DataArchitectureReport>,
    /// Whether the request's analyze scope was applied: `Some(true)` for file-walking families
    /// with a scope, `Some(false)` for tool-driven families when a scope was requested, absent
    /// for legacy requests with no scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_applied: Option<bool>,
    /// Short note when scope was requested: the effective scope, or why it was not applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_note: Option<String>,
    /// The effective analyze scope applied to this family and what it skipped outside it;
    /// absent when the request carried no scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<FamilyScopeReport>,
    pub duration_ms: u64,
}

/// One source tree's `analyze` report: its detected ecosystem and every requested family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnalysisReport {
    /// Named source, for a multi-source job; absent for a single-source job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The detected ecosystem (`rust`, `python`, `typescript`, `javascript`, `go`, `c`, …).
    pub ecosystem: String,
    pub families: Vec<FamilyReport>,
}

/// How many components one SBOM report carries. A catalog for a large image tree is thousands of
/// components; the result line would otherwise be dominated by the SBOM alone.
pub const MAX_SBOM_COMPONENTS: usize = 100;

/// One component of an SBOM: what it is, where it came from, and under which licence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomComponent {
    /// The component's name.
    pub name: String,
    /// The resolved version, when the cataloguer states one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The package URL identifying the component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// The component kind (`library`, `application`, `operating-system`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The licences the cataloguer recorded (SPDX ids, names or expressions).
    pub licenses: Vec<String>,
}

/// The SBOM for one `sbom` job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomReport {
    /// The source the catalog was built for, for a multi-source job. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The document format the cataloguer was asked for, e.g. `cyclonedx-json`.
    pub format: String,
    /// The format specification version (`1.6` for a current `CycloneDX` document), when stated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    /// The cataloguer's own version when its report states one, else its image name.
    pub tool: String,
    /// The catalogued components.
    pub components: Vec<SbomComponent>,
    /// The true component total, even when `components` was trimmed.
    pub count: usize,
    /// Whether `components` was trimmed to fit [`MAX_SBOM_COMPONENTS`].
    pub truncated: bool,
}

impl SbomReport {
    /// Build a report bounded to [`MAX_SBOM_COMPONENTS`] components. `count` and `truncated`
    /// always describe the full input.
    #[must_use]
    pub fn bounded(
        source: Option<String>,
        format: String,
        spec_version: Option<String>,
        tool: String,
        components: Vec<SbomComponent>,
    ) -> Self {
        let count = components.len();
        let mut components = components;
        components.truncate(MAX_SBOM_COMPONENTS);
        let truncated = count > components.len();
        Self {
            source,
            format,
            spec_version,
            tool,
            components,
            count,
            truncated,
        }
    }
}

/// Where the code came from, in the result.
#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    /// The source's name, for a multi-source job. Absent for a single-source job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `inline` or `git`.
    pub kind: String,
    /// Number of files written for an inline source; 0 for git.
    pub files: usize,
    /// The checked-out commit for a git source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

/// One analysis engine/scanner that produced a structured report in this job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProvenanceEngine {
    /// Family that ran (`duplication`).
    pub family: String,
    /// Engine name (`coding-duplication`).
    pub name: String,
    /// Engine version (`6.0.0`).
    pub version: String,
    /// Report/artifact contract (`coding.duplication/6`).
    pub contract: String,
    /// Human-readable identity (`coding-duplication 6.0.0`), so a consumer never has to compose
    /// it or invent one.
    pub family_version: String,
}

/// Job-level provenance: which engines ran and where the scanned commit came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobProvenance {
    /// Engines that produced structured analysis reports in this job (deduplicated, sorted).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<ProvenanceEngine>,
    /// Authoritative checked-out commit for a git source; `null` for an uploaded, inline or
    /// workspace source (the service never invents a commit for an upload).
    pub resolved_commit: Option<String>,
    /// `job_result` when `resolved_commit` came from the checkout; `client_head` for an uploaded
    /// source (the client asserts HEAD; the service proves only the archive sha256 binding);
    /// `null` when no commit applies.
    pub commit_provenance: Option<String>,
}

/// Whether the Pod log was truncated when the worker read it.
#[derive(Debug, Clone, Serialize)]
pub struct LogInfo {
    /// Always `false` from the runner; the worker sets it when its capped read truncated.
    pub truncated: bool,
}

/// What the compilation cache did for this job.
///
/// Informational only: the verdict comes from the checks, and a job whose cache was unreachable
/// renders exactly like one whose cache missed every time. Reporting it is what makes the warm/cold
/// measurement possible without scraping logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub errors: u64,
}

/// The value inside the final `{"coding_result": …}` line.
/// One file a mutating job changed. The caller decodes `data` (gzip, then base64) and applies
/// it through `POST /api/workspaces/apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedFile {
    /// Path relative to the source root.
    pub path: String,
    /// sha256 of the uncompressed bytes, so the caller can verify before applying.
    pub sha256: String,
    /// Size of the uncompressed bytes.
    pub size: u64,
    /// Always `gzip+base64`.
    pub encoding: &'static str,
    /// gzip-compressed bytes, base64-encoded (no line breaks).
    pub data: String,
}

/// The manifest of changed files stored through the job artifact transport instead of inline in
/// the result line. The caller pages them through `POST /api/jobs/files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FilesArtifact {
    /// Number of changed files stored for this job.
    pub count: usize,
    /// Sum of the changed files' uncompressed sizes, in bytes.
    pub total_bytes: u64,
    /// The digest of the whole set ([`crate::change_set::digest`]), checked before it is applied.
    pub sha256: String,
}

/// Changes a mutating job made that its result does not carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IgnoredChanges {
    /// How many files and links were written, created or removed and not returned.
    pub count: usize,
    /// Where they are, largest first: each skipped directory or link (at most 50).
    pub paths: Vec<IgnoredPath>,
}

/// One skipped directory (or link) and how many entries changed in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IgnoredPath {
    pub path: String,
    pub count: usize,
}

/// One failing test named in a structured [`TestReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestFailure {
    /// Test name (`classname::name` for pytest/JUnit, test path for nextest).
    pub name: String,
    /// Source file or suite, when the report names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The failure message, bounded to 2,000 characters.
    pub message: String,
}

/// The structured result of one test plan step, parsed from its `JUnit` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestReport {
    /// The source this plan ran against, for a multi-source job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The check/step that produced it (`pytest`, `nextest`).
    pub check: String,
    /// Tests reported.
    pub total: usize,
    /// Tests that passed.
    pub passed: usize,
    /// Tests that failed or errored.
    pub failed: usize,
    /// Tests skipped or ignored.
    pub skipped: usize,
    /// Failing tests, bounded at construction.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<TestFailure>,
    /// Whether `failures` is shorter than `failed`.
    pub truncated: bool,
}

/// [`RunnerResult::error_code`] when an uploaded source could not be fetched. It says nothing about
/// the code: the worker turns it into a retryable job error.
pub const SOURCE_UNAVAILABLE: &str = "source_unavailable";

/// [`RunnerResult::error_code`] when the kernel killed a process of the job for memory, and the code
/// of the job error the worker makes of it.
pub const OUT_OF_MEMORY: &str = "out_of_memory";

/// How many names a summary spells out before it counts the rest.
const MAX_SCOPE_NAMES_IN_SUMMARY: usize = 5;

/// What a Rust job built, when that is not simply the whole source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildScope {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub test_targets: Vec<String>,
    /// The directories cargo ran in, when a source named one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    /// Whether packages of the workspace may have been left out. Such a result is not a verdict
    /// about the whole workspace.
    pub partial: bool,
    /// What a partial run did not look at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

impl BuildScope {
    /// The scope of one job, or `None` when it is not limited or does not run cargo.
    #[must_use]
    pub fn of(kind: JobKind, input: &JobInput) -> Option<Self> {
        if !matches!(
            kind,
            JobKind::Test | JobKind::Lint | JobKind::Check | JobKind::Build
        ) {
            return None;
        }
        let options = &input.options;
        let roots: Vec<String> = input
            .sources
            .iter()
            .filter(|named| named.profile.is_rust())
            .filter_map(|named| named.root.clone())
            .collect();
        if !options.selects_build() && roots.is_empty() {
            return None;
        }
        let partial =
            !(options.packages.is_empty() && options.test_targets.is_empty() && roots.is_empty());
        Some(Self {
            packages: options.packages.clone(),
            features: options.features.clone(),
            test_targets: options.test_targets.clone(),
            roots,
            partial,
            note: partial.then_some(
                "only this selection and its dependencies were built; packages that depend on it \
                 were not built, linted or tested",
            ),
        })
    }

    /// The selection in a few words, for the summary.
    #[must_use]
    pub fn label(&self) -> String {
        let named = |what: &str, names: &[String]| -> Option<String> {
            if names.is_empty() {
                return None;
            }
            let shown = names
                .iter()
                .take(MAX_SCOPE_NAMES_IN_SUMMARY)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let rest = names.len().saturating_sub(MAX_SCOPE_NAMES_IN_SUMMARY);
            Some(if rest == 0 {
                format!("{what} {shown}")
            } else {
                format!("{what} {shown} and {rest} more")
            })
        };
        let text = [
            named("package", &self.packages),
            named("test target", &self.test_targets),
            named("root", &self.roots),
            named("feature", &self.features),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("; ");
        if self.partial {
            format!("{text} only")
        } else {
            format!("with {text}")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RunnerResult {
    /// The verdict.
    pub status: Status,
    /// One line a human can read without parsing.
    pub summary: String,
    /// The shard a partitioned `test` job ran (`count:2/4`). Such a result is not a verdict about
    /// the whole suite.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<String>,
    /// What a Rust `test`, `lint`, `check` or `build` job was limited to. Absent when the job
    /// named no packages, features, test targets or root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_scope: Option<BuildScope>,
    /// Every step that ran, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<Check>,
    /// Where the code came from, for a single-source job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceInfo>,
    /// Every source of a multi-source job, in the order the job declared them. A single-source
    /// job reports `source` instead, so its result keeps the shape callers already parse.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceInfo>,
    /// Job-level scanner/family identity and resolved commit provenance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<JobProvenance>,
    /// Why the spec or the source setup failed, when that is the outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// A stable code for an `error` the worker handles itself ([`SOURCE_UNAVAILABLE`],
    /// [`OUT_OF_MEMORY`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    /// Compilation-cache counters, when a cache was configured and it answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheStats>,
    /// The computed `OpenAPI` comparison, for `parity_openapi` only. It is bounded at construction
    /// ([`crate::parity::Report`] caps itself), because [`bounded_line`] can only trim
    /// `checks[].output_tail` — a report dropped wholesale would erase the difference set the
    /// caller came for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parity: Option<crate::parity::Report>,
    /// The computed database-schema comparison, for `parity_schema` only, bounded at construction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parity_schema: Option<crate::parity_schema::Report>,
    /// The computed behaviour replay report, for `parity_behaviour` only, bounded at construction
    /// while keeping every case entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parity_behaviour: Option<crate::parity_behaviour::Report>,
    /// The `coding.contracts/1` report document, for `contract` only. Present for a single-source
    /// contract job; absent for every other kind and for multi-source jobs (whose per-source
    /// reports stay on each check's `output_tail`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contracts: Option<crate::contracts::Report>,
    /// The computed `PyPI`→crate map, for `crate_map` only. Each report is bounded at construction
    /// ([`CrateMapReport::bounded`]); [`bounded_line`] still halves the entry lists if a job
    /// carries several reports and overflows.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub crate_maps: Vec<CrateMapReport>,
    /// The computed software bill of materials, for `sbom` only. Each report is bounded at
    /// construction ([`SbomReport::bounded`]); [`bounded_line`] still halves the component lists if
    /// a job carries several reports and overflows.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sboms: Vec<SbomReport>,
    /// Static-analysis family reports, for `analyze` only, one entry per source tree.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub analysis: Vec<AnalysisReport>,
    /// Canonical consolidated clean-code summary (`coding.clean_code/1`), computed by the worker
    /// into an `analyze` job result whose requested families include at least one clean-code
    /// aspect. Absent for every other analyze run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clean_code: Option<crate::runner::clean_code::Summary>,
    /// Structured test results parsed from the `JUnit` reports of `pytest`/`nextest` steps.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<TestReport>,
    /// Normalized coverage for a `test` job that set `input.options.coverage`. Present whenever
    /// coverage was requested, `computed: false` with an `error` when it could not be produced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageReport>,
    /// Bounded test names for a `test` job that set `input.options.list_tests`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_tests: Option<TestListReport>,
    /// Files a mutating job (`format`, `lock`) changed in the tree, each gzip-compressed and
    /// base64-encoded so the whole result stays inside [`RESULT_LINE_BUDGET`]. Empty for every
    /// other kind, and empty when the changes were stored through the artifact transport.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ChangedFile>,
    /// The manifest of changed files stored through the job artifact transport when they do not
    /// fit the inline result line (or were requested as an artifact).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_artifact: Option<FilesArtifact>,
    /// Files a mutating `command` job removed. They are applied together with the changed files,
    /// which are then always stored through the artifact transport.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deleted_files: Vec<String>,
    /// Changes under directories the change detection skips (`dist`, `build`, `bin`, `target`, …)
    /// and changed links. They are **not** in `files` and are never applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignored_changes: Option<IgnoredChanges>,
    /// Bounded stdout of a `command` job; absent for every other kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    /// Bounded stderr of a `command` job; absent for every other kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    /// Whether the captured stdout hit [`crate::runner::command::MAX_STDOUT_BYTES`].
    #[serde(skip_serializing_if = "is_false")]
    pub stdout_truncated: bool,
    /// Whether the captured stderr hit [`crate::runner::command::MAX_STDERR_BYTES`].
    #[serde(skip_serializing_if = "is_false")]
    pub stderr_truncated: bool,
    /// Log-read metadata.
    pub log: LogInfo,
}

/// Serde's `skip_serializing_if` for a bool field.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

impl RunnerResult {
    /// A result with no checks yet.
    pub fn new(status: Status, summary: impl Into<String>) -> Self {
        Self {
            status,
            summary: summary.into(),
            partition: None,
            build_scope: None,
            checks: Vec::new(),
            source: None,
            sources: Vec::new(),
            provenance: None,
            error: None,
            error_code: None,
            cache: None,
            parity: None,
            parity_schema: None,
            parity_behaviour: None,
            contracts: None,
            crate_maps: Vec::new(),
            sboms: Vec::new(),
            analysis: Vec::new(),
            clean_code: None,
            tests: Vec::new(),
            coverage: None,
            list_tests: None,
            files: Vec::new(),
            files_artifact: None,
            deleted_files: Vec::new(),
            ignored_changes: None,
            stdout: None,
            stderr: None,
            stdout_truncated: false,
            stderr_truncated: false,
            log: LogInfo { truncated: false },
        }
    }

    /// Attach the canonical clean-code summary.
    #[must_use]
    pub fn with_clean_code(mut self, clean_code: crate::runner::clean_code::Summary) -> Self {
        self.clean_code = Some(clean_code);
        self
    }

    /// Attach the source summary of a single-source job.
    #[must_use]
    pub fn with_source(mut self, source: Option<SourceInfo>) -> Self {
        self.source = source;
        self
    }

    /// Attach the sources of a multi-source job.
    #[must_use]
    pub fn with_sources(mut self, sources: Vec<SourceInfo>) -> Self {
        self.sources = sources;
        self
    }

    /// Attach job-level engine and commit provenance.
    #[must_use]
    pub fn with_provenance(mut self, provenance: Option<JobProvenance>) -> Self {
        self.provenance = provenance;
        self
    }

    /// Build and attach job-level provenance from the attached sources and analysis reports.
    /// Git sources record the resolved checkout commit with `commit_provenance: "job_result"`;
    /// uploaded sources keep `resolved_commit: null` with `commit_provenance: "client_head"`;
    /// inline/workspace sources record no commit provenance.
    pub fn record_provenance(&mut self) {
        let source = if let Some(source) = &self.source {
            Some((source.kind.as_str(), source.commit.clone()))
        } else if self.sources.len() == 1 {
            self.sources
                .first()
                .map(|source| (source.kind.as_str(), source.commit.clone()))
        } else {
            None
        };
        let (resolved_commit, commit_provenance) = match source {
            Some(("git", commit)) => (commit, Some("job_result".to_owned())),
            Some(("upload", _)) => (None, Some("client_head".to_owned())),
            _ => (None, None),
        };
        let mut engines: Vec<ProvenanceEngine> = Vec::new();
        for report in &self.analysis {
            for family in &report.families {
                if let Some(duplication) = &family.duplication {
                    let engine = &duplication.engine;
                    let entry = ProvenanceEngine {
                        family: "duplication".to_owned(),
                        name: engine.name.to_owned(),
                        version: engine.version.to_owned(),
                        contract: engine.contract.to_owned(),
                        family_version: format!("{} {}", engine.name, engine.version),
                    };
                    if !engines.contains(&entry) {
                        engines.push(entry);
                    }
                }
            }
        }
        engines.sort_by(|left, right| {
            left.family
                .cmp(&right.family)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.version.cmp(&right.version))
                .then_with(|| left.contract.cmp(&right.contract))
        });
        self.provenance = Some(JobProvenance {
            engines,
            resolved_commit,
            commit_provenance,
        });
    }

    /// Attach the `coding.contracts/1` report of a `contract` job.
    #[must_use]
    pub fn with_contracts(mut self, contracts: Option<crate::contracts::Report>) -> Self {
        self.contracts = contracts;
        self
    }

    /// Attach the bounded crate-map reports of a `crate_map` job.
    #[must_use]
    pub fn with_crate_maps(mut self, crate_maps: Vec<CrateMapReport>) -> Self {
        self.crate_maps = crate_maps;
        self
    }

    /// Attach the changed files of a mutating job.
    #[must_use]
    pub fn with_files(mut self, files: Vec<ChangedFile>) -> Self {
        self.files = files;
        self
    }

    /// Attach the artifact manifest of a mutating job whose files were uploaded server-side.
    #[must_use]
    pub fn with_files_artifact(mut self, artifact: Option<FilesArtifact>) -> Self {
        self.files_artifact = artifact;
        self
    }

    /// Attach the bounded SBOM reports of an `sbom` job.
    #[must_use]
    pub fn with_sboms(mut self, sboms: Vec<SbomReport>) -> Self {
        self.sboms = sboms;
        self
    }

    /// Attach the static-analysis family reports of an `analyze` job.
    #[must_use]
    pub fn with_analysis(mut self, analysis: Vec<AnalysisReport>) -> Self {
        self.analysis = analysis;
        self
    }

    /// Attach an error explanation.
    #[must_use]
    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }
}

/// Write the result as the last stdout line.
///
/// Returns `true` when the line was written. A `false` return is the only case where the process
/// should exit non-zero: no result line means the worker has nothing to read.
#[must_use]
pub fn emit(result: &RunnerResult) -> bool {
    match bounded_line(result) {
        Some(line) => {
            // One write for the newline and the line: a background child can still be printing,
            // and a partial line of it must not fuse with the JSON. `println!` would write the
            // newline on its own.
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(format!("\n{line}\n").as_bytes())
                .and_then(|()| stdout.flush())
                .is_ok()
        }
        None => false,
    }
}

/// Serialise the result inside [`RESULT_LINE_BUDGET`].
///
/// A multi-source job runs a plan per source, so a job that fails everywhere can carry dozens of
/// [`MAX_CHECK_OUTPUT_BYTES`]-sized tails. The worker reads at most 256 KiB of log and keeps the END; a line larger than
/// that is cut at its head and can no longer be parsed, which the worker must never read as a
/// pass. So the producer bounds its own line: output tails are replaced by a marker, newest
/// first, until the line fits; then the parity and contract reports drop entries, and findings,
/// crate maps and SBOMs are halved. Checks, names and the verdict always survive.
#[allow(clippy::too_many_lines)] // reason: one bounded trim sequence; order is the budget contract.
fn bounded_line(result: &RunnerResult) -> Option<String> {
    let mut result = result.clone();
    let mut line = serialise(&result)?;
    for index in (0..result.checks.len()).rev() {
        if line.len() <= RESULT_LINE_BUDGET {
            break;
        }
        if result.checks[index].output_tail.is_some() {
            result.checks[index].output_tail = Some(TAIL_DROPPED.to_owned());
            line = serialise(&result)?;
        }
    }
    // A parity report caps itself when it is built, so this only fires if that cap ever regresses:
    // the counts and the verdict survive, the per-route detail does not.
    if line.len() > RESULT_LINE_BUDGET
        && let Some(report) = result.parity.as_mut()
    {
        report.drop_entries();
        line = serialise(&result)?;
    }
    if line.len() > RESULT_LINE_BUDGET
        && let Some(report) = result.parity_schema.as_mut()
    {
        report.drop_entries();
        line = serialise(&result)?;
    }
    if line.len() > RESULT_LINE_BUDGET
        && let Some(report) = result.parity_behaviour.as_mut()
    {
        report.drop_entries();
        line = serialise(&result)?;
    }
    // The contract report is bounded at construction; if a job still overflows, drop its per-item
    // detail lists (including parse errors and allowlist/ratchet detail) while keeping the schema,
    // mode, status and summary counts. The trim downgrades a passed report to incomplete.
    if line.len() > RESULT_LINE_BUDGET && result.contracts.is_some() {
        if let Some(report) = result.contracts.as_mut() {
            report.drop_entries();
        }
        for check in &mut result.checks {
            if check.name.starts_with("contract.") && check.status == CheckStatus::Passed {
                check.status = CheckStatus::Failed;
            }
        }
        if result.status == Status::Succeeded {
            result.status = Status::Failed;
        }
        line = serialise(&result)?;
        if line.len() > RESULT_LINE_BUDGET {
            if let Some(report) = result.contracts.as_mut() {
                report.allowlist = None;
                report.ratchet = None;
            }
            line = serialise(&result)?;
        }
    }
    // Findings are capped per check when built; a job with many checks can still overflow. Halve
    // the item lists (keeping the true counts and `truncated`) until the line fits. The summary
    // that matters to a reader — how many findings — is a number, and numbers survive.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for check in &mut result.checks {
            if let Some(findings) = check.findings.as_mut()
                && findings.items.len() > 1
            {
                findings.items.truncate(findings.items.len() / 2);
                findings.truncated = true;
                trimmed = true;
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    // Test failure detail is bounded per report; halve the failure lists if a multi-source job
    // still overflows, keeping the counts and failure totals.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.tests {
            if report.failures.len() > 1 {
                report.failures.truncate(report.failures.len() / 2);
                report.truncated = true;
                trimmed = true;
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    // Each crate-map report caps itself at construction; a job with several sources can still
    // overflow. Halve the entry lists (the counts and `truncated` survive) until the line fits.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.crate_maps {
            if !report.mapped.is_empty() {
                report.mapped.truncate(report.mapped.len() / 2);
                report.truncated = true;
                trimmed = true;
            }
            if !report.unmapped.is_empty() {
                report.unmapped.truncate(report.unmapped.len() / 2);
                report.truncated = true;
                trimmed = true;
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    // Coverage and test-discovery lists cap themselves at construction; halve them if a job
    // still overflows, keeping the totals/count and marking the list clipped.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        if let Some(coverage) = result.coverage.as_mut()
            && coverage.files.len() > 1
        {
            coverage.files.truncate(coverage.files.len() / 2);
            coverage.files_clipped = true;
            trimmed = true;
        }
        if let Some(list) = result.list_tests.as_mut()
            && list.names.len() > 1
        {
            list.names.truncate(list.names.len() / 2);
            list.truncated = true;
            trimmed = true;
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    // The same for SBOM reports: halve the component lists, keeping the true counts and the
    // truncation flag, until the line fits.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.sboms {
            if !report.components.is_empty() {
                report.components.truncate(report.components.len() / 2);
                report.truncated = true;
                trimmed = true;
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    // Analysis family reports carry bounded findings, dependency inventories and top complexity
    // lists; several sources can still overflow. Halve those lists, keeping the true counts and
    // truncation flags, until the line fits.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.analysis {
            for family in &mut report.families {
                if let Some(findings) = family.findings.as_mut()
                    && findings.items.len() > 1
                {
                    findings.items.truncate(findings.items.len() / 2);
                    findings.truncated = true;
                    trimmed = true;
                }
                if let Some(dependencies) = family.dependencies.as_mut()
                    && !dependencies.items.is_empty()
                {
                    dependencies.items.truncate(dependencies.items.len() / 2);
                    dependencies.truncated = true;
                    trimmed = true;
                }
                if let Some(complexity) = family.complexity.as_mut()
                    && complexity.top.len() > 1
                {
                    complexity.top.truncate(complexity.top.len() / 2);
                    complexity.truncated = true;
                    trimmed = true;
                }
                if let Some(design) = family.design.as_mut() {
                    if design.findings.len() > 1 {
                        design.findings.truncate(design.findings.len() / 2);
                        design.findings_truncated = true;
                        trimmed = true;
                    }
                    if design.metrics.suppressions.len() > 1 {
                        design
                            .metrics
                            .suppressions
                            .truncate(design.metrics.suppressions.len() / 2);
                        design.metrics.suppressions_truncated = true;
                        trimmed = true;
                    }
                }
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    // The canonical clean-code summary carries its own bounded inline findings. If the result
    // still overflows, halve those lists while keeping the true totals, severity counts and
    // artifact pointers intact.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        if let Some(summary) = result.clean_code.as_mut() {
            for aspect in &mut summary.aspects {
                if aspect.findings.len() > 1 {
                    aspect.findings.truncate(aspect.findings.len() / 2);
                    aspect.findings_truncated = true;
                    trimmed = true;
                }
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    // Duplication detail has its own ordered fallback so the metadata (true counts, ratio,
    // gate, scope/coverage/options/config and the artifact manifest) always survives:
    // 1. halve the inline item list; 2. trim locations per cluster; 3. drop inline items from
    // the tail one at a time; 4. clear the inline items entirely.
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.analysis {
            for family in &mut report.families {
                if let Some(duplication) = family.duplication.as_mut()
                    && duplication.items.len() > 1
                {
                    duplication.items.truncate(duplication.items.len() / 2);
                    duplication
                        .add_truncation_reason(DuplicationTruncationReason::ResultLineBudget);
                    duplication.refresh_counts();
                    trimmed = true;
                }
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.analysis {
            for family in &mut report.families {
                if let Some(duplication) = family.duplication.as_mut() {
                    let mut cut = false;
                    for cluster in &mut duplication.items {
                        if cluster.locations.len() > 1 {
                            cluster
                                .locations
                                .truncate((cluster.locations.len() / 2).max(1));
                            cluster.locations_omitted = cluster
                                .locations_total
                                .saturating_sub(cluster.locations.len());
                            cut = true;
                        }
                    }
                    if cut {
                        duplication
                            .add_truncation_reason(DuplicationTruncationReason::ResultLineBudget);
                        duplication.refresh_counts();
                        trimmed = true;
                    }
                }
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.analysis {
            for family in &mut report.families {
                if let Some(duplication) = family.duplication.as_mut()
                    && !duplication.items.is_empty()
                {
                    duplication.items.pop();
                    duplication
                        .add_truncation_reason(DuplicationTruncationReason::ResultLineBudget);
                    duplication.refresh_counts();
                    trimmed = true;
                }
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    while line.len() > RESULT_LINE_BUDGET {
        let mut trimmed = false;
        for report in &mut result.analysis {
            for family in &mut report.families {
                if let Some(duplication) = family.duplication.as_mut()
                    && !duplication.items.is_empty()
                {
                    duplication.items.clear();
                    duplication
                        .add_truncation_reason(DuplicationTruncationReason::ResultLineBudget);
                    duplication.refresh_counts();
                    trimmed = true;
                }
            }
        }
        if !trimmed {
            break;
        }
        line = serialise(&result)?;
    }
    Some(line)
}

fn serialise(result: &RunnerResult) -> Option<String> {
    match serde_json::to_string(&serde_json::json!({ "coding_result": result })) {
        Ok(line) => Some(line),
        Err(err) => {
            eprintln!("coding-runner: could not serialise the result: {err}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_are_stable() {
        assert_eq!(
            serde_json::to_string(&Status::InvalidSpec).unwrap(),
            "\"invalid_spec\""
        );
        assert_eq!(
            serde_json::to_string(&CheckStatus::Failed).unwrap(),
            "\"failed\""
        );
    }

    #[test]
    fn a_result_carries_checks_and_an_optional_source() {
        let mut result = RunnerResult::new(Status::Failed, "1 of 1 checks failed");
        result.checks.push(Check {
            source: None,
            name: "cargo test".to_owned(),
            status: CheckStatus::Failed,
            exit_code: Some(101),
            signal: None,
            duration_ms: 812,
            output_tail: Some("assertion failed".to_owned()),
            findings: None,
            reason: None,
        });
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["checks"][0]["exit_code"], 101);
        assert_eq!(value["checks"][0]["output_tail"], "assertion failed");
        // A single-source job's result must not grow the fields multi-source introduced.
        assert!(value.get("source").is_none());
        assert!(value.get("sources").is_none());
        assert!(value["checks"][0].get("source").is_none());
        assert!(value["checks"][0].get("signal").is_none());
        assert!(value.get("error").is_none());
    }

    fn rust_job(options: &serde_json::Value, root: Option<&str>) -> JobInput {
        let source = serde_json::json!({"kind": "upload", "id": "u"});
        let input = match root {
            Some(root) => serde_json::json!({
                "sources": [{"name": "target", "profile": "rust", "source": source, "root": root}],
                "options": options
            }),
            None => serde_json::json!({"source": source, "options": options}),
        };
        serde_json::from_value(input).expect("a job input")
    }

    #[test]
    fn ps3_a_limited_build_says_what_it_left_out() {
        let input = rust_job(&serde_json::json!({"packages": ["alpha", "beta"]}), None);
        let scope = BuildScope::of(JobKind::Test, &input).expect("a scope");
        assert_eq!(scope.label(), "package alpha, beta only");
        let value = serde_json::to_value(&scope).expect("json");
        assert_eq!(value["packages"], serde_json::json!(["alpha", "beta"]));
        assert_eq!(value["partial"], true);
        assert!(
            value["note"]
                .as_str()
                .is_some_and(|note| note.contains("not built, linted or tested")),
            "{value}"
        );
        assert!(value.get("features").is_none(), "{value}");

        let input = rust_job(&serde_json::json!({}), Some("crates/alpha"));
        let scope = BuildScope::of(JobKind::Lint, &input).expect("a scope");
        assert_eq!(scope.label(), "root crates/alpha only");
        assert!(scope.partial);
    }

    #[test]
    fn ps3_features_alone_leave_nothing_out() {
        let input = rust_job(&serde_json::json!({"features": ["tls"]}), None);
        let scope = BuildScope::of(JobKind::Build, &input).expect("a scope");
        assert_eq!(scope.label(), "with feature tls");
        assert!(!scope.partial);
        assert_eq!(scope.note, None);
    }

    #[test]
    fn ps3_a_whole_build_has_no_scope() {
        let input = rust_job(&serde_json::json!({"test_filter": "test(x)"}), None);
        assert_eq!(BuildScope::of(JobKind::Test, &input), None);
        let value = serde_json::to_value(RunnerResult::new(Status::Succeeded, "ok")).expect("json");
        assert!(value.get("build_scope").is_none(), "{value}");
    }

    #[test]
    fn ps3_a_long_selection_is_counted_in_the_summary() {
        let packages: Vec<String> = (0..32).map(|n| format!("p{n}")).collect();
        let input = rust_job(&serde_json::json!({ "packages": packages }), None);
        let scope = BuildScope::of(JobKind::Check, &input).expect("a scope");
        assert_eq!(scope.label(), "package p0, p1, p2, p3, p4 and 27 more only");
        assert_eq!(scope.packages.len(), 32);
    }

    #[test]
    fn a_signal_killed_check_carries_its_signal_only_when_present() {
        let mut result = RunnerResult::new(Status::Failed, "1 of 1 checks failed");
        result.checks.push(Check {
            source: None,
            name: "cargo clippy".to_owned(),
            status: CheckStatus::Failed,
            exit_code: None,
            signal: Some(9),
            duration_ms: 10,
            output_tail: None,
            findings: None,
            reason: None,
        });
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["checks"][0]["signal"], 9);
        assert!(value["checks"][0].get("exit_code").is_none());
    }

    #[test]
    fn a_multi_source_result_names_every_check_and_source() {
        let mut result =
            RunnerResult::new(Status::Failed, "1 of 2 checks failed").with_sources(vec![
                SourceInfo {
                    name: Some("target".to_owned()),
                    kind: "git".to_owned(),
                    files: 0,
                    commit: Some("abc123".to_owned()),
                },
                SourceInfo {
                    name: Some("source-1".to_owned()),
                    kind: "git".to_owned(),
                    files: 0,
                    commit: None,
                },
            ]);
        result.checks.push(Check {
            source: Some("target".to_owned()),
            name: "cargo fmt".to_owned(),
            status: CheckStatus::Passed,
            exit_code: Some(0),
            signal: None,
            duration_ms: 4,
            output_tail: None,
            findings: None,
            reason: None,
        });
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["sources"][0]["name"], "target");
        assert_eq!(value["checks"][0]["source"], "target");
        assert!(value.get("source").is_none());
    }

    #[test]
    fn the_result_line_stays_inside_its_budget() {
        // 40 failing checks with full tails is what a large multi-source job looks like; the
        // unbounded line would be ~320 KiB, over the worker's 256 KiB log read.
        let mut result = RunnerResult::new(Status::Failed, "40 of 40 checks failed");
        for index in 0..40 {
            result.checks.push(Check {
                source: Some(format!("source-{index}")),
                name: "cargo test".to_owned(),
                status: CheckStatus::Failed,
                exit_code: Some(101),
                signal: None,
                duration_ms: 1,
                output_tail: Some("x".repeat(MAX_CHECK_OUTPUT_BYTES)),
                findings: None,
                reason: None,
            });
        }
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        // The bounded line is still one parseable document with all its checks.
        let value: serde_json::Value = serde_json::from_str(&line).expect("parses");
        assert_eq!(
            value["coding_result"]["checks"].as_array().unwrap().len(),
            40
        );
    }

    fn mapping(pypi: &str, crates: usize) -> CrateMapping {
        CrateMapping {
            pypi: pypi.to_owned(),
            version: None,
            dev: false,
            crates: (0..crates).map(|index| format!("crate-{index}")).collect(),
            tools: Vec::new(),
            note: None,
        }
    }

    #[test]
    fn crate_map_report_bounds_its_entries() {
        let small = CrateMapReport::bounded(
            Some("target".to_owned()),
            "2026-12-01".to_owned(),
            vec![mapping("flask", 1), mapping("pytest", 0)],
            vec!["internal-lib".to_owned()],
        );
        assert_eq!(small.count, 3);
        assert!(!small.truncated);
        assert_eq!(small.mapped.len(), 2);
        assert_eq!(small.unmapped.len(), 1);
        // Absent optional fields stay off the wire.
        let value = serde_json::to_value(&small).unwrap();
        assert!(value["mapped"][0].get("version").is_none());
        assert!(value["mapped"][0].get("note").is_none());
        let value = serde_json::to_value(CrateMapReport::bounded(
            None,
            "v1".to_owned(),
            Vec::new(),
            Vec::new(),
        ))
        .unwrap();
        assert!(value.get("source").is_none());

        // Mapped entries keep their place first; unmapped names fill the remaining budget.
        let mapped: Vec<CrateMapping> = (0..200)
            .map(|index| mapping(&format!("pkg-{index}"), 1))
            .collect();
        let unmapped: Vec<String> = (0..200).map(|index| format!("unknown-{index}")).collect();
        let over = CrateMapReport::bounded(None, "v1".to_owned(), mapped, unmapped);
        assert_eq!(over.count, 400);
        assert!(over.truncated);
        assert_eq!(over.mapped.len(), 200);
        assert_eq!(over.unmapped.len(), MAX_CRATE_MAP_ENTRIES - 200);
    }

    #[test]
    fn a_crate_map_line_stays_inside_the_budget() {
        // A full report of 256 entries with substantial notes is ~215 KiB on its own: over the
        // budget before any check output is added.
        let mapped: Vec<CrateMapping> = (0..MAX_CRATE_MAP_ENTRIES)
            .map(|index| CrateMapping {
                pypi: format!("package-{index}"),
                version: Some("1.2.3".to_owned()),
                dev: index % 2 == 0,
                crates: vec!["some-crate-name".to_owned()],
                tools: vec!["some-tool-name".to_owned()],
                note: Some("x".repeat(700)),
            })
            .collect();
        let report = CrateMapReport::bounded(None, "map-2026-12-01".to_owned(), mapped, Vec::new());
        let result = RunnerResult::new(Status::Succeeded, "mapped the dependencies")
            .with_crate_maps(vec![report]);
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        // The report survives, trimmed, with its true count and the truncation flag.
        let value: serde_json::Value = serde_json::from_str(&line).expect("parses");
        let report = &value["coding_result"]["crate_maps"][0];
        assert_eq!(report["count"], MAX_CRATE_MAP_ENTRIES);
        assert!(report["truncated"].as_bool().unwrap());
        assert!(report["mapped"].as_array().unwrap().len() < MAX_CRATE_MAP_ENTRIES);
    }

    fn component(name: &str) -> SbomComponent {
        SbomComponent {
            name: name.to_owned(),
            version: Some("1.2.3".to_owned()),
            purl: Some(format!("pkg:pypi/{name}@1.2.3")),
            kind: Some("library".to_owned()),
            licenses: vec!["MIT".to_owned()],
        }
    }

    #[test]
    fn sbom_components_are_bounded() {
        let small = SbomReport::bounded(
            Some("target".to_owned()),
            "cyclonedx-json".to_owned(),
            Some("1.6".to_owned()),
            "1.57.0".to_owned(),
            vec![component("openssl"), component("musl")],
        );
        assert_eq!(small.count, 2);
        assert!(!small.truncated);
        assert_eq!(small.components.len(), 2);
        // Absent optional fields stay off the wire.
        let minimal = SbomReport::bounded(
            None,
            "cyclonedx-json".to_owned(),
            None,
            "syft".to_owned(),
            vec![SbomComponent {
                name: "unknown".to_owned(),
                version: None,
                purl: None,
                kind: None,
                licenses: Vec::new(),
            }],
        );
        let value = serde_json::to_value(&minimal).unwrap();
        assert!(value.get("source").is_none());
        assert!(value.get("spec_version").is_none());
        assert!(value["components"][0].get("version").is_none());
        assert!(value["components"][0].get("purl").is_none());
        assert!(value["components"][0].get("kind").is_none());

        let all: Vec<SbomComponent> = (0..MAX_SBOM_COMPONENTS + 5)
            .map(|index| component(&format!("package-{index}")))
            .collect();
        let over = SbomReport::bounded(
            None,
            "cyclonedx-json".to_owned(),
            Some("1.6".to_owned()),
            "1.57.0".to_owned(),
            all,
        );
        assert_eq!(over.count, MAX_SBOM_COMPONENTS + 5);
        assert_eq!(over.components.len(), MAX_SBOM_COMPONENTS);
        assert!(over.truncated);
    }

    #[test]
    fn an_sbom_line_stays_inside_the_budget() {
        // A full report of 100 components with a long purl and licence list is over the budget on
        // its own before any check output is added.
        let components: Vec<SbomComponent> = (0..MAX_SBOM_COMPONENTS)
            .map(|index| SbomComponent {
                name: format!("package-{index}"),
                version: Some("1.2.3".to_owned()),
                purl: Some(format!(
                    "pkg:pypi/package-{index}@1.2.3?{}",
                    "x".repeat(1500)
                )),
                kind: Some("library".to_owned()),
                licenses: vec!["y".repeat(1500)],
            })
            .collect();
        let report = SbomReport::bounded(
            None,
            "cyclonedx-json".to_owned(),
            Some("1.6".to_owned()),
            "1.57.0".to_owned(),
            components,
        );
        let result =
            RunnerResult::new(Status::Succeeded, "generated the sbom").with_sboms(vec![report]);
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        // The report survives, trimmed, with its true count and the truncation flag.
        let value: serde_json::Value = serde_json::from_str(&line).expect("parses");
        let report = &value["coding_result"]["sboms"][0];
        assert_eq!(report["count"], MAX_SBOM_COMPONENTS);
        assert!(report["truncated"].as_bool().unwrap());
        assert!(report["components"].as_array().unwrap().len() < MAX_SBOM_COMPONENTS);
    }

    fn duplication_report(
        clusters: usize,
        locations: usize,
        path_width: usize,
    ) -> DuplicationReport {
        let items: Vec<DuplicationCluster> = (0..clusters)
            .map(|cluster_index| DuplicationCluster {
                cluster_id: format!("cluster-{cluster_index}"),
                kind: "exact".to_owned(),
                language: "Rust".to_owned(),
                tokens: 120,
                lines: 12,
                similarity: 10_000,
                similarity_metric: "content_identity".to_owned(),
                granularity: "symbol".to_owned(),
                same_file: false,
                overlap_lines: 0,
                min_pairwise_similarity_bp: 10_000,
                actionable: true,
                locations_total: locations,
                locations_omitted: 0,
                locations: (0..locations)
                    .map(|location_index| DuplicationLocation {
                        path: format!(
                            "src/cluster-{cluster_index}/file-{location_index}-{}.rs",
                            "x".repeat(path_width)
                        ),
                        start_line: 1,
                        end_line: 12,
                        symbol: Some("duplicated_function_name".to_owned()),
                        role: "production".to_owned(),
                    })
                    .collect(),
            })
            .collect();
        let items_returned = items.len();
        let mut report = DuplicationReport {
            files: 100,
            loc: 10_000,
            clusters,
            items_returned,
            items_omitted: clusters.saturating_sub(items_returned),
            duplicated_lines: 1_200,
            ratio_bp: 1_200,
            items,
            ..DuplicationReport::default()
        };
        report.refresh_counts();
        report
    }

    fn analysis_with_duplication(report: DuplicationReport, source: &str) -> AnalysisReport {
        AnalysisReport {
            source: Some(source.to_owned()),
            ecosystem: "rust".to_owned(),
            families: vec![FamilyReport {
                family: "duplication".to_owned(),
                status: FamilyStatus::Ran,
                reason: None,
                findings: None,
                structure: None,
                complexity: None,
                duplication: Some(report),
                dependencies: None,
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                scope_applied: None,
                scope_note: None,
                scope: None,
                duration_ms: 1,
            }],
        }
    }

    #[test]
    fn multi_source_duplication_line_stays_inside_the_budget_and_keeps_counts() {
        // Six sources each carrying the maximum clusters and locations with long paths overflow
        // the 192 KiB line on their own; the detail must be clipped without losing the counts.
        let reports: Vec<AnalysisReport> = (0..6)
            .map(|index| {
                analysis_with_duplication(
                    duplication_report(MAX_DUPLICATION_CLUSTERS, MAX_DUPLICATION_LOCATIONS, 600),
                    &format!("source-{index}"),
                )
            })
            .collect();
        let result = RunnerResult::new(Status::Succeeded, "6 of 6 analysis families ran")
            .with_analysis(reports);
        let raw = serialise(&result).expect("serialises");
        assert!(
            raw.len() > RESULT_LINE_BUDGET,
            "fixture must overflow the budget: {} bytes",
            raw.len()
        );
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        let value: serde_json::Value = serde_json::from_str(&line).expect("parses");
        let analysis = value["coding_result"]["analysis"]
            .as_array()
            .expect("analysis array");
        assert_eq!(analysis.len(), 6);
        for report in analysis {
            let duplication = &report["families"][0]["duplication"];
            assert_eq!(duplication["clusters"], MAX_DUPLICATION_CLUSTERS);
            assert_eq!(duplication["duplicated_lines"], 1_200);
            assert_eq!(duplication["truncated"], true);
            assert_eq!(duplication["complete"], false);
            let items = duplication["items"].as_array().expect("items array");
            let clipped = items.len() < MAX_DUPLICATION_CLUSTERS
                || items.iter().any(|cluster| {
                    cluster["locations"]
                        .as_array()
                        .is_some_and(|locations| locations.len() < MAX_DUPLICATION_LOCATIONS)
                });
            assert!(
                clipped,
                "over-budget duplication detail must be clipped: {} items",
                items.len()
            );
            for cluster in items {
                let locations = cluster["locations"].as_array().expect("locations");
                let omitted = usize::try_from(
                    cluster["locations_omitted"]
                        .as_u64()
                        .expect("locations_omitted"),
                )
                .expect("fits");
                let total = usize::try_from(
                    cluster["locations_total"]
                        .as_u64()
                        .expect("locations_total"),
                )
                .expect("fits");
                assert_eq!(
                    omitted,
                    total - locations.len(),
                    "locations_omitted must stay in step after bounded_line trims locations"
                );
            }
        }
    }

    fn artifact_manifest(clusters: usize, locations: usize) -> DuplicationArtifactManifest {
        DuplicationArtifactManifest {
            format: "coding.duplication/6".to_owned(),
            encoding: "gzip+json".to_owned(),
            sha256: "a".repeat(64),
            compressed_bytes: 10,
            uncompressed_bytes: 20,
            clusters,
            locations,
            engine: DuplicationEngine::default(),
            complete: true,
        }
    }

    #[test]
    fn bounded_line_preserves_duplication_metadata_and_artifact_manifest() {
        let mut report =
            duplication_report(MAX_DUPLICATION_CLUSTERS, MAX_DUPLICATION_LOCATIONS, 600);
        report.gate = Some(DuplicationGate {
            metric: "exact-normalized-duplicated-lines/v1".to_owned(),
            basis: "u".to_owned(),
            kinds: vec!["exact".to_owned()],
            threshold_bp: 100,
            threshold_origin: "request".to_owned(),
            value_bp: 1_200,
            passed: false,
            exact_normalized_value_bp: 1_200,
            exact_normalized_passed: false,
            comparable_to_jscpd: false,
            enforced: false,
            verdict: "fail".to_owned(),
            indeterminate_reason: None,
            metrics: vec![DuplicationGateMetric {
                id: "exact-normalized-duplicated-lines/v1".to_owned(),
                kinds: vec!["exact".to_owned()],
                value_bp: 1_200,
                passed: false,
                verdict: "fail".to_owned(),
                advisory: false,
            }],
        });
        report.artifact = Some(artifact_manifest(
            MAX_DUPLICATION_CLUSTERS,
            MAX_DUPLICATION_CLUSTERS * MAX_DUPLICATION_LOCATIONS,
        ));
        let result = RunnerResult::new(Status::Succeeded, "1 of 1 analysis families ran")
            .with_analysis(vec![analysis_with_duplication(report, "source-0")]);
        let raw = serialise(&result).expect("serialises");
        assert!(
            raw.len() > RESULT_LINE_BUDGET,
            "fixture must overflow the budget: {} bytes",
            raw.len()
        );
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        let value: Value = serde_json::from_str(&line).expect("parses");
        let dup = &value["coding_result"]["analysis"][0]["families"][0]["duplication"];
        assert_eq!(dup["clusters"], MAX_DUPLICATION_CLUSTERS);
        assert_eq!(dup["duplicated_lines"], 1_200);
        assert_eq!(dup["gate"]["threshold_bp"], 100);
        assert_eq!(dup["gate"]["passed"], false);
        assert_eq!(dup["artifact"]["sha256"], "a".repeat(64));
        assert_eq!(dup["artifact"]["complete"], true);
        assert_eq!(dup["truncated"], true);
        assert_eq!(dup["complete"], false);
        assert!(
            dup["truncation_reasons"]
                .as_array()
                .is_some_and(|reasons| reasons.iter().any(|reason| reason == "result_line_budget"))
        );
        let returned =
            usize::try_from(dup["items_returned"].as_u64().expect("count")).expect("fits");
        assert_eq!(returned, dup["items"].as_array().expect("items").len());
        assert_eq!(
            usize::try_from(dup["items_omitted"].as_u64().expect("count")).expect("fits"),
            MAX_DUPLICATION_CLUSTERS - returned
        );
    }

    #[test]
    fn single_huge_cluster_drops_items_but_keeps_metadata() {
        let mut report = duplication_report(1, MAX_DUPLICATION_LOCATIONS, 250_000);
        report.artifact = Some(artifact_manifest(1, MAX_DUPLICATION_LOCATIONS));
        let result = RunnerResult::new(Status::Succeeded, "1 of 1 analysis families ran")
            .with_analysis(vec![analysis_with_duplication(report, "source-0")]);
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        let value: Value = serde_json::from_str(&line).expect("parses");
        let dup = &value["coding_result"]["analysis"][0]["families"][0]["duplication"];
        assert_eq!(dup["clusters"], 1);
        assert_eq!(dup["items"].as_array().expect("items").len(), 0);
        assert_eq!(dup["items_returned"], 0);
        assert_eq!(dup["items_omitted"], 1);
        assert_eq!(dup["truncated"], true);
        assert_eq!(dup["complete"], false);
        assert!(
            dup["truncation_reasons"]
                .as_array()
                .is_some_and(|reasons| reasons.iter().any(|reason| reason == "result_line_budget"))
        );
        assert_eq!(dup["artifact"]["sha256"], "a".repeat(64));
        assert_eq!(dup["artifact"]["complete"], true);
    }

    #[test]
    fn duplication_report_complete_is_derived_from_reasons_and_omissions() {
        // An empty clean report defaults complete and serializes the field always.
        let clean = DuplicationReport::default();
        assert!(clean.complete);
        assert!(!clean.truncated);
        let json: Value = serde_json::from_str(&serde_json::to_string(&clean).expect("serialises"))
            .expect("parses");
        assert_eq!(json["complete"], true);
        assert_eq!(json["coverage"]["complete"], true);

        // A truncation reason clears report completeness even though the file-coverage flag
        // stays true: coverage.complete is not cluster-list completeness.
        let mut reason_truncated = clean.clone();
        reason_truncated.add_truncation_reason(DuplicationTruncationReason::LocationCap);
        reason_truncated.refresh_counts();
        assert!(reason_truncated.coverage.complete);
        assert!(reason_truncated.truncated);
        assert!(!reason_truncated.complete);
        let json: Value =
            serde_json::from_str(&serde_json::to_string(&reason_truncated).expect("serialises"))
                .expect("parses");
        assert_eq!(json["complete"], false);
        assert_eq!(json["coverage"]["complete"], true);

        // Items omitted without a reason also clear completeness.
        let mut omitted = clean.clone();
        omitted.clusters = 3;
        omitted.items = Vec::new();
        omitted.refresh_counts();
        assert_eq!(omitted.items_omitted, 3);
        assert!(omitted.truncated);
        assert!(!omitted.complete);

        // Restoring the full item set and clearing the reasons restores completeness.
        omitted.clusters = 0;
        omitted.truncation_reasons.clear();
        omitted.refresh_counts();
        assert!(omitted.complete);
        assert!(!omitted.truncated);
    }

    #[test]
    fn truncation_reasons_carry_discovery_or_delivery_scope() {
        for reason in [
            DuplicationTruncationReason::WalkCap,
            DuplicationTruncationReason::FileCap,
            DuplicationTruncationReason::FileTooLarge,
            DuplicationTruncationReason::Unreadable,
            DuplicationTruncationReason::SymbolsCap,
            DuplicationTruncationReason::UnitCap,
            DuplicationTruncationReason::BlockCap,
            DuplicationTruncationReason::ShingleCap,
            DuplicationTruncationReason::NearCandidateCap,
            DuplicationTruncationReason::BudgetExhausted,
        ] {
            assert_eq!(reason.scope(), DuplicationTruncationScope::Discovery);
            assert!(reason.is_discovery());
            let detail = DuplicationTruncationDetail::bare(reason);
            let value = serde_json::to_value(&detail).expect("serialises");
            assert_eq!(value["scope"], "discovery", "{reason:?}");
        }
        for reason in [
            DuplicationTruncationReason::ClusterCap,
            DuplicationTruncationReason::LocationCap,
            DuplicationTruncationReason::ItemCap,
            DuplicationTruncationReason::ResultLineBudget,
            DuplicationTruncationReason::ArtifactCap,
        ] {
            assert_eq!(reason.scope(), DuplicationTruncationScope::Delivery);
            assert!(!reason.is_discovery());
            let detail = DuplicationTruncationDetail::bare(reason);
            let value = serde_json::to_value(&detail).expect("serialises");
            assert_eq!(value["scope"], "delivery", "{reason:?}");
        }
    }

    #[test]
    fn report_default_carries_six_contract_discovery_and_delivery() {
        let report = DuplicationReport::default();
        assert_eq!(report.engine.name, "coding-duplication");
        assert_eq!(report.engine.version, "6.0.0");
        assert_eq!(report.engine.contract, "coding.duplication/6");
        assert_eq!(report.mode, DuplicationMode::Bounded);
        assert!(report.discovery.complete);
        assert!(!report.discovery.budget_exhausted);
        assert!(report.discovery.cursor.is_none());
        assert!(report.delivery.complete);
        let json = serde_json::to_value(&report).expect("serialises");
        assert_eq!(json["mode"], "bounded");
        assert_eq!(json["discovery"]["complete"], true);
        assert_eq!(json["discovery"]["budget_exhausted"], false);
        assert!(json["discovery"]["cursor"].is_null());
        assert_eq!(json["discovery"]["enumeration"]["units_total"], 0);
        assert_eq!(json["discovery"]["representation"]["shingles_total"], 0);
        assert_eq!(json["discovery"]["candidates"]["candidate_pairs"], 0);
        assert_eq!(json["discovery"]["verification"]["pairs_remaining"], 0);
        assert_eq!(json["discovery"]["clustering"]["clusters_derived"], 0);
        assert_eq!(json["delivery"]["complete"], true);
        assert_eq!(json["delivery"]["items_returned"], 0);
    }

    #[test]
    fn refresh_counts_keeps_delivery_separate_from_discovery_completeness() {
        let mut report = DuplicationReport {
            clusters: 3,
            clusters_retained: 3,
            items: vec![DuplicationCluster {
                cluster_id: "c".to_owned(),
                kind: "exact".to_owned(),
                language: "Rust".to_owned(),
                tokens: 20,
                lines: 2,
                similarity: 10_000,
                similarity_metric: "content_identity".to_owned(),
                granularity: "symbol".to_owned(),
                same_file: false,
                overlap_lines: 0,
                min_pairwise_similarity_bp: 10_000,
                actionable: true,
                locations_total: 2,
                locations_omitted: 0,
                locations: Vec::new(),
            }],
            ..DuplicationReport::default()
        };
        report.refresh_counts();
        assert_eq!(report.items_returned, 1);
        assert_eq!(report.items_omitted, 2);
        assert_eq!(report.delivery.items_returned, 1);
        assert_eq!(report.delivery.items_omitted, 2);
        assert!(!report.delivery.complete);
        assert!(report.discovery.complete, "delivery retention is separate");
        assert!(!report.discovery_incomplete());

        // A delivery-scoped reason keeps discovery complete.
        let mut delivery = report.clone();
        delivery.add_truncation_reason(DuplicationTruncationReason::LocationCap);
        delivery.refresh_counts();
        assert!(delivery.discovery.complete);
        assert!(!delivery.discovery_incomplete());
        assert!(!delivery.delivery.complete);

        // A discovery-scoped reason clears discovery completeness.
        let mut discovery = report.clone();
        discovery.add_truncation_reason(DuplicationTruncationReason::UnitCap);
        discovery.refresh_counts();
        assert!(!discovery.discovery.complete);
        assert!(discovery.discovery_incomplete());
        assert!(discovery.clustering_truncated());

        // A budget-exhausted discovery clears completeness even via the flag alone.
        let mut budget = report.clone();
        budget.discovery.budget_exhausted = true;
        budget.discovery.cursor = Some(crate::domain::duplication_cursor(1));
        budget.refresh_counts();
        assert!(!budget.discovery.complete);
        assert!(budget.discovery_incomplete());
    }

    #[test]
    fn artifact_manifest_complete_ignores_inline_only_reasons() {
        assert!(duplication_artifact_complete(&[]));
        assert!(duplication_artifact_complete(&[
            DuplicationTruncationReason::ItemCap,
            DuplicationTruncationReason::LocationCap,
            DuplicationTruncationReason::ResultLineBudget,
        ]));
        assert!(!duplication_artifact_complete(&[
            DuplicationTruncationReason::UnitCap
        ]));
    }

    #[test]
    fn record_provenance_reports_engine_version_and_commit_source() {
        let mut upload = RunnerResult::new(Status::Succeeded, "ok")
            .with_source(Some(SourceInfo {
                name: None,
                kind: "upload".to_owned(),
                files: 2,
                commit: None,
            }))
            .with_analysis(vec![analysis_with_duplication(
                duplication_report(1, 2, 5),
                "source-0",
            )]);
        upload.record_provenance();
        let provenance = upload.provenance.as_ref().expect("provenance");
        assert_eq!(provenance.engines.len(), 1);
        assert_eq!(provenance.engines[0].name, "coding-duplication");
        assert_eq!(provenance.engines[0].version, "6.0.0");
        assert_eq!(provenance.engines[0].contract, "coding.duplication/6");
        assert_eq!(
            provenance.engines[0].family_version,
            "coding-duplication 6.0.0"
        );
        assert!(provenance.resolved_commit.is_none());
        assert_eq!(
            provenance.commit_provenance.as_deref(),
            Some("client_head"),
            "an uploaded source records no server-verified commit"
        );

        let mut git = RunnerResult::new(Status::Succeeded, "ok").with_source(Some(SourceInfo {
            name: None,
            kind: "git".to_owned(),
            files: 0,
            commit: Some("a".repeat(40)),
        }));
        git.record_provenance();
        let provenance = git.provenance.as_ref().expect("provenance");
        assert_eq!(provenance.resolved_commit, Some("a".repeat(40)));
        assert_eq!(provenance.commit_provenance.as_deref(), Some("job_result"));
        assert_eq!(provenance.engines, Vec::<ProvenanceEngine>::new());
        let value = serde_json::to_value(provenance).expect("serialises");
        assert!(value.get("engines").is_none(), "empty engines omitted");
        assert_eq!(value["resolved_commit"], "a".repeat(40));
    }

    #[test]
    fn a_contract_result_carries_the_typed_report_and_other_kinds_do_not() {
        let mut report = crate::contracts::Report::new("check");
        report.fail(crate::contracts::report::Violation::new(
            "FAIL",
            "route_path",
            "client calls a route that does not exist",
        ));
        report.finish();
        let result = RunnerResult::new(Status::Failed, "contract check: failed")
            .with_contracts(Some(report));
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["contracts"]["schema"], "coding.contracts/1");
        assert_eq!(value["contracts"]["mode"], "check");
        assert_eq!(value["contracts"]["status"], "failed");
        assert_eq!(value["contracts"]["summary"]["violations"], 1);
        assert_eq!(value["contracts"]["violations"][0]["kind"], "route_path");

        // A non-contract job never carries the field.
        let plain = RunnerResult::new(Status::Succeeded, "ok");
        let plain_value = serde_json::to_value(&plain).unwrap();
        assert!(plain_value.get("contracts").is_none());
        let line = bounded_line(&plain).expect("serialises");
        let line_value: Value = serde_json::from_str(&line).expect("parses");
        assert!(line_value["coding_result"].get("contracts").is_none());
    }

    #[test]
    fn a_contract_report_line_stays_inside_the_budget() {
        let mut report = crate::contracts::Report::new("check");
        for index in 0..400 {
            let violation = crate::contracts::report::Violation::new(
                "FAIL",
                "route_path",
                format!("finding {index}"),
            );
            report.fail(violation.evidence("x".repeat(600)));
        }
        report.finish();
        let result = RunnerResult::new(Status::Failed, "contract check: failed")
            .with_contracts(Some(report));
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        let value: Value = serde_json::from_str(&line).expect("parses");
        let contracts = &value["coding_result"]["contracts"];
        assert_eq!(contracts["schema"], "coding.contracts/1");
        assert_eq!(contracts["mode"], "check");
        assert_eq!(contracts["status"], "failed");
        assert_eq!(contracts["summary"]["violations"], 400);
        assert_eq!(contracts["summary"]["truncated"], true);
        assert_eq!(contracts["complete"], false);
        assert_eq!(
            contracts["violations"].as_array().unwrap().as_slice(),
            [] as [Value; 0]
        );
    }

    #[test]
    fn a_contract_report_with_many_parse_errors_and_a_huge_allowlist_stays_inside_the_budget() {
        use crate::contracts::report::{AllowlistReport, RatchetReport, ServiceRatchetDiff};

        let mut report = crate::contracts::Report::new("dead_surface");
        for index in 0..800 {
            report.parse_error(
                "python",
                &format!("broken_{index}.py"),
                Some(1),
                &"syntax error detail ".repeat(80),
            );
            report.fail(
                crate::contracts::report::Violation::new(
                    "FAIL",
                    "parse_error",
                    format!("could not parse broken_{index}.py"),
                )
                .evidence("e".repeat(300)),
            );
        }
        report.allowlist = Some(AllowlistReport {
            file: Some("contracts/dead_surface_allowlist.json".to_owned()),
            entries: 0,
            issues: (0..800)
                .map(|index| format!("entry #{index} {}", "missing reason ".repeat(60)))
                .collect(),
            valid: false,
        });
        report.ratchet = Some(RatchetReport {
            file: Some("contracts/dead_surface_baseline.json".to_owned()),
            present: true,
            baseline_total_dead: Some(0),
            current_total_dead: 800,
            total_delta: Some(800),
            improved: false,
            per_service: (0..800)
                .map(|index| ServiceRatchetDiff {
                    service: format!("svc-{index}"),
                    baseline: 0,
                    current: 1,
                    delta: 1,
                })
                .collect(),
            failures: (0..800)
                .map(|index| format!("svc-{index}: dead surface ROSE {}", "x".repeat(200)))
                .collect(),
            passed: false,
        });
        report.finish();
        assert_eq!(report.summary.parse_errors, 800);
        let result = RunnerResult::new(Status::Failed, "contract dead_surface: failed")
            .with_contracts(Some(report));
        let raw_len = serde_json::to_string(&result).unwrap().len();
        assert!(
            raw_len > RESULT_LINE_BUDGET,
            "precondition: raw line {raw_len} bytes must overflow the budget"
        );
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        let value: Value = serde_json::from_str(&line).expect("parses");
        let contracts = &value["coding_result"]["contracts"];
        assert_eq!(contracts["schema"], "coding.contracts/1");
        assert_eq!(contracts["summary"]["parse_errors"], 800);
        assert_eq!(contracts["summary"]["violations"], 800);
        assert_eq!(contracts["summary"]["truncated"], true);
        assert_eq!(contracts["complete"], false);
        assert_ne!(contracts["status"], "passed");
        assert_eq!(contracts["parse_errors"].as_array().unwrap().len(), 0);
        assert_eq!(
            contracts["allowlist"]["issues"].as_array().unwrap().len(),
            0
        );
        assert_eq!(
            contracts["ratchet"]["failures"].as_array().unwrap().len(),
            0
        );
        assert_eq!(
            contracts["ratchet"]["per_service"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn a_passed_contract_report_trimmed_for_the_line_is_never_a_pass() {
        let mut report = crate::contracts::Report::new("check");
        report.note("x".repeat(RESULT_LINE_BUDGET + 1024));
        report.finish();
        assert!(report.is_passed());
        let mut result = RunnerResult::new(Status::Succeeded, "contract check: passed")
            .with_contracts(Some(report));
        result.checks.push(Check {
            source: None,
            name: "contract.check".to_owned(),
            status: CheckStatus::Passed,
            exit_code: None,
            signal: None,
            duration_ms: 1,
            output_tail: None,
            findings: None,
            reason: None,
        });
        let line = bounded_line(&result).expect("serialises");
        assert!(
            line.len() <= RESULT_LINE_BUDGET,
            "line is {} bytes, over {RESULT_LINE_BUDGET}",
            line.len()
        );
        let value: Value = serde_json::from_str(&line).expect("parses");
        let coding = &value["coding_result"];
        assert_eq!(coding["contracts"]["status"], "incomplete");
        assert_eq!(coding["contracts"]["complete"], false);
        assert_eq!(coding["contracts"]["summary"]["truncated"], true);
        assert_eq!(coding["checks"][0]["status"], "failed");
        assert_eq!(coding["status"], "failed");
    }
}
