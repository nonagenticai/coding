//! Deterministic, bounded code-duplication detection for the `analyze` family.
//!
//! Files are walked by the caller and passed here as [`InputFile`]s. Units are taken at
//! function/method/container granularity from the same tree-sitter outline and function metrics
//! as [`crate::symbols`]; a file with no qualifying symbols falls back to one whole-file unit
//! tokenized into normalised shingles. HTML/Jinja templates (`.html`, `.htm`, `.jinja`,
//! `.jinja2`, `.j2`), CSS stylesheets (`.css`), Svelte components (`.svelte`) and SQL scripts
//! (`.sql`) use a local self-contained extractor instead of tree-sitter: HTML units are matched
//! element subtrees plus Jinja `macro`/`block` regions, CSS units are balanced-brace rule blocks,
//! Svelte units are HTML markup elements plus `<script>`/`<style>` block contents tokenized as
//! JavaScript/TypeScript and CSS, and SQL units are top-level `;`-separated statements. These
//! are structural regions, not full semantic equivalence, and the block granularity uses element
//! children / Jinja body regions, CSS declaration bodies, Svelte script/style bodies and SQL
//! statements. Three clone kinds are reported:
//!
//! * `exact` — identical normalised source content (line endings, trailing whitespace and common
//!   indentation removed);
//! * `normalized` — identical normalised token streams with identifier names, literals, comments
//!   and whitespace ignored (Type-2);
//! * `near` — `LSH`/winnowed candidates whose sequence-aware ordered 4-token + 8-token shingle
//!   Jaccard (`token_sequence_shingle_jaccard_v2`) is at least `min_similarity_bp` (default
//!   6500; Type-3); members of one cluster are pairwise similar and never overlap on the same
//!   file's lines.
//!
//! Block windows only span adjacent AST sibling statements inside a run; a definition,
//! container, decorated definition or import breaks the run, and overlapping same-file member
//! spans are rejected before clustering so a shifted window is not reported as a clone.
//!
//! Generated, snapshot and locale directories plus minified, generated and declaration
//! bundles are excluded by the default rules unless `use_default_excludes` is false, and
//! `.jscpd.json` `ignore` entries add exclusions (see [`ExclusionRules`]). The inline report is
//! bounded by [`MAX_DUPLICATION_CLUSTERS`], [`MAX_DUPLICATION_LOCATIONS`] and internal
//! unit/shingle/cluster caps; true cluster counts, `duplicated_lines` (the
//! `duplicated-lines-union/v1` deduplicated union of unit line spans across clusters, not the
//! sum of cluster lines) and closed truncation reasons are kept. [`detect_with_options`]
//! returns every retained cluster so the caller can upload a complete report artifact.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::domain::{DuplicationMode, duplication_cursor, parse_duplication_cursor};
use crate::runner::duplication_config::{self, ExclusionRules};
use crate::runner::result::{
    DuplicationCluster, DuplicationCoverage, DuplicationEngine, DuplicationKindSummary,
    DuplicationLocation, DuplicationReport, DuplicationTruncationReason, DuplicationUnitStats,
    MAX_DUPLICATION_CLUSTERS, MAX_DUPLICATION_LOCATIONS,
};
use crate::symbols;

pub(crate) const MAX_DUPLICATION_UNITS: usize = 5_000;
pub(crate) const MAX_DUPLICATION_BLOCK_UNITS: usize = 5_000;
pub(crate) const MAX_BLOCK_SEEDS_PER_FILE: usize = 256;
/// Guaranteed per-file seed attempts before global priority fill; 8 symbol seeds per file
/// prevents one large file from consuming the 5,000-unit budget before small files contribute.
pub(crate) const SYMBOL_QUOTA_PER_FILE: usize = 8;
/// Guaranteed per-file block seed attempts before global priority fill (16 x files is bounded
/// by the 5,000 block-unit budget).
pub(crate) const BLOCK_QUOTA_PER_FILE: usize = 16;
/// Shingle budget for symbol/file units (its own budget so block seeds cannot starve it).
pub(crate) const MAX_SYMBOL_SHINGLES: usize = 400_000;
/// Shingle budget for block units (its own budget so symbol seeds cannot starve it).
pub(crate) const MAX_BLOCK_SHINGLES: usize = 200_000;
/// Total shingle budget: sum of the independent symbol and block budgets. Raised modestly
/// (from 500,000 to 600,000, +20%) so the two scopes have bounded independent budgets; the
/// measured duplication family ran in ~6 s, so this stays well inside the time/memory bound.
#[cfg(test)]
pub(crate) const MAX_DUPLICATION_SHINGLES: usize = MAX_SYMBOL_SHINGLES + MAX_BLOCK_SHINGLES;
pub(crate) const MAX_NEAR_CANDIDATES: usize = 256;
pub(crate) const MAX_NEAR_CANDIDATE_SCAN: usize = 4_096;
pub(crate) const MAX_UNIT_TOKENS_FOR_SHINGLES: usize = 8_000;
pub(crate) const SHINGLE_TOKENS: usize = 4;
/// Longer ordered shingle length combined with [`SHINGLE_TOKENS`] for the sequence-aware near
/// similarity (captures longer ordered runs and penalises reordering).
pub(crate) const SEQUENCE_SHINGLE_TOKENS: usize = 8;
pub(crate) const WINNOW_WINDOW: usize = 4;
pub(crate) const MIN_UNIT_TOKENS: u32 = 10;
pub(crate) const MIN_NEAR_SHARED: usize = 2;
pub(crate) const NEAR_THRESHOLD_BP: u16 = 6_500;
/// Similarity metric id for sequence-aware near clusters (`/5`).
pub(crate) const NEAR_METRIC_ID: &str = "token_sequence_shingle_jaccard_v2";
/// `MinHash` rows used for `LSH` candidate generation (bands * rows).
pub(crate) const MINHASH_FUNCTIONS: usize = 32;
/// `LSH` bands over the `MinHash` signature (16 bands x 2 rows).
pub(crate) const LSH_BANDS: usize = 16;
const LSH_ROWS: usize = MINHASH_FUNCTIONS / LSH_BANDS;
/// Largest LSH/inverted bucket examined for one seed before the candidate set is truncated.
pub(crate) const MAX_LSH_BUCKET: usize = 64;
/// Largest inverted winnow bucket examined for one seed before the bucket is skipped.
pub(crate) const MAX_WINNOW_BUCKET: usize = 32;
const SHINGLE_TAG_FOUR: u64 = 0x9e37_79b9_7f4a_7c15;
const SHINGLE_TAG_EIGHT: u64 = 0xc2b2_ae3d_27d4_eb4f;
const MINHASH_SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;
const LSH_BAND_HIT: u32 = 16;

/// The sequence-aware near-similarity metric id recorded on `/5` near clusters.
#[must_use]
pub(crate) fn near_metric_id() -> &'static str {
    NEAR_METRIC_ID
}
/// The engine cluster retention cap for the complete outcome (the inline report caps at
/// [`MAX_DUPLICATION_CLUSTERS`]).
pub(crate) const MAX_DUPLICATION_ENGINE_CLUSTERS: usize = 5_000;
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// One source file offered to the detector, already bounded by the caller's size cap.
#[derive(Debug, Clone)]
pub(crate) struct InputFile {
    pub(crate) path: String,
    pub(crate) text: String,
}

/// Which clone kinds are clustered. An unselected pass does not consume units, so its units
/// remain available to later selected passes; no post-output filtering is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KindSelection {
    pub(crate) exact: bool,
    pub(crate) normalized: bool,
    pub(crate) near: bool,
}

impl Default for KindSelection {
    fn default() -> Self {
        Self {
            exact: true,
            normalized: true,
            near: true,
        }
    }
}

/// Which unit granularities are collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GranularitySelection {
    pub(crate) symbol: bool,
    pub(crate) block: bool,
}

impl Default for GranularitySelection {
    fn default() -> Self {
        Self {
            symbol: true,
            block: false,
        }
    }
}

/// Detection thresholds, kind selection, granularity and exclusions for one duplication run.
#[derive(Debug, Clone)]
pub(crate) struct DetectOptions {
    pub(crate) min_tokens: u32,
    pub(crate) min_lines: u32,
    pub(crate) min_similarity_bp: u16,
    pub(crate) kinds: KindSelection,
    pub(crate) exclusions: ExclusionRules,
    pub(crate) granularity: GranularitySelection,
    pub(crate) block_min_tokens: u32,
    pub(crate) block_min_lines: u32,
    /// Discovery mode; defaults to `Bounded` (`/5` behavior unchanged).
    pub(crate) mode: DuplicationMode,
    /// Exhaustive-only verification pair budget.
    pub(crate) max_pairs_verified: Option<u64>,
    /// Exhaustive-only opaque verification cursor returned by a previous budgeted run.
    pub(crate) cursor: Option<String>,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            min_tokens: MIN_UNIT_TOKENS,
            min_lines: 1,
            min_similarity_bp: NEAR_THRESHOLD_BP,
            kinds: KindSelection::default(),
            exclusions: ExclusionRules::build(true, &[]).unwrap_or_else(|_| ExclusionRules::none()),
            granularity: GranularitySelection::default(),
            block_min_tokens: 30,
            block_min_lines: 3,
            mode: DuplicationMode::Bounded,
            max_pairs_verified: None,
            cursor: None,
        }
    }
}

impl DetectOptions {
    /// Whether the effective near threshold is below the `/5` default of 6500 bp.
    #[must_use]
    pub(crate) fn min_similarity_bp_lowered(&self) -> bool {
        self.min_similarity_bp < NEAR_THRESHOLD_BP
    }
}

/// Validate mode-dependent detect options before running discovery.
///
/// `cursor` is rejected when malformed or when `mode` is bounded; `max_pairs_verified` is
/// exhaustive-only and must be at least 1.
pub(crate) fn validate_detect_options(options: &DetectOptions) -> Result<(), String> {
    match options.mode {
        DuplicationMode::Bounded => {
            if options.cursor.is_some() {
                return Err("duplication cursor is only valid when mode is exhaustive".to_owned());
            }
            if options.max_pairs_verified.is_some() {
                return Err("duplication budget is only valid when mode is exhaustive".to_owned());
            }
            Ok(())
        }
        DuplicationMode::Exhaustive => {
            if options.max_pairs_verified == Some(0) {
                return Err("duplication budget.max_pairs_verified must be at least 1".to_owned());
            }
            if let Some(cursor) = &options.cursor
                && parse_duplication_cursor(cursor).is_none()
            {
                return Err(format!(
                    "malformed duplication cursor {cursor:?}: expected pairs:<ordinal> (non-negative decimal, no leading zeros)"
                ));
            }
            Ok(())
        }
    }
}

/// Stage counters for an exhaustive `/6` discovery run (and a bounded `/5` run's coverage).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
pub(crate) struct DiscoveryEnumeration {
    pub(crate) complete: bool,
    pub(crate) units_total: u64,
    pub(crate) units_eligible: u64,
    pub(crate) units_represented: u64,
    pub(crate) units_unrepresentable: u64,
}

/// Shingle representation stage counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
pub(crate) struct DiscoveryRepresentation {
    pub(crate) complete: bool,
    pub(crate) units_with_complete_shingles: u64,
    pub(crate) shingles_total: u64,
}

/// Candidate generation stage counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
pub(crate) struct DiscoveryCandidates {
    pub(crate) complete: bool,
    pub(crate) candidate_pairs: u64,
}

/// Near verification stage counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
pub(crate) struct DiscoveryVerification {
    pub(crate) complete: bool,
    pub(crate) pairs_verified: u64,
    pub(crate) pairs_remaining: u64,
}

/// Clustering stage counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
pub(crate) struct DiscoveryClustering {
    pub(crate) complete: bool,
    pub(crate) clusters_derived: u64,
}

/// `/6` discovery census: stage counters, completeness and resumable cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
pub(crate) struct DiscoveryOutcome {
    pub(crate) complete: bool,
    pub(crate) budget_exhausted: bool,
    pub(crate) cursor: Option<String>,
    pub(crate) enumeration: DiscoveryEnumeration,
    pub(crate) representation: DiscoveryRepresentation,
    pub(crate) candidates: DiscoveryCandidates,
    pub(crate) verification: DiscoveryVerification,
    pub(crate) clustering: DiscoveryClustering,
}

/// Path role used by `/5` ranking, per-kind detail and inline prioritisation.
pub(crate) const ROLE_PRODUCTION: &str = "production";
pub(crate) const ROLE_TEST: &str = "test";
pub(crate) const ROLE_GENERATED: &str = "generated";

/// Classify a source path as `production`, `test` or `generated`.
///
/// Generated covers the built-in generated/snapshot/locale/minified/declaration patterns.
/// Test covers conventional test/spec directories and file naming schemes. Everything else is
/// production.
#[must_use]
pub(crate) fn path_role(path: &str) -> &'static str {
    let normalised = path.replace('\\', "/").to_ascii_lowercase();
    if duplication_config::default_excluded(&normalised) {
        return ROLE_GENERATED;
    }
    let segments: Vec<&str> = normalised.split('/').collect();
    let name = segments.last().copied().unwrap_or("");
    let in_test_dir = segments.iter().any(|segment| {
        matches!(
            *segment,
            "test" | "tests" | "__tests__" | "spec" | "specs" | "testdata" | "fixtures"
        )
    });
    let test_name = name.starts_with("test_")
        || name.starts_with("test-")
        || name.contains("_test.")
        || name.contains("_tests.")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with("_spec.rb")
        || name.ends_with("_test.rs");
    if in_test_dir || test_name {
        ROLE_TEST
    } else {
        ROLE_PRODUCTION
    }
}

/// One cluster location with its path role.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
pub(crate) struct EngineLocation {
    pub(crate) path: String,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
    pub(crate) symbol: Option<String>,
    pub(crate) role: &'static str,
}

/// Engine-side `/5` cluster metadata. The report slice maps this into `DuplicationCluster`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
pub(crate) struct EngineCluster {
    pub(crate) cluster_id: String,
    pub(crate) kind: &'static str,
    pub(crate) language: &'static str,
    pub(crate) tokens: u32,
    pub(crate) lines: u32,
    pub(crate) similarity: u16,
    pub(crate) similarity_metric: &'static str,
    pub(crate) min_pairwise_similarity_bp: u16,
    pub(crate) granularity: &'static str,
    pub(crate) same_file: bool,
    pub(crate) overlap_lines: u64,
    pub(crate) actionable: bool,
    pub(crate) locations_total: usize,
    pub(crate) locations_omitted: usize,
    pub(crate) locations: Vec<EngineLocation>,
}

/// Per-file seed accounting for `sampling` and `units.per_file`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
pub(crate) struct FileSeedAccounting {
    pub(crate) path: String,
    pub(crate) seeds_total: u64,
    pub(crate) seeds_attempted: u64,
    pub(crate) seeds_omitted: u64,
    /// Shingles dropped from this file's units by a shingle budget.
    pub(crate) shingles_truncated: u64,
}

/// Per-unit shingle budget accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
pub(crate) struct UnitShingleAccounting {
    pub(crate) path: String,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
    pub(crate) granularity: &'static str,
    pub(crate) shingles_retained: u64,
    pub(crate) shingles_truncated: u64,
}

/// Report-level seed sampling accounting (`/5` `sampling` block).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
pub(crate) struct Sampling {
    /// `seeds_unattempted == 0` and no cap/truncation reason applied.
    pub(crate) exhaustive: bool,
    pub(crate) seeds_total: u64,
    pub(crate) seeds_attempted: u64,
    pub(crate) seeds_unattempted: u64,
}

/// Engine counters surfaced as truncation details.
#[derive(Debug, Clone, Default)]
pub(crate) struct EngineCounters {
    pub(crate) shingles_dropped: u64,
    pub(crate) symbols_truncated_files: u64,
    pub(crate) near_candidate_saturated_seeds: u64,
    /// Files whose block candidate list hit the per-file block seed cap.
    pub(crate) block_truncated_files: u64,
    /// Files with block seeds not attempted because the block budget was exhausted.
    pub(crate) block_budget_affected_files: u64,
    /// Symbol/block seeds not attempted because a budget was exhausted.
    pub(crate) seeds_unattempted: u64,
    /// Files with symbol seeds not attempted because the symbol budget was exhausted.
    pub(crate) symbol_budget_affected_files: u64,
    /// Symbol seeds not attempted because the symbol budget was exhausted.
    pub(crate) symbol_unattempted: u64,
    /// Block seeds not attempted because the block budget was exhausted.
    pub(crate) block_unattempted: u64,
    /// Near candidate pairs offered to verification (bounded: ranked cap-applied list;
    /// exhaustive: exact prefix-join candidate pairs).
    pub(crate) candidate_pairs: u64,
    /// Near candidate pairs whose similarity was verified in this run.
    pub(crate) pairs_verified: u64,
}

/// Unit extraction accounting.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // reason: /5 unit/counter accounting mapped by the analysis slice.
pub(crate) struct UnitAccounting {
    pub(crate) cap: usize,
    pub(crate) collected: usize,
    pub(crate) block_cap: usize,
    pub(crate) block_collected: usize,
    pub(crate) files_parsed: u64,
    pub(crate) files_unit_skipped: u64,
    pub(crate) loc_parsed: u64,
    pub(crate) loc_unit_skipped: u64,
    pub(crate) seeds_total: u64,
    pub(crate) seeds_attempted: u64,
    pub(crate) seeds_unattempted: u64,
    /// Per-file seed accounting (`units.per_file` in the `/5` artifact).
    pub(crate) per_file: Vec<FileSeedAccounting>,
    /// Separate shingle budgets for symbol/file units and block units.
    pub(crate) symbol_shingle_budget: usize,
    pub(crate) block_shingle_budget: usize,
    pub(crate) symbol_shingles_retained: u64,
    pub(crate) block_shingles_retained: u64,
    /// Shingles dropped by shingle budgets across all units.
    pub(crate) shingles_truncated: u64,
    /// Per-unit shingle truncation detail.
    pub(crate) unit_shingles: Vec<UnitShingleAccounting>,
}

/// Per-kind totals computed from retained clusters.
#[derive(Debug, Clone)]
pub(crate) struct KindTotals {
    pub(crate) kind: String,
    pub(crate) clusters: usize,
    pub(crate) locations: usize,
    pub(crate) files: usize,
    pub(crate) duplicated_lines: u64,
    pub(crate) removable_lines: u64,
}

/// The full detector outcome: every retained cluster (with full member locations, before the
/// inline top-N/location caps), true counts and the closed truncation reasons.
#[derive(Debug, Clone)]
pub(crate) struct DetectOutcome {
    pub(crate) files_analyzed: u64,
    pub(crate) loc: u64,
    /// True cluster count produced by the engine (before the engine retention cap).
    pub(crate) clusters: usize,
    pub(crate) clusters_retained: usize,
    pub(crate) clusters_omitted: usize,
    pub(crate) duplicated_lines: u64,
    pub(crate) removable_lines: u64,
    pub(crate) exact_normalized_duplicated_lines: u64,
    pub(crate) files_with_duplicates: u64,
    /// Retained clusters in kind-priority/size order, each with every member location and a
    /// stable `cluster_id`.
    pub(crate) retained: Vec<DuplicationCluster>,
    /// `/5` engine metadata aligned one-to-one with `retained`.
    #[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
    pub(crate) engine_clusters: Vec<EngineCluster>,
    /// Total retained locations (full membership).
    pub(crate) locations: usize,
    pub(crate) by_kind: Vec<KindTotals>,
    pub(crate) units: UnitAccounting,
    pub(crate) counters: EngineCounters,
    pub(crate) reasons: BTreeSet<DuplicationTruncationReason>,
    /// Report-level sampling (`exhaustive`, `seeds_total`, `seeds_attempted`, `seeds_unattempted`).
    #[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
    pub(crate) sampling: Sampling,
    /// Near metric id used for near clusters.
    #[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
    pub(crate) near_metric: &'static str,
    /// True when `options.min_similarity_bp` was lowered below the 6500 bp default.
    #[allow(dead_code)] // reason: /5 report boundary metadata mapped by the analysis slice.
    pub(crate) min_similarity_bp_lowered: bool,
    /// Discovery mode this outcome was produced under.
    #[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
    pub(crate) mode: DuplicationMode,
    /// `/6` discovery stage counters, completeness and cursor.
    #[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
    pub(crate) discovery: DiscoveryOutcome,
    /// Set when options were rejected (`try_detect_with_options` returns the error instead;
    /// `detect_with_options` records it here and reports incomplete discovery).
    #[allow(dead_code)] // reason: /6 report boundary metadata mapped by the analysis slice.
    pub(crate) option_error: Option<String>,
}

/// Whether a path is excluded by the default duplication rules.
///
/// Excluded: generated, snapshot, locale and `i18n`/`l10n` directories, minified bundles, and
/// common generated/declaration file suffixes (`.min.*`, `.generated.*`, `.pb.go`, `_pb2.py`,
/// `.d.ts`, `.g.dart`). Ordinary test files are not excluded; build and dependency directories
/// are pruned by the caller's shared `skip_dir` walk.
#[must_use]
pub(crate) fn is_excluded_path(path: &str) -> bool {
    duplication_config::default_excluded(path)
}

/// Whether the duplication detector parses this path's language.
#[must_use]
pub(crate) fn supports_path(path: &str) -> bool {
    CodeLanguage::from_path(path).is_some()
}

/// Ratio of `duplicated_lines` (the `duplicated-lines-union/v1` deduplicated union of unit line
/// spans across clusters, not the sum of cluster lines) to `loc` in basis points, half-up
/// rounded and clamped `0..=10_000`.
/// Exact gate comparison on the unrounded ratio: `duplicated * 10000 <= threshold_bp * loc`.
/// `ratio_bp` stays the half-up display value; comparing rounded basis points would pass
/// 100.4 bp against a 100 bp threshold.
#[must_use]
pub(crate) fn gate_passes(duplicated_lines: u64, loc: u64, threshold_bp: u32) -> bool {
    if loc == 0 {
        return true;
    }
    u128::from(duplicated_lines) * 10_000 <= u128::from(threshold_bp) * u128::from(loc)
}

#[must_use]
pub(crate) fn ratio_bp(duplicated_lines: u64, loc: u64) -> u16 {
    if loc == 0 {
        return 0;
    }
    let scaled =
        (u128::from(duplicated_lines) * 10_000u128 + u128::from(loc) / 2) / u128::from(loc);
    u16::try_from(scaled.min(10_000)).unwrap_or(10_000)
}

/// Detect duplicate units across `files` and return a bounded report using the legacy defaults
/// (default thresholds, all kinds, default exclusions), preserving the pre-options result shape.
#[must_use]
#[allow(dead_code)] // reason: kept as the legacy detector entry point for unit tests.
pub(crate) fn detect(files: &[InputFile], walk_truncated: bool) -> DuplicationReport {
    let options = DetectOptions::default();
    let outcome = detect_with_options(files, &options, walk_truncated);
    let mut reasons = outcome.reasons.clone();
    let items = project_inline_items(&outcome.retained, &mut reasons);
    let items_returned = items.len();
    let items_omitted = outcome.clusters.saturating_sub(items_returned);
    if items_omitted > 0 {
        reasons.insert(DuplicationTruncationReason::ItemCap);
    }
    let units = duplicate_unit_stats(&outcome.units);
    let denominator = ratio_denominator(&units, outcome.loc);
    let duplicated_lines = outcome.duplicated_lines;
    let ratio = ratio_bp(duplicated_lines, denominator);
    let removable_lines = outcome.removable_lines;
    let exact_normalized = outcome.exact_normalized_duplicated_lines;
    let by_kind = kind_summaries(&outcome.by_kind, denominator);
    let files_analyzed = u64::try_from(files.len()).unwrap_or(u64::MAX);
    let mut report = DuplicationReport {
        engine: DuplicationEngine::default(),
        files: outcome.files_analyzed,
        loc: outcome.loc,
        clusters: outcome.clusters,
        clusters_retained: outcome.clusters_retained,
        clusters_omitted: outcome.clusters_omitted,
        items_returned,
        items_omitted,
        duplicated_lines,
        ratio_bp: ratio,
        removable_lines,
        removable_ratio_bp: ratio_bp(removable_lines, denominator),
        exact_normalized_duplicated_lines: exact_normalized,
        exact_normalized_ratio_bp: ratio_bp(exact_normalized, denominator),
        files_with_duplicates: outcome.files_with_duplicates,
        units,
        by_kind,
        truncated: false,
        complete: false,
        truncation_reasons: reasons.into_iter().collect(),
        coverage: DuplicationCoverage {
            files_walked: files_analyzed,
            files_eligible: files_analyzed,
            files_outside_scope: 0,
            files_analyzed: outcome.files_analyzed,
            complete: !walk_truncated,
            ..DuplicationCoverage::default()
        },
        items,
        ..DuplicationReport::default()
    };
    report.refresh_counts();
    report
}

fn duplicate_unit_stats(units: &UnitAccounting) -> DuplicationUnitStats {
    DuplicationUnitStats {
        cap: units.cap,
        collected: units.collected,
        block_cap: units.block_cap,
        block_collected: units.block_collected,
        files_parsed: units.files_parsed,
        files_unit_skipped: units.files_unit_skipped,
        loc_parsed: units.loc_parsed,
        loc_unit_skipped: units.loc_unit_skipped,
        seeds_total: units.seeds_total,
        seeds_unattempted: units.seeds_unattempted,
    }
}

fn ratio_denominator(units: &DuplicationUnitStats, loc: u64) -> u64 {
    if units.loc_parsed > 0 {
        units.loc_parsed
    } else {
        loc
    }
}

fn kind_summaries(totals: &[KindTotals], denominator: u64) -> Vec<DuplicationKindSummary> {
    totals
        .iter()
        .map(|totals| DuplicationKindSummary {
            kind: totals.kind.clone(),
            clusters: totals.clusters,
            locations: totals.locations,
            files: totals.files,
            duplicated_lines: totals.duplicated_lines,
            removable_lines: totals.removable_lines,
            ratio_bp: ratio_bp(totals.duplicated_lines, denominator),
        })
        .collect()
}

fn kind_rank_name(kind: &str) -> u8 {
    match kind {
        "exact" => 0,
        "normalized" => 1,
        "near" => 2,
        _ => 3,
    }
}

/// Inline ranking bucket: cross-file production exact/normalized first, then actionable near,
/// then test / same-file / non-actionable clusters.
fn inline_bucket(actionable: bool, kind: &str) -> u8 {
    if actionable {
        u8::from(kind == "near")
    } else {
        2
    }
}

fn locations_actionable<'a>(paths: impl Iterator<Item = &'a str>) -> bool {
    let mut distinct: BTreeSet<&str> = BTreeSet::new();
    let mut production = false;
    for path in paths {
        distinct.insert(path);
        if path_role(path) == ROLE_PRODUCTION {
            production = true;
        }
    }
    distinct.len() > 1 && production
}

fn compare_inline_clusters(left: &DuplicationCluster, right: &DuplicationCluster) -> Ordering {
    let left_actionable = locations_actionable(left.locations.iter().map(|loc| loc.path.as_str()));
    let right_actionable =
        locations_actionable(right.locations.iter().map(|loc| loc.path.as_str()));
    let left_bucket = inline_bucket(left_actionable, &left.kind);
    let right_bucket = inline_bucket(right_actionable, &right.kind);
    left_bucket
        .cmp(&right_bucket)
        .then_with(|| {
            if left_bucket == 1 {
                right.similarity.cmp(&left.similarity)
            } else {
                kind_rank_name(&left.kind).cmp(&kind_rank_name(&right.kind))
            }
        })
        .then_with(|| right.lines.cmp(&left.lines))
        .then_with(|| right.tokens.cmp(&left.tokens))
        .then_with(|| right.locations_total.cmp(&left.locations_total))
        .then_with(|| left.cluster_id.cmp(&right.cluster_id))
}

#[cfg(test)]
fn compare_engine_clusters(left: &EngineCluster, right: &EngineCluster) -> Ordering {
    let left_bucket = inline_bucket(left.actionable, left.kind);
    let right_bucket = inline_bucket(right.actionable, right.kind);
    left_bucket
        .cmp(&right_bucket)
        .then_with(|| {
            if left_bucket == 1 {
                right.similarity.cmp(&left.similarity)
            } else {
                kind_rank_name(left.kind).cmp(&kind_rank_name(right.kind))
            }
        })
        .then_with(|| {
            right
                .min_pairwise_similarity_bp
                .cmp(&left.min_pairwise_similarity_bp)
        })
        .then_with(|| right.lines.cmp(&left.lines))
        .then_with(|| right.tokens.cmp(&left.tokens))
        .then_with(|| right.locations_total.cmp(&left.locations_total))
        .then_with(|| left.cluster_id.cmp(&right.cluster_id))
}

/// Project the inline top-N cluster list from the retained full clusters: cross-file production
/// exact/normalized first, then actionable near by similarity desc, then test/same-file/
/// non-actionable; locations are bounded at [`MAX_DUPLICATION_LOCATIONS`] and the omitted count
/// is recorded per item.
pub(crate) fn project_inline_items(
    retained: &[DuplicationCluster],
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
) -> Vec<DuplicationCluster> {
    let mut ranked: Vec<&DuplicationCluster> = retained.iter().collect();
    ranked.sort_by(|left, right| compare_inline_clusters(left, right));
    let mut items: Vec<DuplicationCluster> = ranked
        .into_iter()
        .take(MAX_DUPLICATION_CLUSTERS)
        .cloned()
        .collect();
    for item in &mut items {
        if item.locations.len() > MAX_DUPLICATION_LOCATIONS {
            item.locations.truncate(MAX_DUPLICATION_LOCATIONS);
            item.locations_omitted = item.locations_total.saturating_sub(item.locations.len());
            reasons.insert(DuplicationTruncationReason::LocationCap);
        } else {
            item.locations_omitted = item.locations_total.saturating_sub(item.locations.len());
        }
    }
    items
}

/// `/5` variant of [`project_inline_items`] over engine metadata, preserving roles and overlap
/// fields on each inline item.
#[cfg(test)]
pub(crate) fn project_engine_inline_items(
    retained: &[EngineCluster],
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
) -> Vec<EngineCluster> {
    let mut ranked: Vec<&EngineCluster> = retained.iter().collect();
    ranked.sort_by(|left, right| compare_engine_clusters(left, right));
    let mut items: Vec<EngineCluster> = ranked
        .into_iter()
        .take(MAX_DUPLICATION_CLUSTERS)
        .cloned()
        .collect();
    for item in &mut items {
        if item.locations.len() > MAX_DUPLICATION_LOCATIONS {
            item.locations.truncate(MAX_DUPLICATION_LOCATIONS);
            item.locations_omitted = item.locations_total.saturating_sub(item.locations.len());
            reasons.insert(DuplicationTruncationReason::LocationCap);
        } else {
            item.locations_omitted = item.locations_total.saturating_sub(item.locations.len());
        }
    }
    items
}

/// Independent shingle budgets for symbol/file units and block units.
struct ShingleBudgets {
    symbol_used: usize,
    symbol_cap: usize,
    block_used: usize,
    block_cap: usize,
}

impl ShingleBudgets {
    fn new() -> Self {
        Self {
            symbol_used: 0,
            symbol_cap: MAX_SYMBOL_SHINGLES,
            block_used: 0,
            block_cap: MAX_BLOCK_SHINGLES,
        }
    }

    /// Retain as many of `total` shingles as the scope's remaining budget allows; returns
    /// `(retained, dropped)`.
    fn retain(&mut self, scope: UnitScope, total: usize) -> (usize, usize) {
        let cap = match scope {
            UnitScope::Block => self.block_cap,
            UnitScope::Symbol | UnitScope::File => self.symbol_cap,
        };
        let used = match scope {
            UnitScope::Block => &mut self.block_used,
            UnitScope::Symbol | UnitScope::File => &mut self.symbol_used,
        };
        let remaining = cap.saturating_sub(*used);
        let retained = total.min(remaining);
        *used += retained;
        (retained, total.saturating_sub(retained))
    }
}

fn seed_span(seed: &Seed) -> u32 {
    seed.end_line
        .saturating_sub(seed.start_line)
        .saturating_add(1)
}

fn role_rank(path: &str) -> u8 {
    match path_role(path) {
        ROLE_PRODUCTION => 0,
        ROLE_TEST => 1,
        _ => 2,
    }
}

/// Priority order for a file's seeds: larger spans first, then deterministic line/symbol order.
fn ordered_seed_indices(seeds: &[Seed]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..seeds.len()).collect();
    order.sort_by(|&left, &right| {
        let left_seed = &seeds[left];
        let right_seed = &seeds[right];
        seed_span(right_seed)
            .cmp(&seed_span(left_seed))
            .then_with(|| left_seed.start_line.cmp(&right_seed.start_line))
            .then_with(|| left_seed.end_line.cmp(&right_seed.end_line))
            .then_with(|| left_seed.symbol.cmp(&right_seed.symbol))
    });
    order
}

/// Global priority between seeds from different files: production before test/generated,
/// larger spans first, then deterministic path/line/symbol tie-breaks.
fn compare_seed_priority(left_path: &str, left: &Seed, right_path: &str, right: &Seed) -> Ordering {
    role_rank(left_path)
        .cmp(&role_rank(right_path))
        .then_with(|| seed_span(right).cmp(&seed_span(left)))
        .then_with(|| left_path.cmp(right_path))
        .then_with(|| left.start_line.cmp(&right.start_line))
        .then_with(|| left.end_line.cmp(&right.end_line))
        .then_with(|| left.symbol.cmp(&right.symbol))
}

#[allow(clippy::too_many_arguments)] // reason: one seed attempt carries the unit list, budgets and accounting.
fn attempt_seed(
    plan: &FilePlan<'_>,
    seed: &Seed,
    options: &DetectOptions,
    units: &mut Vec<Unit>,
    budgets: &mut ShingleBudgets,
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
    counters: &mut EngineCounters,
) -> bool {
    if let Some(unit) = build_unit(
        plan.path,
        &plan.lines,
        plan.language,
        seed,
        options,
        reasons,
        counters,
        budgets,
    ) {
        units.push(unit);
        true
    } else {
        false
    }
}

/// Detect duplicate units with explicit thresholds, kinds and exclusions; returns every
/// retained cluster (full membership) and counts for the complete artifact and the report.
struct FilePlan<'a> {
    path: &'a str,
    language: CodeLanguage,
    lines: Vec<&'a str>,
    symbol_seeds: Vec<Seed>,
    block_seeds: Vec<Seed>,
    fallback: Option<Seed>,
}

/// Detect duplicate units with explicit thresholds, kinds, granularity and exclusions.
///
/// Validates mode-dependent options: exhaustive mode may set `budget` and a well-formed `cursor`,
/// bounded mode rejects both. A malformed or out-of-range cursor is returned as an error.
pub(crate) fn try_detect_with_options(
    files: &[InputFile],
    options: &DetectOptions,
    walk_truncated: bool,
) -> Result<DetectOutcome, String> {
    validate_detect_options(options)?;
    match options.mode {
        DuplicationMode::Bounded => Ok(detect_bounded(files, options, walk_truncated)),
        DuplicationMode::Exhaustive => detect_exhaustive(files, options, walk_truncated),
    }
}

/// Detect duplicate units with explicit thresholds, kinds, granularity and exclusions; returns
/// every retained cluster (full membership) and counts for the complete artifact and the report.
///
/// Invalid mode-dependent options are reported in [`DetectOutcome::option_error`] with
/// incomplete discovery; callers that need a hard rejection call [`try_detect_with_options`] or
/// [`validate_detect_options`] first.
#[must_use]
pub(crate) fn detect_with_options(
    files: &[InputFile],
    options: &DetectOptions,
    walk_truncated: bool,
) -> DetectOutcome {
    match try_detect_with_options(files, options, walk_truncated) {
        Ok(outcome) => outcome,
        Err(error) => invalid_options_outcome(files.len(), options, error),
    }
}

fn invalid_options_outcome(
    files_len: usize,
    options: &DetectOptions,
    error: String,
) -> DetectOutcome {
    DetectOutcome {
        files_analyzed: 0,
        loc: 0,
        clusters: 0,
        clusters_retained: 0,
        clusters_omitted: 0,
        duplicated_lines: 0,
        removable_lines: 0,
        exact_normalized_duplicated_lines: 0,
        files_with_duplicates: 0,
        retained: Vec::new(),
        engine_clusters: Vec::new(),
        locations: 0,
        by_kind: Vec::new(),
        units: UnitAccounting::default(),
        counters: EngineCounters::default(),
        reasons: BTreeSet::new(),
        sampling: Sampling {
            exhaustive: false,
            seeds_total: 0,
            seeds_attempted: 0,
            seeds_unattempted: u64::try_from(files_len).unwrap_or(u64::MAX),
        },
        near_metric: NEAR_METRIC_ID,
        min_similarity_bp_lowered: options.min_similarity_bp_lowered(),
        mode: options.mode,
        discovery: DiscoveryOutcome {
            complete: false,
            ..DiscoveryOutcome::default()
        },
        option_error: Some(error),
    }
}

/// `/5` bounded detector: the original fair-quota walk, caps and clustering, unchanged.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one bounded walk, fair unit collection, clustering and outcome pass.
fn detect_bounded(
    files: &[InputFile],
    options: &DetectOptions,
    walk_truncated: bool,
) -> DetectOutcome {
    let mut reasons: BTreeSet<DuplicationTruncationReason> = BTreeSet::new();
    if walk_truncated {
        reasons.insert(DuplicationTruncationReason::FileCap);
    }
    let mut sorted_files: Vec<&InputFile> = files.iter().collect();
    sorted_files.sort_by(|left, right| left.path.cmp(&right.path));
    let mut counters = EngineCounters::default();
    let mut files_analyzed: u64 = 0;
    let mut loc: u64 = 0;
    let mut plans: Vec<FilePlan> = Vec::new();
    for file in sorted_files {
        let Some(language) = CodeLanguage::from_path(&file.path) else {
            continue;
        };
        if options.exclusions.is_excluded(&file.path) {
            continue;
        }
        let lines: Vec<&str> = file.text.lines().collect();
        let file_lines = u64::try_from(lines.len()).unwrap_or(u64::MAX);
        files_analyzed = files_analyzed.saturating_add(1);
        loc = loc.saturating_add(file_lines);
        let mut symbol_seeds = Vec::new();
        let mut fallback = None;
        let mut block_seeds = Vec::new();
        if language.is_local_extracted() {
            let symbol_limit = if options.granularity.symbol {
                symbols::MAX_SYMBOLS_PER_FILE
            } else {
                0
            };
            let block_limit = if options.granularity.block {
                MAX_BLOCK_SEEDS_PER_FILE
            } else {
                0
            };
            let extraction = local_seed_extraction(&file.text, language, symbol_limit, block_limit);
            if options.granularity.symbol {
                if extraction.symbol_truncated {
                    reasons.insert(DuplicationTruncationReason::SymbolsCap);
                    counters.symbols_truncated_files =
                        counters.symbols_truncated_files.saturating_add(1);
                }
                symbol_seeds = extraction.symbol_seeds;
                fallback = fallback_seed(&lines, UnitScope::File);
            }
            if options.granularity.block {
                if extraction.block_truncated {
                    reasons.insert(DuplicationTruncationReason::BlockCap);
                    counters.block_truncated_files =
                        counters.block_truncated_files.saturating_add(1);
                }
                block_seeds = extraction.block_seeds;
            }
        } else {
            if options.granularity.symbol {
                let mut outline = symbols::Outline::default();
                symbols::parse_file(&file.path, &file.text, &mut outline);
                if outline.truncated {
                    reasons.insert(DuplicationTruncationReason::SymbolsCap);
                    counters.symbols_truncated_files =
                        counters.symbols_truncated_files.saturating_add(1);
                }
                let metrics = symbols::function_metrics(
                    &file.path,
                    &file.text,
                    symbols::MAX_SYMBOLS_PER_FILE,
                );
                if metrics.len() > symbols::MAX_SYMBOLS_PER_FILE {
                    reasons.insert(DuplicationTruncationReason::SymbolsCap);
                    counters.symbols_truncated_files =
                        counters.symbols_truncated_files.saturating_add(1);
                }
                symbol_seeds = file_seeds(&outline, &metrics);
                fallback = fallback_seed(&lines, UnitScope::File);
            }
            if options.granularity.block {
                let (blocks, truncated) =
                    symbols::statement_blocks(&file.path, &file.text, MAX_BLOCK_SEEDS_PER_FILE);
                if truncated {
                    reasons.insert(DuplicationTruncationReason::BlockCap);
                    counters.block_truncated_files =
                        counters.block_truncated_files.saturating_add(1);
                }
                for block in blocks {
                    if block.start_line == 0 || block.end_line < block.start_line {
                        continue;
                    }
                    block_seeds.push(Seed {
                        start_line: block.start_line,
                        end_line: block.end_line,
                        symbol: block.enclosing_symbol,
                        scope: UnitScope::Block,
                        token_language: None,
                    });
                }
            }
        }
        plans.push(FilePlan {
            path: file.path.as_str(),
            language,
            lines,
            symbol_seeds,
            block_seeds,
            fallback,
        });
    }
    let mut units: Vec<Unit> = Vec::new();
    let mut budgets = ShingleBudgets::new();
    let symbol_seeds_total: usize = plans.iter().map(|plan| plan.symbol_seeds.len()).sum();
    let block_seeds_total: usize = plans.iter().map(|plan| plan.block_seeds.len()).sum();
    let mut symbol_attempted = vec![0usize; plans.len()];
    let mut symbol_built = vec![0usize; plans.len()];
    let mut fallback_attempted_files = vec![false; plans.len()];
    if options.granularity.symbol {
        // Fair selection: every file gets up to SYMBOL_QUOTA_PER_FILE seed attempts first
        // (largest spans first), then remaining seeds compete by priority (production before
        // test/generated, larger spans first, deterministic path/line tie-breaks).
        let symbol_order: Vec<Vec<usize>> = plans
            .iter()
            .map(|plan| ordered_seed_indices(&plan.symbol_seeds))
            .collect();
        let mut symbol_quota_done = vec![0usize; plans.len()];
        'squota: for round in 0..SYMBOL_QUOTA_PER_FILE {
            for (plan_index, plan) in plans.iter().enumerate() {
                if round == 0 && plan.symbol_seeds.is_empty() {
                    if let Some(seed) = &plan.fallback {
                        if units.len() >= MAX_DUPLICATION_UNITS {
                            reasons.insert(DuplicationTruncationReason::UnitCap);
                            break 'squota;
                        }
                        fallback_attempted_files[plan_index] = true;
                        if attempt_seed(
                            plan,
                            seed,
                            options,
                            &mut units,
                            &mut budgets,
                            &mut reasons,
                            &mut counters,
                        ) {
                            symbol_built[plan_index] += 1;
                        }
                    }
                    continue;
                }
                let Some(&seed_index) = symbol_order[plan_index].get(round) else {
                    continue;
                };
                if units.len() >= MAX_DUPLICATION_UNITS {
                    reasons.insert(DuplicationTruncationReason::UnitCap);
                    break 'squota;
                }
                let seed = &plan.symbol_seeds[seed_index];
                symbol_attempted[plan_index] += 1;
                symbol_quota_done[plan_index] = round + 1;
                if attempt_seed(
                    plan,
                    seed,
                    options,
                    &mut units,
                    &mut budgets,
                    &mut reasons,
                    &mut counters,
                ) {
                    symbol_built[plan_index] += 1;
                }
            }
        }
        let mut fill: Vec<(usize, usize)> = Vec::new();
        for (plan_index, order) in symbol_order.iter().enumerate() {
            for position in symbol_quota_done[plan_index]..order.len() {
                fill.push((plan_index, position));
            }
        }
        fill.sort_by(|&(left_plan, left_pos), &(right_plan, right_pos)| {
            let left = &plans[left_plan];
            let right = &plans[right_plan];
            let left_seed = &left.symbol_seeds[symbol_order[left_plan][left_pos]];
            let right_seed = &right.symbol_seeds[symbol_order[right_plan][right_pos]];
            compare_seed_priority(left.path, left_seed, right.path, right_seed)
        });
        for (plan_index, position) in fill {
            if units.len() >= MAX_DUPLICATION_UNITS {
                reasons.insert(DuplicationTruncationReason::UnitCap);
                break;
            }
            let plan = &plans[plan_index];
            let seed_index = symbol_order[plan_index][position];
            let seed = &plan.symbol_seeds[seed_index];
            symbol_attempted[plan_index] += 1;
            if attempt_seed(
                plan,
                seed,
                options,
                &mut units,
                &mut budgets,
                &mut reasons,
                &mut counters,
            ) {
                symbol_built[plan_index] += 1;
            }
        }
        // Fallback whole-file seeds for files whose symbol seeds all failed thresholds. Unused
        // fallbacks are never counted in seeds_total.
        for (plan_index, plan) in plans.iter().enumerate() {
            if symbol_built[plan_index] == 0
                && !plan.symbol_seeds.is_empty()
                && symbol_attempted[plan_index] == plan.symbol_seeds.len()
                && !fallback_attempted_files[plan_index]
                && let Some(seed) = &plan.fallback
            {
                if units.len() >= MAX_DUPLICATION_UNITS {
                    reasons.insert(DuplicationTruncationReason::UnitCap);
                    break;
                }
                fallback_attempted_files[plan_index] = true;
                if attempt_seed(
                    plan,
                    seed,
                    options,
                    &mut units,
                    &mut budgets,
                    &mut reasons,
                    &mut counters,
                ) {
                    symbol_built[plan_index] += 1;
                }
            }
        }
    }
    let fallback_attempts = fallback_attempted_files
        .iter()
        .filter(|used| **used)
        .count();
    let symbol_attempted_total = symbol_attempted.iter().sum::<usize>() + fallback_attempts;
    // Fallbacks are only counted as seeds when the file has no symbol seeds or built none of
    // its attempted symbol seeds; unused fallbacks are never part of `seeds_total`.
    let fallback_counted: Vec<bool> = plans
        .iter()
        .enumerate()
        .map(|(index, plan)| {
            options.granularity.symbol
                && plan.fallback.is_some()
                && (plan.symbol_seeds.is_empty()
                    || (symbol_built[index] == 0
                        && symbol_attempted[index] == plan.symbol_seeds.len()))
        })
        .collect();
    let fallback_counted_total = fallback_counted.iter().filter(|used| **used).count();
    let symbol_unattempted =
        (symbol_seeds_total + fallback_counted_total).saturating_sub(symbol_attempted_total);
    let symbol_affected = plans
        .iter()
        .enumerate()
        .filter(|(index, plan)| symbol_attempted[*index] < plan.symbol_seeds.len())
        .count();
    counters.symbol_budget_affected_files = u64::try_from(symbol_affected).unwrap_or(u64::MAX);
    let symbol_collected = units.len();
    let mut block_attempted = vec![0usize; plans.len()];
    let mut block_built = 0usize;
    if options.granularity.block {
        let block_order: Vec<Vec<usize>> = plans
            .iter()
            .map(|plan| ordered_seed_indices(&plan.block_seeds))
            .collect();
        let mut block_quota_done = vec![0usize; plans.len()];
        'bquota: for round in 0..BLOCK_QUOTA_PER_FILE {
            for (plan_index, plan) in plans.iter().enumerate() {
                let Some(&seed_index) = block_order[plan_index].get(round) else {
                    continue;
                };
                if block_built >= MAX_DUPLICATION_BLOCK_UNITS {
                    reasons.insert(DuplicationTruncationReason::BlockCap);
                    break 'bquota;
                }
                let seed = &plan.block_seeds[seed_index];
                block_attempted[plan_index] += 1;
                block_quota_done[plan_index] = round + 1;
                if attempt_seed(
                    plan,
                    seed,
                    options,
                    &mut units,
                    &mut budgets,
                    &mut reasons,
                    &mut counters,
                ) {
                    block_built += 1;
                }
            }
        }
        let mut fill: Vec<(usize, usize)> = Vec::new();
        for (plan_index, order) in block_order.iter().enumerate() {
            for position in block_quota_done[plan_index]..order.len() {
                fill.push((plan_index, position));
            }
        }
        fill.sort_by(|&(left_plan, left_pos), &(right_plan, right_pos)| {
            let left = &plans[left_plan];
            let right = &plans[right_plan];
            let left_seed = &left.block_seeds[block_order[left_plan][left_pos]];
            let right_seed = &right.block_seeds[block_order[right_plan][right_pos]];
            compare_seed_priority(left.path, left_seed, right.path, right_seed)
        });
        for (plan_index, position) in fill {
            if block_built >= MAX_DUPLICATION_BLOCK_UNITS {
                reasons.insert(DuplicationTruncationReason::BlockCap);
                break;
            }
            let plan = &plans[plan_index];
            let seed_index = block_order[plan_index][position];
            let seed = &plan.block_seeds[seed_index];
            block_attempted[plan_index] += 1;
            if attempt_seed(
                plan,
                seed,
                options,
                &mut units,
                &mut budgets,
                &mut reasons,
                &mut counters,
            ) {
                block_built += 1;
            }
        }
    }
    let block_attempted_total = block_attempted.iter().sum::<usize>();
    let block_unattempted = block_seeds_total.saturating_sub(block_attempted_total);
    let block_affected = plans
        .iter()
        .enumerate()
        .filter(|(index, plan)| block_attempted[*index] < plan.block_seeds.len())
        .count();
    counters.block_budget_affected_files = u64::try_from(block_affected).unwrap_or(u64::MAX);
    let mut path_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, plan) in plans.iter().enumerate() {
        path_index.insert(plan.path, index);
    }
    let mut file_shingles_truncated = vec![0u64; plans.len()];
    for unit in &units {
        if let Some(index) = path_index.get(unit.path.as_str()) {
            file_shingles_truncated[*index] =
                file_shingles_truncated[*index].saturating_add(unit.shingles_truncated);
        }
    }
    let per_file: Vec<FileSeedAccounting> = plans
        .iter()
        .enumerate()
        .map(|(index, plan)| {
            let total = plan.symbol_seeds.len()
                + plan.block_seeds.len()
                + usize::from(fallback_counted[index]);
            let attempted = symbol_attempted[index]
                + block_attempted[index]
                + usize::from(fallback_attempted_files[index]);
            FileSeedAccounting {
                path: plan.path.to_owned(),
                seeds_total: u64::try_from(total).unwrap_or(u64::MAX),
                seeds_attempted: u64::try_from(attempted).unwrap_or(u64::MAX),
                seeds_omitted: u64::try_from(total.saturating_sub(attempted)).unwrap_or(u64::MAX),
                shingles_truncated: file_shingles_truncated[index],
            }
        })
        .collect();
    let unit_shingles: Vec<UnitShingleAccounting> = units
        .iter()
        .map(|unit| UnitShingleAccounting {
            path: unit.path.clone(),
            start_line: unit.start_line,
            end_line: unit.end_line,
            granularity: unit.scope.name(),
            shingles_retained: u64::try_from(unit.shingles.len()).unwrap_or(u64::MAX),
            shingles_truncated: unit.shingles_truncated,
        })
        .collect();
    let seeds_total = symbol_seeds_total + fallback_counted_total + block_seeds_total;
    let seeds_attempted = symbol_attempted_total + block_attempted_total;
    let seeds_unattempted = seeds_total.saturating_sub(seeds_attempted);
    counters.seeds_unattempted = u64::try_from(seeds_unattempted).unwrap_or(u64::MAX);
    counters.symbol_unattempted = u64::try_from(symbol_unattempted).unwrap_or(u64::MAX);
    counters.block_unattempted = u64::try_from(block_unattempted).unwrap_or(u64::MAX);
    let symbol_shingles_retained = u64::try_from(budgets.symbol_used).unwrap_or(u64::MAX);
    let block_shingles_retained = u64::try_from(budgets.block_used).unwrap_or(u64::MAX);
    let unit_accounting = UnitAccounting {
        cap: MAX_DUPLICATION_UNITS,
        collected: symbol_collected,
        block_cap: if options.granularity.block {
            MAX_DUPLICATION_BLOCK_UNITS
        } else {
            0
        },
        block_collected: block_built,
        files_parsed: u64::try_from(plans.len()).unwrap_or(u64::MAX),
        files_unit_skipped: 0,
        loc_parsed: loc,
        loc_unit_skipped: 0,
        seeds_total: u64::try_from(seeds_total).unwrap_or(u64::MAX),
        seeds_attempted: u64::try_from(seeds_attempted).unwrap_or(u64::MAX),
        seeds_unattempted: u64::try_from(seeds_unattempted).unwrap_or(u64::MAX),
        per_file,
        symbol_shingle_budget: MAX_SYMBOL_SHINGLES,
        block_shingle_budget: MAX_BLOCK_SHINGLES,
        symbol_shingles_retained,
        block_shingles_retained,
        shingles_truncated: counters.shingles_dropped,
        unit_shingles,
    };
    let mut clusters = cluster_units(&units, options, &mut reasons, &mut counters);
    clusters = prune_contained_block_clusters(clusters, &units);
    let total_clusters = clusters.len();
    // Metrics and kind totals are computed over the complete discovered cluster set before
    // delivery retention (the engine cluster cap only trims the returned list).
    let duplicated_lines = estimate_duplicated_lines(&clusters, &units, |_| true, false);
    let removable_lines = estimate_duplicated_lines(&clusters, &units, |_| true, true);
    let exact_normalized_duplicated_lines = estimate_duplicated_lines(
        &clusters,
        &units,
        |kind| kind != DuplicationKind::Near,
        false,
    );
    let by_kind = kind_totals(&clusters, &units);
    let files_with_duplicates = distinct_files(&clusters, &units);
    if clusters.len() > MAX_DUPLICATION_ENGINE_CLUSTERS {
        reasons.insert(DuplicationTruncationReason::ClusterCap);
        clusters.truncate(MAX_DUPLICATION_ENGINE_CLUSTERS);
    }
    let clusters_retained = clusters.len();
    let clusters_omitted = total_clusters.saturating_sub(clusters_retained);
    let mut retained = Vec::with_capacity(clusters.len());
    let mut engine_clusters = Vec::with_capacity(clusters.len());
    let mut locations_total = 0usize;
    for cluster in &clusters {
        let mut locations = Vec::with_capacity(cluster.members.len());
        let mut engine_locations = Vec::with_capacity(cluster.members.len());
        for &unit_index in &cluster.members {
            let unit = &units[unit_index];
            let role = path_role(&unit.path);
            locations.push(DuplicationLocation {
                path: unit.path.clone(),
                start_line: unit.start_line,
                end_line: unit.end_line,
                symbol: unit.symbol.clone(),
                role: role.to_owned(),
            });
            engine_locations.push(EngineLocation {
                path: unit.path.clone(),
                start_line: unit.start_line,
                end_line: unit.end_line,
                symbol: unit.symbol.clone(),
                role,
            });
        }
        locations_total = locations_total.saturating_add(locations.len());
        let cluster_id =
            cluster_fingerprint(cluster.kind, cluster.language, &units, &cluster.members);
        let locations_len = locations.len();
        let same_file = distinct_location_paths(&engine_locations) <= 1;
        let overlap_lines = cluster_overlap_lines(&engine_locations);
        let actionable = !same_file
            && engine_locations
                .iter()
                .any(|loc| loc.role == ROLE_PRODUCTION);
        retained.push(DuplicationCluster {
            cluster_id: cluster_id.clone(),
            kind: cluster.kind.as_str().to_owned(),
            language: cluster.language.name().to_owned(),
            tokens: cluster.tokens,
            lines: cluster.lines,
            similarity: cluster.similarity,
            similarity_metric: cluster.kind.similarity_metric().to_owned(),
            granularity: cluster.scope.name().to_owned(),
            same_file,
            overlap_lines,
            min_pairwise_similarity_bp: cluster.min_pairwise_similarity_bp,
            actionable,
            locations_total: locations_len,
            locations_omitted: 0,
            locations,
        });
        engine_clusters.push(EngineCluster {
            cluster_id,
            kind: cluster.kind.as_str(),
            language: cluster.language.name(),
            tokens: cluster.tokens,
            lines: cluster.lines,
            similarity: cluster.similarity,
            similarity_metric: cluster.kind.similarity_metric(),
            min_pairwise_similarity_bp: cluster.min_pairwise_similarity_bp,
            granularity: cluster.scope.name(),
            same_file,
            overlap_lines,
            actionable,
            locations_total: locations_len,
            locations_omitted: 0,
            locations: engine_locations,
        });
    }
    let exhaustive = seeds_unattempted == 0
        && !reasons.iter().any(|reason| {
            matches!(
                reason,
                DuplicationTruncationReason::WalkCap
                    | DuplicationTruncationReason::FileCap
                    | DuplicationTruncationReason::SymbolsCap
                    | DuplicationTruncationReason::UnitCap
                    | DuplicationTruncationReason::BlockCap
                    | DuplicationTruncationReason::ShingleCap
                    | DuplicationTruncationReason::NearCandidateCap
                    | DuplicationTruncationReason::ClusterCap
            )
        });
    let sampling = Sampling {
        exhaustive,
        seeds_total: u64::try_from(seeds_total).unwrap_or(u64::MAX),
        seeds_attempted: u64::try_from(seeds_attempted).unwrap_or(u64::MAX),
        seeds_unattempted: u64::try_from(seeds_unattempted).unwrap_or(u64::MAX),
    };
    let represented_units = u64::try_from(units.len()).unwrap_or(u64::MAX);
    let units_with_complete_shingles = u64::try_from(
        units
            .iter()
            .filter(|unit| unit.shingles_truncated == 0)
            .count(),
    )
    .unwrap_or(u64::MAX);
    let shingles_total = units.iter().fold(0u64, |total, unit| {
        total.saturating_add(u64::try_from(unit.shingles.len()).unwrap_or(u64::MAX))
    });
    let enumeration_truncated = reasons.iter().any(|reason| {
        matches!(
            reason,
            DuplicationTruncationReason::WalkCap
                | DuplicationTruncationReason::FileCap
                | DuplicationTruncationReason::SymbolsCap
                | DuplicationTruncationReason::UnitCap
                | DuplicationTruncationReason::BlockCap
        )
    });
    let enumeration_complete = !enumeration_truncated && seeds_unattempted == 0;
    let representation_complete = !reasons.contains(&DuplicationTruncationReason::ShingleCap);
    let candidates_complete = !reasons.contains(&DuplicationTruncationReason::NearCandidateCap);
    let verification_complete = candidates_complete;
    let clustering_complete = candidates_complete;
    let discovery = DiscoveryOutcome {
        complete: enumeration_complete
            && representation_complete
            && candidates_complete
            && verification_complete
            && clustering_complete,
        budget_exhausted: false,
        cursor: None,
        enumeration: DiscoveryEnumeration {
            complete: enumeration_complete,
            units_total: u64::try_from(seeds_total).unwrap_or(u64::MAX),
            units_eligible: represented_units,
            units_represented: represented_units,
            units_unrepresentable: 0,
        },
        representation: DiscoveryRepresentation {
            complete: representation_complete,
            units_with_complete_shingles,
            shingles_total,
        },
        candidates: DiscoveryCandidates {
            complete: candidates_complete,
            candidate_pairs: counters.candidate_pairs,
        },
        verification: DiscoveryVerification {
            complete: verification_complete,
            pairs_verified: counters.pairs_verified,
            pairs_remaining: 0,
        },
        clustering: DiscoveryClustering {
            complete: clustering_complete,
            clusters_derived: u64::try_from(total_clusters).unwrap_or(u64::MAX),
        },
    };
    DetectOutcome {
        files_analyzed,
        loc,
        clusters: total_clusters,
        clusters_retained,
        clusters_omitted,
        duplicated_lines,
        removable_lines,
        exact_normalized_duplicated_lines,
        files_with_duplicates,
        retained,
        engine_clusters,
        locations: locations_total,
        by_kind,
        units: unit_accounting,
        counters,
        reasons,
        sampling,
        near_metric: NEAR_METRIC_ID,
        min_similarity_bp_lowered: options.min_similarity_bp_lowered(),
        mode: DuplicationMode::Bounded,
        discovery,
        option_error: None,
    }
}

// ---------------------------------------------------------------------------
// `/6` exhaustive discovery
// ---------------------------------------------------------------------------

/// Enumerated exhaustive unit universe plus accounting for `/6` discovery stages.
struct ExhaustiveUnits {
    units: Vec<Unit>,
    files_analyzed: u64,
    loc: u64,
    files_parsed: usize,
    symbol_collected: usize,
    block_collected: usize,
    units_total: u64,
    units_eligible: u64,
    units_represented: u64,
    units_unrepresentable: u64,
    per_file: Vec<FileSeedAccounting>,
}

/// Outcome of building one exhaustive unit seed.
enum BuildUnitOutcome {
    /// Seed did not meet the configured token/line/meaningfulness thresholds.
    Skipped,
    /// Seed met the thresholds but has no shingle set to represent (explicitly counted).
    Unrepresentable,
    Built(Unit),
}

fn build_unit_exhaustive(
    path: &str,
    lines: &[&str],
    language: CodeLanguage,
    seed: &Seed,
    options: &DetectOptions,
) -> BuildUnitOutcome {
    if seed.start_line == 0 || seed.end_line < seed.start_line {
        return BuildUnitOutcome::Skipped;
    }
    let lines_count = seed
        .end_line
        .saturating_sub(seed.start_line)
        .saturating_add(1);
    let unit_text = slice_lines(lines, seed.start_line, seed.end_line);
    let TokenizedUnit {
        normalized_hash,
        tokens,
        meaningful,
        shingles: raw_shingles,
        ordered_four: _,
    } = tokenize_complete(&unit_text, seed.token_language.unwrap_or(language));
    let (min_tokens, min_lines) = match seed.scope {
        UnitScope::Block => (options.block_min_tokens, options.block_min_lines),
        UnitScope::Symbol | UnitScope::File => (options.min_tokens, options.min_lines),
    };
    if !meaningful || tokens < min_tokens || lines_count < min_lines {
        return BuildUnitOutcome::Skipped;
    }
    let exact_hash = exact_content_hash(&unit_text);
    let mut shingles = raw_shingles;
    shingles.sort_unstable();
    shingles.dedup();
    if shingles.is_empty() {
        return BuildUnitOutcome::Unrepresentable;
    }
    BuildUnitOutcome::Built(Unit {
        scope: seed.scope,
        path: path.to_owned(),
        start_line: seed.start_line,
        end_line: seed.end_line,
        symbol: seed.symbol.clone(),
        language,
        lines: lines_count,
        tokens,
        exact_hash,
        normalized_hash,
        shingles,
        index_keys: Vec::new(),
        minhash: Vec::new(),
        shingles_truncated: 0,
        stable_id: String::new(),
    })
}

/// Assign stable unit ids independent of line moves and order units by id so pair ordinals and
/// clustering seed order are deterministic across runs and line shifts.
///
/// The id hashes scope, language, path, symbol, content fingerprints and the occurrence ordinal
/// among identical-content units in the same file (document order), never a line number.
fn assign_exhaustive_unit_ids(units: &mut [Unit]) {
    let mut order: Vec<usize> = (0..units.len()).collect();
    order.sort_by(|&left, &right| {
        let left_unit = &units[left];
        let right_unit = &units[right];
        left_unit
            .path
            .cmp(&right_unit.path)
            .then_with(|| left_unit.scope.cmp(&right_unit.scope))
            .then_with(|| {
                left_unit
                    .symbol
                    .as_deref()
                    .unwrap_or("")
                    .cmp(right_unit.symbol.as_deref().unwrap_or(""))
            })
            .then_with(|| left_unit.normalized_hash.cmp(&right_unit.normalized_hash))
            .then_with(|| left_unit.exact_hash.cmp(&right_unit.exact_hash))
            .then_with(|| left_unit.start_line.cmp(&right_unit.start_line))
            .then_with(|| left_unit.end_line.cmp(&right_unit.end_line))
            .then_with(|| left_unit.tokens.cmp(&right_unit.tokens))
    });
    let mut occurrences: BTreeMap<(String, UnitScope, String, u64, u64), u64> = BTreeMap::new();
    for index in order {
        let unit = &units[index];
        let key = (
            unit.path.clone(),
            unit.scope,
            unit.symbol.clone().unwrap_or_default(),
            unit.normalized_hash,
            unit.exact_hash,
        );
        let occurrence = occurrences.entry(key).or_insert(0);
        let canonical = format!(
            "duplication-unit/v1|{}|{}|{}|{}|{:016x}|{:016x}|{}",
            unit.scope.name(),
            unit.language.name(),
            unit.path,
            unit.symbol.as_deref().unwrap_or(""),
            unit.normalized_hash,
            unit.exact_hash,
            *occurrence
        );
        let hash = crate::workspace::sha256_hex(canonical.as_bytes());
        let stable_id: String = hash.chars().take(32).collect();
        *occurrence = occurrence.saturating_add(1);
        units[index].stable_id = stable_id;
    }
    units.sort_by(|left, right| left.stable_id.cmp(&right.stable_id));
}

#[allow(clippy::too_many_lines)] // reason: one exhaustive enumeration pass over plans, seeds and fallbacks.
fn build_exhaustive_units(
    files: &[InputFile],
    options: &DetectOptions,
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
) -> ExhaustiveUnits {
    let mut sorted_files: Vec<&InputFile> = files.iter().collect();
    sorted_files.sort_by(|left, right| left.path.cmp(&right.path));
    let mut files_analyzed: u64 = 0;
    let mut loc: u64 = 0;
    let mut plans: Vec<FilePlan> = Vec::new();
    for file in sorted_files {
        let Some(language) = CodeLanguage::from_path(&file.path) else {
            continue;
        };
        if options.exclusions.is_excluded(&file.path) {
            continue;
        }
        let lines: Vec<&str> = file.text.lines().collect();
        let file_lines = u64::try_from(lines.len()).unwrap_or(u64::MAX);
        files_analyzed = files_analyzed.saturating_add(1);
        loc = loc.saturating_add(file_lines);
        let mut symbol_seeds = Vec::new();
        let mut fallback = None;
        let mut block_seeds = Vec::new();
        if language.is_local_extracted() {
            let symbol_limit = if options.granularity.symbol {
                usize::MAX
            } else {
                0
            };
            let block_limit = if options.granularity.block {
                usize::MAX
            } else {
                0
            };
            let extraction = local_seed_extraction(&file.text, language, symbol_limit, block_limit);
            if options.granularity.symbol {
                symbol_seeds = extraction.symbol_seeds;
                fallback = fallback_seed(&lines, UnitScope::File);
            }
            if options.granularity.block {
                block_seeds = extraction.block_seeds;
            }
        } else {
            if options.granularity.symbol {
                let mut outline = symbols::Outline::default();
                symbols::parse_file_complete(&file.path, &file.text, &mut outline);
                if outline.truncated {
                    reasons.insert(DuplicationTruncationReason::SymbolsCap);
                }
                let metrics = symbols::function_metrics(&file.path, &file.text, usize::MAX);
                symbol_seeds = file_seeds(&outline, &metrics);
                fallback = fallback_seed(&lines, UnitScope::File);
            }
            if options.granularity.block {
                let (blocks, truncated) =
                    symbols::statement_blocks(&file.path, &file.text, usize::MAX);
                if truncated {
                    reasons.insert(DuplicationTruncationReason::BlockCap);
                }
                for block in blocks {
                    if block.start_line == 0 || block.end_line < block.start_line {
                        continue;
                    }
                    block_seeds.push(Seed {
                        start_line: block.start_line,
                        end_line: block.end_line,
                        symbol: block.enclosing_symbol,
                        scope: UnitScope::Block,
                        token_language: None,
                    });
                }
            }
        }
        plans.push(FilePlan {
            path: file.path.as_str(),
            language,
            lines,
            symbol_seeds,
            block_seeds,
            fallback,
        });
    }
    let plan_count = plans.len();
    let mut units: Vec<Unit> = Vec::new();
    let mut symbol_attempted = vec![0usize; plan_count];
    let mut symbol_built = vec![0usize; plan_count];
    let mut block_attempted = vec![0usize; plan_count];
    let mut fallback_counted = vec![false; plan_count];
    let mut units_total: u64 = 0;
    let mut units_eligible: u64 = 0;
    let mut units_unrepresentable: u64 = 0;
    if options.granularity.symbol {
        for (plan_index, plan) in plans.iter().enumerate() {
            let order = ordered_seed_indices(&plan.symbol_seeds);
            for seed_index in order {
                units_total = units_total.saturating_add(1);
                symbol_attempted[plan_index] = symbol_attempted[plan_index].saturating_add(1);
                match build_unit_exhaustive(
                    plan.path,
                    &plan.lines,
                    plan.language,
                    &plan.symbol_seeds[seed_index],
                    options,
                ) {
                    BuildUnitOutcome::Skipped => {}
                    BuildUnitOutcome::Unrepresentable => {
                        units_eligible = units_eligible.saturating_add(1);
                        units_unrepresentable = units_unrepresentable.saturating_add(1);
                    }
                    BuildUnitOutcome::Built(unit) => {
                        units_eligible = units_eligible.saturating_add(1);
                        symbol_built[plan_index] = symbol_built[plan_index].saturating_add(1);
                        units.push(unit);
                    }
                }
            }
            if let Some(fallback) = &plan.fallback
                && (plan.symbol_seeds.is_empty() || symbol_built[plan_index] == 0)
            {
                fallback_counted[plan_index] = true;
                units_total = units_total.saturating_add(1);
                match build_unit_exhaustive(
                    plan.path,
                    &plan.lines,
                    plan.language,
                    fallback,
                    options,
                ) {
                    BuildUnitOutcome::Skipped => {}
                    BuildUnitOutcome::Unrepresentable => {
                        units_eligible = units_eligible.saturating_add(1);
                        units_unrepresentable = units_unrepresentable.saturating_add(1);
                    }
                    BuildUnitOutcome::Built(unit) => {
                        units_eligible = units_eligible.saturating_add(1);
                        symbol_built[plan_index] = symbol_built[plan_index].saturating_add(1);
                        units.push(unit);
                    }
                }
            }
        }
    }
    if options.granularity.block {
        for (plan_index, plan) in plans.iter().enumerate() {
            let order = ordered_seed_indices(&plan.block_seeds);
            for seed_index in order {
                units_total = units_total.saturating_add(1);
                block_attempted[plan_index] = block_attempted[plan_index].saturating_add(1);
                match build_unit_exhaustive(
                    plan.path,
                    &plan.lines,
                    plan.language,
                    &plan.block_seeds[seed_index],
                    options,
                ) {
                    BuildUnitOutcome::Skipped => {}
                    BuildUnitOutcome::Unrepresentable => {
                        units_eligible = units_eligible.saturating_add(1);
                        units_unrepresentable = units_unrepresentable.saturating_add(1);
                    }
                    BuildUnitOutcome::Built(unit) => {
                        units_eligible = units_eligible.saturating_add(1);
                        units.push(unit);
                    }
                }
            }
        }
    }
    let symbol_collected = units
        .iter()
        .filter(|unit| unit.scope != UnitScope::Block)
        .count();
    let block_collected = units.len().saturating_sub(symbol_collected);
    let units_represented = u64::try_from(units.len()).unwrap_or(u64::MAX);
    assign_exhaustive_unit_ids(&mut units);
    let per_file: Vec<FileSeedAccounting> = plans
        .iter()
        .enumerate()
        .map(|(index, plan)| {
            let total = plan
                .symbol_seeds
                .len()
                .saturating_add(plan.block_seeds.len())
                .saturating_add(usize::from(fallback_counted[index]));
            let attempted = symbol_attempted[index]
                .saturating_add(block_attempted[index])
                .saturating_add(usize::from(fallback_counted[index]));
            FileSeedAccounting {
                path: plan.path.to_owned(),
                seeds_total: u64::try_from(total).unwrap_or(u64::MAX),
                seeds_attempted: u64::try_from(attempted).unwrap_or(u64::MAX),
                seeds_omitted: u64::try_from(total.saturating_sub(attempted)).unwrap_or(u64::MAX),
                shingles_truncated: 0,
            }
        })
        .collect();
    ExhaustiveUnits {
        units,
        files_analyzed,
        loc,
        files_parsed: plans.len(),
        symbol_collected,
        block_collected,
        units_total,
        units_eligible,
        units_represented,
        units_unrepresentable,
        per_file,
    }
}

/// Safe lower bound on shared shingles for a set of `size` shingles to reach
/// `min_similarity_bp` under the sequence-shingle Jaccard metric.
///
/// The bound depends only on the set's own size: a qualifying pair with union `u >= size` needs
/// `10000 * shared >= (min_similarity_bp - 0.5) * u >= (min_similarity_bp - 0.5) * size`. That
/// makes it safe both for prefix indexing and for prefix probing of either side of a pair.
fn prefix_required_shared(size: usize, min_similarity_bp: u16) -> usize {
    let scaled = u128::from(min_similarity_bp)
        .saturating_mul(2)
        .saturating_sub(1);
    let size_scaled = u128::try_from(size).unwrap_or(u128::MAX);
    let bound = scaled.saturating_mul(size_scaled).saturating_add(19_999) / 20_000;
    let bound_usize = usize::try_from(bound).unwrap_or(usize::MAX);
    MIN_NEAR_SHARED.max(bound_usize)
}

/// Prefix of a sorted shingle set guaranteed to contain the minimum shared token of any
/// qualifying pair (exact prefix-filter theorem over the global numeric token order).
fn prefix_tokens(shingles: &[u64], min_similarity_bp: u16) -> &[u64] {
    let size = shingles.len();
    if size < MIN_NEAR_SHARED {
        return &[];
    }
    let required = prefix_required_shared(size, min_similarity_bp);
    if required > size {
        return &[];
    }
    let prefix_len = size - required + 1;
    &shingles[..prefix_len]
}

/// Necessary length/count filter for a qualifying near pair (never prunes a true match).
fn exhaustive_pair_possible(left: &Unit, right: &Unit, min_similarity_bp: u16) -> bool {
    if units_overlap(left, right) {
        return false;
    }
    let left_len = left.shingles.len();
    let right_len = right.shingles.len();
    let smaller = left_len.min(right_len);
    let larger = left_len.max(right_len);
    if smaller < MIN_NEAR_SHARED {
        return false;
    }
    let required = MIN_NEAR_SHARED.max(smaller.div_ceil(2));
    if required > smaller {
        return false;
    }
    // Jaccard is maximised when every smaller-set shingle is shared (union == larger).
    similarity_basis_points(smaller, larger) >= min_similarity_bp
}

/// Exact similarity join over complete shingle sets: groups by `(scope, language)`, builds an
/// unlimited prefix inverted index (no `.take`, no bucket skip) and returns every unordered
/// candidate pair in deterministic `(lower unit index, higher unit index)` order. Unit indices
/// are ordered by stable unit id, so the pair ordinal is stable too.
fn exhaustive_candidate_pairs(units: &[Unit], min_similarity_bp: u16) -> Vec<(usize, usize)> {
    let mut groups: BTreeMap<(UnitScope, CodeLanguage), Vec<usize>> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        if unit.shingles.is_empty() {
            continue;
        }
        if prefix_tokens(&unit.shingles, min_similarity_bp).is_empty() {
            continue;
        }
        groups
            .entry((unit.scope, unit.language))
            .or_default()
            .push(index);
    }
    let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut seen_partner = vec![usize::MAX; units.len()];
    for indices in groups.values() {
        let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut partners: Vec<usize> = Vec::new();
        let mut stamp = 0usize;
        for &unit_index in indices {
            let unit = &units[unit_index];
            let prefix = prefix_tokens(&unit.shingles, min_similarity_bp);
            stamp = stamp.saturating_add(1);
            partners.clear();
            for &token in prefix {
                if let Some(bucket) = buckets.get(&token) {
                    for &other_index in bucket {
                        if seen_partner[other_index] != stamp {
                            seen_partner[other_index] = stamp;
                            partners.push(other_index);
                        }
                    }
                }
            }
            for &other_index in &partners {
                if !exhaustive_pair_possible(&units[other_index], unit, min_similarity_bp) {
                    continue;
                }
                let pair = if other_index < unit_index {
                    (other_index, unit_index)
                } else {
                    (unit_index, other_index)
                };
                pairs.insert(pair);
            }
            for &token in prefix {
                buckets.entry(token).or_default().push(unit_index);
            }
        }
    }
    pairs.into_iter().collect()
}

/// Result of verifying one cursor shard of the deterministic candidate pair list.
struct ExhaustiveNearOutcome {
    candidate_pairs: u64,
    pairs_verified: u64,
    pairs_remaining: u64,
    budget_exhausted: bool,
    cursor: Option<String>,
    verified_complete: bool,
    /// Matches over the cumulative pair prefix `[0, end)` so the completing shard clusters the
    /// same pair set as an unbudgeted run; also used by [`exhaustive_near_clusters`].
    matched_pairs: Vec<(usize, usize, u16)>,
    /// Matches newly verified in this shard's slice `[cursor, end)` (disjoint across shards).
    #[allow(dead_code)] // reason: verified-pair audit surface used by cursor/resume tests.
    slice_matches: Vec<(usize, usize, u16)>,
}

/// Verify the near candidate pair list at exact `min_similarity_bp`, applying the optional
/// pair-ordinal cursor and `max_pairs_verified` budget. Candidate list order is deterministic
/// (sorted stable unit-id pairs), so shards partition verification with no omitted or duplicate
/// pair, and the completing shard derives clusters from the full matched pair set.
fn exhaustive_near_verify(
    units: &[Unit],
    min_similarity_bp: u16,
    cursor: Option<&str>,
    max_pairs_verified: Option<u64>,
) -> Result<ExhaustiveNearOutcome, String> {
    let candidates = exhaustive_candidate_pairs(units, min_similarity_bp);
    let total = candidates.len();
    let start_ordinal = match cursor {
        Some(value) => parse_duplication_cursor(value).ok_or_else(|| {
            format!("malformed duplication cursor {value:?}: expected pairs:<ordinal>")
        })?,
        None => 0,
    };
    let start = usize::try_from(start_ordinal).unwrap_or(usize::MAX);
    if start > total {
        return Err(format!(
            "duplication cursor ordinal {start_ordinal} is beyond the {total} candidate pairs"
        ));
    }
    let budget_limit = max_pairs_verified.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
    let end = match budget_limit {
        Some(limit) => start.saturating_add(limit).min(total),
        None => total,
    };
    let mut matched_pairs = Vec::new();
    let mut slice_matches = Vec::new();
    for (position, &(left, right)) in candidates[..end].iter().enumerate() {
        if let Some(similarity) = pair_similarity_bp(&units[left], &units[right], min_similarity_bp)
        {
            let record = (left, right, similarity);
            matched_pairs.push(record);
            if position >= start {
                slice_matches.push(record);
            }
        }
    }
    let pairs_verified = u64::try_from(end - start).unwrap_or(u64::MAX);
    let pairs_remaining = u64::try_from(total - end).unwrap_or(u64::MAX);
    let budget_exhausted = end < total;
    let cursor =
        budget_exhausted.then(|| duplication_cursor(u64::try_from(end).unwrap_or(u64::MAX)));
    Ok(ExhaustiveNearOutcome {
        candidate_pairs: u64::try_from(total).unwrap_or(u64::MAX),
        pairs_verified,
        pairs_remaining,
        budget_exhausted,
        cursor,
        verified_complete: end == total,
        matched_pairs,
        slice_matches,
    })
}

/// Greedy pairwise-clique near clustering from the complete matched pair set. Membership is
/// pairwise similar at `min_similarity_bp` and never overlaps on the same file's lines.
fn exhaustive_near_clusters(
    units: &[Unit],
    assigned: &mut [bool],
    matched_pairs: &[(usize, usize, u16)],
    min_similarity_bp: u16,
) -> Vec<Cluster> {
    let mut adjacency: Vec<Vec<(usize, u16)>> = vec![Vec::new(); units.len()];
    for &(left, right, similarity) in matched_pairs {
        if let Some(partners) = adjacency.get_mut(left) {
            partners.push((right, similarity));
        }
        if let Some(partners) = adjacency.get_mut(right) {
            partners.push((left, similarity));
        }
    }
    for partners in &mut adjacency {
        partners.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    }
    let mut clusters = Vec::new();
    for seed_index in 0..units.len() {
        if assigned[seed_index] || adjacency[seed_index].is_empty() {
            continue;
        }
        let seed = &units[seed_index];
        let mut members = vec![seed_index];
        let mut minimum_similarity = 10_000u16;
        for &(candidate, similarity) in &adjacency[seed_index] {
            if assigned[candidate] {
                continue;
            }
            if members
                .iter()
                .any(|&member| units_overlap(&units[member], &units[candidate]))
            {
                continue;
            }
            let mut candidate_min = similarity;
            let mut accepted = true;
            for &member in &members {
                if member == seed_index {
                    continue;
                }
                if let Some(pair) =
                    pair_similarity_bp(&units[member], &units[candidate], min_similarity_bp)
                {
                    candidate_min = candidate_min.min(pair);
                } else {
                    accepted = false;
                    break;
                }
            }
            if !accepted {
                continue;
            }
            members.push(candidate);
            minimum_similarity = minimum_similarity.min(candidate_min);
        }
        if members.len() < 2 {
            continue;
        }
        for &member in &members {
            assigned[member] = true;
        }
        clusters.push(make_cluster(
            DuplicationKind::Near,
            seed.scope,
            seed.language,
            members,
            units,
            minimum_similarity,
        ));
    }
    clusters
}

fn materialize_clusters(
    clusters: &[Cluster],
    units: &[Unit],
) -> (Vec<DuplicationCluster>, Vec<EngineCluster>, usize) {
    let mut retained = Vec::with_capacity(clusters.len());
    let mut engine_clusters = Vec::with_capacity(clusters.len());
    let mut locations_total = 0usize;
    for cluster in clusters {
        let mut locations = Vec::with_capacity(cluster.members.len());
        let mut engine_locations = Vec::with_capacity(cluster.members.len());
        for &unit_index in &cluster.members {
            let unit = &units[unit_index];
            let role = path_role(&unit.path);
            locations.push(DuplicationLocation {
                path: unit.path.clone(),
                start_line: unit.start_line,
                end_line: unit.end_line,
                symbol: unit.symbol.clone(),
                role: role.to_owned(),
            });
            engine_locations.push(EngineLocation {
                path: unit.path.clone(),
                start_line: unit.start_line,
                end_line: unit.end_line,
                symbol: unit.symbol.clone(),
                role,
            });
        }
        locations_total = locations_total.saturating_add(locations.len());
        let cluster_id =
            cluster_fingerprint(cluster.kind, cluster.language, units, &cluster.members);
        let locations_len = locations.len();
        let same_file = distinct_location_paths(&engine_locations) <= 1;
        let overlap_lines = cluster_overlap_lines(&engine_locations);
        let actionable = !same_file
            && engine_locations
                .iter()
                .any(|loc| loc.role == ROLE_PRODUCTION);
        retained.push(DuplicationCluster {
            cluster_id: cluster_id.clone(),
            kind: cluster.kind.as_str().to_owned(),
            language: cluster.language.name().to_owned(),
            tokens: cluster.tokens,
            lines: cluster.lines,
            similarity: cluster.similarity,
            similarity_metric: cluster.kind.similarity_metric().to_owned(),
            granularity: cluster.scope.name().to_owned(),
            same_file,
            overlap_lines,
            min_pairwise_similarity_bp: cluster.min_pairwise_similarity_bp,
            actionable,
            locations_total: locations_len,
            locations_omitted: 0,
            locations,
        });
        engine_clusters.push(EngineCluster {
            cluster_id,
            kind: cluster.kind.as_str(),
            language: cluster.language.name(),
            tokens: cluster.tokens,
            lines: cluster.lines,
            similarity: cluster.similarity,
            similarity_metric: cluster.kind.similarity_metric(),
            min_pairwise_similarity_bp: cluster.min_pairwise_similarity_bp,
            granularity: cluster.scope.name(),
            same_file,
            overlap_lines,
            actionable,
            locations_total: locations_len,
            locations_omitted: 0,
            locations: engine_locations,
        });
    }
    (retained, engine_clusters, locations_total)
}

#[allow(clippy::too_many_lines)] // reason: one exhaustive discovery pipeline from enumeration through clustering and outcomes.
fn detect_exhaustive(
    files: &[InputFile],
    options: &DetectOptions,
    walk_truncated: bool,
) -> Result<DetectOutcome, String> {
    let mut reasons: BTreeSet<DuplicationTruncationReason> = BTreeSet::new();
    if walk_truncated {
        reasons.insert(DuplicationTruncationReason::FileCap);
    }
    let mut counters = EngineCounters::default();
    let built = build_exhaustive_units(files, options, &mut reasons);
    let units = built.units;
    let units_total = built.units_total;
    let units_eligible = built.units_eligible;
    let units_represented = built.units_represented;
    let units_unrepresentable = built.units_unrepresentable;
    let mut assigned = vec![false; units.len()];
    let mut clusters: Vec<Cluster> = Vec::new();
    if options.kinds.exact {
        clusters.extend(exact_clusters(&units, &mut assigned));
    }
    if options.kinds.normalized {
        clusters.extend(normalized_clusters(&units, &mut assigned));
    }
    let mut near_outcome: Option<ExhaustiveNearOutcome> = None;
    if options.kinds.near {
        let outcome = exhaustive_near_verify(
            &units,
            options.min_similarity_bp,
            options.cursor.as_deref(),
            options.max_pairs_verified,
        )?;
        let near = exhaustive_near_clusters(
            &units,
            &mut assigned,
            &outcome.matched_pairs,
            options.min_similarity_bp,
        );
        clusters.extend(near);
        counters.candidate_pairs = outcome.candidate_pairs;
        counters.pairs_verified = outcome.pairs_verified;
        near_outcome = Some(outcome);
    } else if let Some(cursor) = &options.cursor {
        let ordinal = parse_duplication_cursor(cursor).ok_or_else(|| {
            format!("malformed duplication cursor {cursor:?}: expected pairs:<ordinal>")
        })?;
        if ordinal > 0 {
            return Err(format!(
                "duplication cursor ordinal {ordinal} is beyond the 0 candidate pairs"
            ));
        }
    }
    sort_clusters(&mut clusters, &units);
    clusters = prune_contained_block_clusters(clusters, &units);
    let total_clusters = clusters.len();
    let duplicated_lines = estimate_duplicated_lines(&clusters, &units, |_| true, false);
    let removable_lines = estimate_duplicated_lines(&clusters, &units, |_| true, true);
    let exact_normalized_duplicated_lines = estimate_duplicated_lines(
        &clusters,
        &units,
        |kind| kind != DuplicationKind::Near,
        false,
    );
    let by_kind = kind_totals(&clusters, &units);
    let files_with_duplicates = distinct_files(&clusters, &units);
    let (retained, engine_clusters, locations_total) = materialize_clusters(&clusters, &units);
    let units_with_complete_shingles = u64::try_from(
        units
            .iter()
            .filter(|unit| unit.shingles_truncated == 0)
            .count(),
    )
    .unwrap_or(u64::MAX);
    let mut shingles_total = 0u64;
    let mut symbol_shingles_retained = 0u64;
    let mut block_shingles_retained = 0u64;
    for unit in &units {
        let count = u64::try_from(unit.shingles.len()).unwrap_or(u64::MAX);
        shingles_total = shingles_total.saturating_add(count);
        if unit.scope == UnitScope::Block {
            block_shingles_retained = block_shingles_retained.saturating_add(count);
        } else {
            symbol_shingles_retained = symbol_shingles_retained.saturating_add(count);
        }
    }
    let (pairs_verified, pairs_remaining, budget_exhausted, next_cursor, verification_complete) =
        match &near_outcome {
            Some(outcome) => (
                outcome.pairs_verified,
                outcome.pairs_remaining,
                outcome.budget_exhausted,
                outcome.cursor.clone(),
                outcome.verified_complete,
            ),
            None => (0, 0, false, None, true),
        };
    let enumeration_complete = !reasons.contains(&DuplicationTruncationReason::SymbolsCap)
        && !reasons.contains(&DuplicationTruncationReason::BlockCap);
    let representation_complete =
        units_unrepresentable == 0 && units_with_complete_shingles == units_represented;
    let candidates_complete = true;
    let clustering_complete = verification_complete && candidates_complete;
    let discovery_complete = enumeration_complete
        && representation_complete
        && candidates_complete
        && verification_complete
        && clustering_complete
        && !walk_truncated;
    let discovery = DiscoveryOutcome {
        complete: discovery_complete,
        budget_exhausted,
        cursor: next_cursor,
        enumeration: DiscoveryEnumeration {
            complete: enumeration_complete,
            units_total,
            units_eligible,
            units_represented,
            units_unrepresentable,
        },
        representation: DiscoveryRepresentation {
            complete: representation_complete,
            units_with_complete_shingles,
            shingles_total,
        },
        candidates: DiscoveryCandidates {
            complete: candidates_complete,
            candidate_pairs: counters.candidate_pairs,
        },
        verification: DiscoveryVerification {
            complete: verification_complete,
            pairs_verified,
            pairs_remaining,
        },
        clustering: DiscoveryClustering {
            complete: clustering_complete,
            clusters_derived: u64::try_from(total_clusters).unwrap_or(u64::MAX),
        },
    };
    let sampling = Sampling {
        exhaustive: discovery_complete,
        seeds_total: units_total,
        seeds_attempted: units_total,
        seeds_unattempted: 0,
    };
    let unit_shingles: Vec<UnitShingleAccounting> = units
        .iter()
        .map(|unit| UnitShingleAccounting {
            path: unit.path.clone(),
            start_line: unit.start_line,
            end_line: unit.end_line,
            granularity: unit.scope.name(),
            shingles_retained: u64::try_from(unit.shingles.len()).unwrap_or(u64::MAX),
            shingles_truncated: 0,
        })
        .collect();
    let unit_accounting = UnitAccounting {
        cap: usize::MAX,
        collected: built.symbol_collected,
        block_cap: if options.granularity.block {
            usize::MAX
        } else {
            0
        },
        block_collected: built.block_collected,
        files_parsed: u64::try_from(built.files_parsed).unwrap_or(u64::MAX),
        files_unit_skipped: 0,
        loc_parsed: built.loc,
        loc_unit_skipped: 0,
        seeds_total: units_total,
        seeds_attempted: units_total,
        seeds_unattempted: 0,
        per_file: built.per_file,
        symbol_shingle_budget: 0,
        block_shingle_budget: 0,
        symbol_shingles_retained,
        block_shingles_retained,
        shingles_truncated: 0,
        unit_shingles,
    };
    Ok(DetectOutcome {
        files_analyzed: built.files_analyzed,
        loc: built.loc,
        clusters: total_clusters,
        clusters_retained: total_clusters,
        clusters_omitted: 0,
        duplicated_lines,
        removable_lines,
        exact_normalized_duplicated_lines,
        files_with_duplicates,
        retained,
        engine_clusters,
        locations: locations_total,
        by_kind,
        units: unit_accounting,
        counters,
        reasons,
        sampling,
        near_metric: NEAR_METRIC_ID,
        min_similarity_bp_lowered: options.min_similarity_bp_lowered(),
        mode: DuplicationMode::Exhaustive,
        discovery,
        option_error: None,
    })
}

/// Count of distinct paths among locations.
fn distinct_location_paths(locations: &[EngineLocation]) -> usize {
    let mut paths: BTreeSet<&str> = BTreeSet::new();
    for location in locations {
        paths.insert(location.path.as_str());
    }
    paths.len()
}

/// Lines covered by more than one member span on the same path (`0` when no member overlaps).
fn cluster_overlap_lines(locations: &[EngineLocation]) -> u64 {
    let mut spans: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
    for location in locations {
        spans
            .entry(location.path.as_str())
            .or_default()
            .push((location.start_line, location.end_line));
    }
    let mut overlap: u64 = 0;
    for ranges in spans.values_mut() {
        ranges.sort_unstable();
        let mut sum: u64 = 0;
        let mut union: u64 = 0;
        let mut current: Option<(u32, u32)> = None;
        for &(start, end) in ranges.iter() {
            sum = sum.saturating_add(line_span(start, end));
            match current {
                None => current = Some((start, end)),
                Some((current_start, current_end)) => {
                    if start <= current_end.saturating_add(1) {
                        current = Some((current_start, current_end.max(end)));
                    } else {
                        union = union.saturating_add(line_span(current_start, current_end));
                        current = Some((start, end));
                    }
                }
            }
        }
        if let Some((start, end)) = current {
            union = union.saturating_add(line_span(start, end));
        }
        overlap = overlap.saturating_add(sum.saturating_sub(union));
    }
    overlap
}

/// Drop block clusters whose every member span is contained in a retained symbol/file cluster
/// or in an earlier (higher-priority, larger) block cluster's spans. Near block clusters are
/// additionally pruned when contained in any symbol/file unit span (all collected symbol
/// units, not only clustered ones). Removes sliding-window duplicates and blocks already
/// covered by a whole-function unit.
fn prune_contained_block_clusters(clusters: Vec<Cluster>, units: &[Unit]) -> Vec<Cluster> {
    let member_spans = |cluster: &Cluster| -> Vec<(&str, u32, u32)> {
        cluster
            .members
            .iter()
            .map(|&index| {
                let unit = &units[index];
                (unit.path.as_str(), unit.start_line, unit.end_line)
            })
            .collect()
    };
    let covers = |inner: &[(&str, u32, u32)], outer: &[(&str, u32, u32)]| -> bool {
        inner.iter().all(|(path, start, end)| {
            outer.iter().any(|(outer_path, outer_start, outer_end)| {
                *outer_path == *path && *outer_start <= *start && *outer_end >= *end
            })
        })
    };
    let mut kept: Vec<Cluster> = Vec::new();
    let mut blocks: Vec<Cluster> = Vec::new();
    let mut clustered_symbol_spans: Vec<(&str, u32, u32)> = Vec::new();
    for cluster in clusters {
        if cluster.scope == UnitScope::Block {
            blocks.push(cluster);
        } else {
            clustered_symbol_spans.extend(member_spans(&cluster));
            kept.push(cluster);
        }
    }
    // Every collected symbol/file unit span (clustered or not) is used to prune near block spans.
    let all_symbol_spans: Vec<(&str, u32, u32)> = units
        .iter()
        .filter(|unit| unit.scope != UnitScope::Block)
        .map(|unit| (unit.path.as_str(), unit.start_line, unit.end_line))
        .collect();
    let mut kept_block_spans: Vec<(&str, u32, u32)> = Vec::new();
    for block in blocks {
        let spans = member_spans(&block);
        let near_inside_symbol =
            block.kind == DuplicationKind::Near && covers(&spans, &all_symbol_spans);
        if near_inside_symbol
            || covers(&spans, &clustered_symbol_spans)
            || covers(&spans, &kept_block_spans)
        {
            continue;
        }
        kept_block_spans.extend(spans);
        kept.push(block);
    }
    sort_clusters(&mut kept, units);
    kept
}

/// Source languages the duplication family parses and tokenizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CodeLanguage {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    C,
    Cpp,
    Java,
    CSharp,
    /// HTML and Jinja templates, extracted locally as element/region units (not tree-sitter).
    Html,
    /// CSS stylesheets, extracted locally as balanced-brace rule blocks (not tree-sitter).
    Css,
    /// Svelte components: HTML element markup plus `<script>`/`<style>` content units.
    Svelte,
    /// SQL scripts: top-level `;`-separated statements.
    Sql,
}

impl CodeLanguage {
    fn from_path(path: &str) -> Option<Self> {
        // HTML/Jinja templates and CSS stylesheets are handled by the local extractor below
        // rather than `symbols::language_name` (which reports CSS for scss/sass/less too;
        // only `.css` is accepted here).
        let extension = path
            .rsplit_once('.')
            .map(|(_, extension)| extension.to_ascii_lowercase());
        if let Some(extension) = extension.as_deref() {
            match extension {
                "html" | "htm" | "jinja" | "jinja2" | "j2" => return Some(Self::Html),
                "css" => return Some(Self::Css),
                "svelte" => return Some(Self::Svelte),
                "sql" => return Some(Self::Sql),
                _ => {}
            }
        }
        let name = symbols::language_name(path);
        match name.as_str() {
            "Rust" => Some(Self::Rust),
            "Python" => Some(Self::Python),
            "JavaScript" => Some(Self::JavaScript),
            "TypeScript" => Some(Self::TypeScript),
            "TSX" => Some(Self::Tsx),
            "Go" => Some(Self::Go),
            "C" => Some(Self::C),
            "C++" => Some(Self::Cpp),
            "Java" => Some(Self::Java),
            "C#" => Some(Self::CSharp),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Python => "Python",
            Self::JavaScript => "JavaScript",
            Self::TypeScript => "TypeScript",
            Self::Tsx => "TSX",
            Self::Go => "Go",
            Self::C => "C",
            Self::Cpp => "C++",
            Self::Java => "Java",
            Self::CSharp => "C#",
            Self::Html => "HTML",
            Self::Css => "CSS",
            Self::Svelte => "Svelte",
            Self::Sql => "SQL",
        }
    }

    /// Whether this language is extracted by the local extractor instead of tree-sitter.
    fn is_local_extracted(self) -> bool {
        matches!(self, Self::Html | Self::Css | Self::Svelte | Self::Sql)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DuplicationKind {
    Exact,
    Normalized,
    Near,
}

impl DuplicationKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Normalized => "normalized",
            Self::Near => "near",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Exact => 0,
            Self::Normalized => 1,
            Self::Near => 2,
        }
    }

    fn similarity_metric(self) -> &'static str {
        match self {
            Self::Exact => "content_identity",
            Self::Normalized => "token_sequence_identity",
            Self::Near => near_metric_id(),
        }
    }
}

/// Stable cluster fingerprint over kind, language, granularity and sorted member identities
/// `(path, symbol + normalised content fingerprint)` — never line numbers, so a cluster keeps
/// the same id across line moves.
fn cluster_fingerprint(
    kind: DuplicationKind,
    language: CodeLanguage,
    units: &[Unit],
    members: &[usize],
) -> String {
    let scope = units
        .get(members.first().copied().unwrap_or(0))
        .map_or("symbol", |unit| unit.scope.name());
    let mut identities: Vec<(&str, String)> = members
        .iter()
        .map(|&index| {
            let unit = &units[index];
            let symbol = unit.symbol.as_deref().unwrap_or("");
            let normalized = unit.normalized_hash;
            (unit.path.as_str(), format!("{symbol}:{normalized:016x}"))
        })
        .collect();
    identities.sort();
    identities.dedup();
    let mut canonical = format!("{}|{}|{}", kind.as_str(), language.name(), scope);
    for (path, fingerprint) in identities {
        canonical.push('|');
        canonical.push_str(path);
        canonical.push(':');
        canonical.push_str(&fingerprint);
    }
    let hash = crate::workspace::sha256_hex(canonical.as_bytes());
    hash.chars().take(16).collect()
}

/// Unit granularity; clusters only group units of the same scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UnitScope {
    Symbol,
    File,
    Block,
}

impl UnitScope {
    fn name(self) -> &'static str {
        match self {
            Self::Symbol => "symbol",
            Self::File => "file",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone)]
struct Seed {
    start_line: u32,
    end_line: u32,
    symbol: Option<String>,
    scope: UnitScope,
    /// Tokenizer language override for a seed extracted from an embedded language
    /// (for example a `<script>` block inside a `.svelte` component). `None` uses the
    /// plan's file language.
    token_language: Option<CodeLanguage>,
}

struct Unit {
    scope: UnitScope,
    path: String,
    start_line: u32,
    end_line: u32,
    symbol: Option<String>,
    language: CodeLanguage,
    lines: u32,
    tokens: u32,
    exact_hash: u64,
    normalized_hash: u64,
    shingles: Vec<u64>,
    index_keys: Vec<u64>,
    minhash: Vec<u64>,
    shingles_truncated: u64,
    /// Stable unit id independent of line moves (exhaustive mode; empty for bounded units).
    stable_id: String,
}

#[derive(Debug)]
struct Cluster {
    kind: DuplicationKind,
    scope: UnitScope,
    language: CodeLanguage,
    tokens: u32,
    lines: u32,
    similarity: u16,
    min_pairwise_similarity_bp: u16,
    members: Vec<usize>,
}

/// Longest symbol text recorded for locally extracted HTML/CSS units.
const MAX_LOCAL_SYMBOL_CHARS: usize = 80;

/// HTML elements that never take a closing tag.
const HTML_VOID_ELEMENTS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Seeds extracted by the local (non-tree-sitter) HTML/Jinja, CSS, Svelte and SQL extractor.
#[derive(Debug, Default)]
struct LocalExtraction {
    symbol_seeds: Vec<Seed>,
    block_seeds: Vec<Seed>,
    symbol_truncated: bool,
    block_truncated: bool,
}

/// Newline byte offsets for O(log n) line lookups while scanning raw text.
struct LineIndex {
    newlines: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        Self {
            newlines: text
                .bytes()
                .enumerate()
                .filter_map(|(offset, byte)| (byte == b'\n').then_some(offset))
                .collect(),
        }
    }

    /// 1-based line number of a byte offset.
    fn line_at(&self, offset: usize) -> u32 {
        let line = self.newlines.partition_point(|&newline| newline < offset) + 1;
        u32::try_from(line).unwrap_or(u32::MAX)
    }
}

/// Trimmed byte range of `text[start..end]`, or `None` when it is all whitespace.
fn trimmed_byte_range(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let end = end.min(text.len());
    if start >= end {
        return None;
    }
    let slice = &text[start..end];
    let trimmed = slice.trim();
    if trimmed.is_empty() {
        return None;
    }
    let leading = slice.len() - slice.trim_start().len();
    let trailing = slice.len() - slice.trim_end().len();
    Some((start + leading, end - trailing))
}

/// 1-based inclusive line range of the trimmed content `text[start..end]`.
fn line_range_for(text: &str, start: usize, end: usize, lines: &LineIndex) -> Option<(u32, u32)> {
    let (start_byte, end_byte) = trimmed_byte_range(text, start, end)?;
    let last_byte = end_byte.saturating_sub(1);
    Some((lines.line_at(start_byte), lines.line_at(last_byte)))
}

/// Collapse whitespace and truncate a unit symbol (CSS selector, tag or macro name).
fn truncate_symbol_text(raw: &str, max_chars: usize) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        collapsed.chars().take(max_chars).collect()
    }
}

fn find_bytes(bytes: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return (start <= bytes.len()).then_some(start);
    }
    if start > bytes.len() {
        return None;
    }
    bytes[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| start + position)
}

fn skip_css_comment_bytes(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 2;
    while index + 1 < bytes.len() {
        if bytes[index] == b'*' && bytes[index + 1] == b'/' {
            return index + 2;
        }
        index += 1;
    }
    bytes.len()
}

fn skip_quoted_bytes(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = index.saturating_add(2);
            continue;
        }
        if bytes[index] == quote {
            return index + 1;
        }
        index += 1;
    }
    bytes.len()
}

/// Skip a balanced `{ ... }` region in HTML/Jinja/Svelte markup, returning the byte after the
/// matching `}` or `None` when the region is unbalanced. Quotes inside the region are skipped so
/// braces in JS string literals (double, single, backtick; with backslash escapes) do not close it
/// early and nested braces are tracked.
fn skip_brace_bytes(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start + 1;
    let mut depth = 1usize;
    while index < bytes.len() {
        match bytes[index] {
            b'"' | b'\'' | b'`' => {
                index = skip_quoted_bytes(bytes, index, bytes[index]);
            }
            b'{' => {
                depth += 1;
                index += 1;
            }
            b'}' => {
                depth -= 1;
                index += 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => index += 1,
        }
    }
    None
}

/// Skip a quoted attribute value starting at `start` (the opening quote). Balanced `{...}` mustache
/// regions are skipped with JS-string awareness before looking for the closing delimiter, so a
/// delimiter quote inside an expression (e.g. `class="x {a ? "b" : "c"}"`) cannot end the value
/// early. Returns the index after the closing quote (or `bytes.len()`). Svelte-only: HTML/Jinja
/// keeps the plain `skip_quoted_bytes` scan, because a lone `{` in an HTML attribute is ordinary
/// text and pairing its quotes across the real delimiter would swallow the tag. Known limitation:
/// regex literals inside an expression (`{a ? /"/.test(b) : "d"}`) are not lexed.
fn skip_quoted_mustache_bytes(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => match skip_brace_bytes(bytes, index) {
                Some(end) => index = end,
                None => index += 1,
            },
            byte if byte == quote => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

/// Skip an unquoted attribute value starting at `start`, stopping at whitespace or `>`. Balanced
/// `{...}` mustaches are skipped whole (including JS strings with spaces) so the caller can see
/// them via `svelte_has_mustache`. Always advances at least one byte when called on a valid value
/// start.
fn skip_unquoted_mustache_bytes(bytes: &[u8], start: usize) -> usize {
    let mut index = start;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => match skip_brace_bytes(bytes, index) {
                Some(end) => index = end,
                None => index += 1,
            },
            byte if byte.is_ascii_whitespace() || byte == b'>' => break,
            _ => index += 1,
        }
    }
    index
}

fn skip_sql_line_comment_bytes(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 2;
    while index < bytes.len() && bytes[index] != b'\n' {
        index += 1;
    }
    if index < bytes.len() {
        index + 1
    } else {
        index
    }
}

fn skip_sql_block_comment_bytes(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 2;
    let mut depth = 1usize;
    while index + 1 < bytes.len() {
        if bytes[index] == b'/' && bytes[index + 1] == b'*' {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'*' && bytes[index + 1] == b'/' {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return index;
            }
        } else {
            index += 1;
        }
    }
    bytes.len()
}

/// What the SQL scanner needs from a byte or char slice.
trait SqlChar: Copy + PartialEq {
    fn is_dollar(self) -> bool;
    fn is_tag_start(self) -> bool;
    fn is_tag_continue(self) -> bool;
}

impl SqlChar for u8 {
    fn is_dollar(self) -> bool {
        self == b'$'
    }

    fn is_tag_start(self) -> bool {
        self.is_ascii_alphabetic() || self == b'_'
    }

    fn is_tag_continue(self) -> bool {
        self.is_ascii_alphanumeric() || self == b'_'
    }
}

impl SqlChar for char {
    fn is_dollar(self) -> bool {
        self == '$'
    }

    fn is_tag_start(self) -> bool {
        self.is_alphabetic() || self == '_'
    }

    fn is_tag_continue(self) -> bool {
        self.is_alphanumeric() || self == '_'
    }
}

/// Skip a SQL quoted span (`'...'` string, `"..."` identifier or `` `...` `` identifier),
/// honouring doubled-quote escapes (`''`, `""`).
fn skip_sql_quoted<T: Copy + PartialEq>(slice: &[T], start: usize, quote: T) -> usize {
    let mut index = start + 1;
    while index < slice.len() {
        if slice[index] == quote {
            if slice.get(index + 1) == Some(&quote) {
                index += 2;
                continue;
            }
            return index + 1;
        }
        index += 1;
    }
    slice.len()
}

/// Length of a Postgres dollar-quote delimiter (`$$` or `$tag$`) starting at `start`, if any.
fn sql_dollar_quote_delimiter_len<T: SqlChar>(slice: &[T], start: usize) -> Option<usize> {
    if !slice.get(start).is_some_and(|c| c.is_dollar()) {
        return None;
    }
    match slice.get(start + 1) {
        Some(&c) if c.is_dollar() => return Some(2),
        Some(&c) if c.is_tag_start() => {}
        _ => return None,
    }
    let mut index = start + 2;
    while index < slice.len() && slice[index].is_tag_continue() {
        index += 1;
    }
    if slice.get(index).is_some_and(|c| c.is_dollar()) {
        Some(index + 1 - start)
    } else {
        None
    }
}

/// Skip a Postgres dollar-quoted body (`$$...$$`, `$tag$...$tag$`) starting at `start`.
fn skip_sql_dollar_quoted<T: Copy + PartialEq>(
    slice: &[T],
    start: usize,
    delim_len: usize,
) -> usize {
    let mut index = start + delim_len;
    while index + delim_len <= slice.len() {
        if slice[index..index + delim_len] == slice[start..start + delim_len] {
            return index + delim_len;
        }
        index += 1;
    }
    slice.len()
}

/// The first code line of a SQL statement: leading whitespace and comments are skipped so a
/// header comment never becomes the statement's symbol label.
fn sql_statement_label(text: &str, start: usize, end: usize) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = start;
    while index < end {
        match bytes[index] {
            b if b.is_ascii_whitespace() => index += 1,
            b'-' if bytes.get(index + 1) == Some(&b'-') => {
                index = skip_sql_line_comment_bytes(bytes, index).min(end);
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index = skip_sql_block_comment_bytes(bytes, index).min(end);
            }
            _ => break,
        }
    }
    if index >= end {
        return None;
    }
    let first_line = text[index..end].lines().next().unwrap_or("").trim_end();
    Some(truncate_symbol_text(first_line, MAX_LOCAL_SYMBOL_CHARS))
}

fn push_sql_statement(
    text: &str,
    start: usize,
    end: usize,
    lines: &LineIndex,
    out: &mut LocalExtraction,
) {
    let Some((start_line, end_line)) = line_range_for(text, start, end, lines) else {
        return;
    };
    let symbol = sql_statement_label(text, start, end);
    out.symbol_seeds.push(Seed {
        start_line,
        end_line,
        symbol: symbol.clone(),
        scope: UnitScope::Symbol,
        token_language: None,
    });
    out.block_seeds.push(Seed {
        start_line,
        end_line,
        symbol,
        scope: UnitScope::Block,
        token_language: None,
    });
}

/// SQL statements split on top-level `;` outside strings, quoted identifiers, comments and
/// parentheses. Each statement is emitted as a symbol unit and a block unit.
fn extract_sql_seeds(text: &str, out: &mut LocalExtraction) {
    let bytes = text.as_bytes();
    let lines = LineIndex::new(text);
    let mut statement_start = 0usize;
    let mut index = 0usize;
    let mut depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'-' if bytes.get(index + 1) == Some(&b'-') => {
                index = skip_sql_line_comment_bytes(bytes, index);
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index = skip_sql_block_comment_bytes(bytes, index);
            }
            b'\'' | b'"' | b'`' => {
                index = skip_sql_quoted(bytes, index, bytes[index]);
            }
            b'$' => {
                if let Some(delim_len) = sql_dollar_quote_delimiter_len(bytes, index) {
                    index = skip_sql_dollar_quoted(bytes, index, delim_len);
                } else {
                    index += 1;
                }
            }
            b'(' => {
                depth = depth.saturating_add(1);
                index += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            b';' if depth == 0 => {
                push_sql_statement(text, statement_start, index, &lines, out);
                statement_start = index + 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
    push_sql_statement(text, statement_start, bytes.len(), &lines, out);
}

/// Extract symbol and block seeds for HTML/Jinja, CSS, Svelte or SQL. The tree-sitter
/// languages return empty seeds; callers only use this for [`CodeLanguage::is_local_extracted`]
/// languages.
fn local_seed_extraction(
    text: &str,
    language: CodeLanguage,
    symbol_limit: usize,
    block_limit: usize,
) -> LocalExtraction {
    let mut extraction = LocalExtraction::default();
    match language {
        CodeLanguage::Css => extract_css_seeds(text, &mut extraction),
        CodeLanguage::Html => extract_html_seeds(text, &mut extraction),
        CodeLanguage::Svelte => extract_svelte_seeds(text, &mut extraction),
        CodeLanguage::Sql => extract_sql_seeds(text, &mut extraction),
        _ => return extraction,
    }
    finish_local_extraction(extraction, symbol_limit, block_limit)
}

fn finish_local_extraction(
    mut extraction: LocalExtraction,
    symbol_limit: usize,
    block_limit: usize,
) -> LocalExtraction {
    sort_and_dedup_local_seeds(&mut extraction.symbol_seeds);
    sort_and_dedup_local_seeds(&mut extraction.block_seeds);
    if symbol_limit == 0 {
        extraction.symbol_seeds.clear();
    } else if extraction.symbol_seeds.len() > symbol_limit {
        extraction.symbol_seeds.truncate(symbol_limit);
        extraction.symbol_truncated = true;
    }
    if block_limit == 0 {
        extraction.block_seeds.clear();
    } else if extraction.block_seeds.len() > block_limit {
        extraction.block_seeds.truncate(block_limit);
        extraction.block_truncated = true;
    }
    extraction
}

fn sort_and_dedup_local_seeds(seeds: &mut Vec<Seed>) {
    seeds.sort_by(|left, right| {
        left.start_line
            .cmp(&right.start_line)
            .then_with(|| left.end_line.cmp(&right.end_line))
            .then_with(|| left.symbol.cmp(&right.symbol))
    });
    seeds.dedup_by(|left, right| {
        left.start_line == right.start_line
            && left.end_line == right.end_line
            && left.symbol == right.symbol
    });
}

struct CssOpenBlock {
    start_line: u32,
    body_start: usize,
    symbol: String,
}

/// CSS units: balanced-brace rule blocks, plus each block's declaration body as a block seed.
/// Selectors are the trimmed text from the previous `{`/`}`/`;` boundary to the `{`, truncated.
fn extract_css_seeds(text: &str, out: &mut LocalExtraction) {
    let bytes = text.as_bytes();
    let lines = LineIndex::new(text);
    let mut stack: Vec<CssOpenBlock> = Vec::new();
    let mut boundary = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index = skip_css_comment_bytes(bytes, index);
            }
            b'"' | b'\'' => {
                index = skip_quoted_bytes(bytes, index, bytes[index]);
            }
            b'{' => {
                if let Some((selector_start, selector_end)) =
                    trimmed_byte_range(text, boundary, index)
                {
                    let symbol = truncate_symbol_text(
                        &text[selector_start..selector_end],
                        MAX_LOCAL_SYMBOL_CHARS,
                    );
                    stack.push(CssOpenBlock {
                        start_line: lines.line_at(selector_start),
                        body_start: index + 1,
                        symbol,
                    });
                }
                boundary = index + 1;
                index += 1;
            }
            b'}' => {
                if let Some(block) = stack.pop() {
                    let end_line = lines.line_at(index.min(bytes.len().saturating_sub(1)));
                    out.symbol_seeds.push(Seed {
                        start_line: block.start_line,
                        end_line,
                        symbol: Some(block.symbol.clone()),
                        scope: UnitScope::Symbol,
                        token_language: None,
                    });
                    if let Some((start_line, end_line)) =
                        line_range_for(text, block.body_start, index, &lines)
                    {
                        out.block_seeds.push(Seed {
                            start_line,
                            end_line,
                            symbol: Some(block.symbol),
                            scope: UnitScope::Block,
                            token_language: None,
                        });
                    }
                }
                boundary = index + 1;
                index += 1;
            }
            b';' => {
                boundary = index + 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JinjaRegionKind {
    Macro,
    Block,
}

struct JinjaRegion {
    kind: JinjaRegionKind,
    name: String,
    start: usize,
    body_start: usize,
}

struct OpenElement {
    tag: String,
    start_line: u32,
    start_byte: usize,
    open_end: usize,
    marker: bool,
}

/// Maximum line span of one emitted HTML element unit; larger elements are page wrappers, not
/// reusable components, and carrying their complete shingle sets in exhaustive mode blows the
/// Pod's memory budget.
const MAX_HTML_UNIT_LINES: u32 = 120;
/// Maximum HTML element units emitted per file (non-overlapping, leaf-most marked elements).
const MAX_HTML_UNITS_PER_FILE: usize = 512;
/// Tags whose elements are component candidates even without an `id`/`class` attribute.
const HTML_COMPONENT_TAGS: &[&str] = &[
    "form", "table", "section", "nav", "header", "footer", "main", "article", "aside", "dialog",
    "template", "ul", "ol", "dl",
];
/// Wrapper tags that are never emitted as units themselves.
const HTML_WRAPPER_TAGS: &[&str] = &["html", "head", "body"];
/// Svelte directives (bindings, events, class/style directives, actions, transitions).
const SVELTE_DIRECTIVE_PREFIXES: &[&str] = &[
    "on:",
    "bind:",
    "class:",
    "style:",
    "use:",
    "transition:",
    "in:",
    "out:",
    "animate:",
];

/// Whether a Svelte element is genuinely dynamic: its start tag carries a directive, an event
/// handler, a shorthand `{...}` attribute or any `{...}` expression inside an attribute value
/// (including quoted attributes like `class="pill {scope}"`), or its content holds any Svelte
/// mustache expression `{...}` (simple text interpolation included), a block/control construct
/// (`{#if}`, `{:else}`, `{@render}`, ...) or a nested child element. Static bare markup with no
/// expressions or directives is not dynamic.
fn svelte_element_is_dynamic(open_tag: &str, content: &str) -> bool {
    svelte_open_tag_is_dynamic(open_tag) || svelte_content_is_dynamic(content)
}

/// Whether a balanced `{...}` mustache expression begins at `bytes[start]`. Svelte templates have
/// no backslash escape for `{`, so a preceding backslash is ordinary text. Unbalanced fragments
/// such as `{a{b}` are rejected.
fn svelte_mustache_at(bytes: &[u8], start: usize) -> bool {
    if bytes.get(start) != Some(&b'{') {
        return false;
    }
    matches!(skip_brace_bytes(bytes, start), Some(end) if end > start + 1)
}

/// Whether a slice contains any Svelte mustache expression `{...}`. An unbalanced `{` does not
/// consume the rest of the slice, so a stray brace cannot hide a later real expression.
fn svelte_has_mustache(bytes: &[u8]) -> bool {
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'{' && skip_brace_bytes(bytes, index).is_some() {
            return true;
        }
        index += 1;
    }
    false
}

fn svelte_open_tag_is_dynamic(open_tag: &str) -> bool {
    let bytes = open_tag.as_bytes();
    let mut index = 1usize;
    while index < bytes.len() && !bytes[index].is_ascii_whitespace() && bytes[index] != b'>' {
        index += 1;
    }
    while index < bytes.len() {
        let loop_start = index;
        while index < bytes.len() && (bytes[index].is_ascii_whitespace() || bytes[index] == b'/') {
            index += 1;
        }
        if bytes.get(index).is_none_or(|byte| *byte == b'>') {
            break;
        }
        if bytes[index] == b'{' {
            return true;
        }
        if matches!(bytes[index], b'"' | b'\'' | b'=') {
            // Stray delimiter where an attribute name was expected; never spin on it.
            index += 1;
            continue;
        }
        let name_start = index;
        while index < bytes.len()
            && !bytes[index].is_ascii_whitespace()
            && !matches!(bytes[index], b'=' | b'>' | b'/' | b'"' | b'\'' | b'{')
        {
            index += 1;
        }
        let name = open_tag[name_start..index].to_ascii_lowercase();
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let mut dynamic_value = false;
        if bytes.get(index) == Some(&b'=') {
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            match bytes.get(index).copied() {
                Some(b'{') => {
                    dynamic_value = true;
                    index = skip_brace_bytes(bytes, index).unwrap_or(index + 1);
                }
                Some(quote @ (b'"' | b'\'')) => {
                    let value_start = index + 1;
                    let end = skip_quoted_mustache_bytes(bytes, index, quote);
                    let value_end = end.saturating_sub(1).max(value_start);
                    dynamic_value = svelte_has_mustache(&bytes[value_start..value_end]);
                    index = end;
                }
                Some(_) => {
                    let value_start = index;
                    let end = skip_unquoted_mustache_bytes(bytes, index);
                    dynamic_value = svelte_has_mustache(&bytes[value_start..end]);
                    index = end;
                }
                None => {}
            }
            if dynamic_value {
                return true;
            }
        }
        if SVELTE_DIRECTIVE_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            return true;
        }
        if index == loop_start {
            index += 1;
        }
    }
    false
}

fn svelte_content_is_dynamic(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => {
                if svelte_mustache_at(bytes, index)
                    || matches!(
                        bytes.get(index + 1).copied(),
                        Some(b'#' | b':' | b'/' | b'@')
                    )
                {
                    return true;
                }
                // Unbalanced `{`: advance one byte so a later real `{expr}` is still found.
                index = skip_brace_bytes(bytes, index).unwrap_or(index + 1);
            }
            b'<' => {
                if bytes.get(index + 1).is_some_and(u8::is_ascii_alphabetic) {
                    return true;
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    false
}

fn html_marked_attributes(tag: &[u8]) -> bool {
    let text = String::from_utf8_lossy(tag).to_ascii_lowercase();
    text.contains("class=")
        || text.contains("class =")
        || text.contains("id=")
        || text.contains("id =")
        || text.contains("name=")
        || text.contains("name =")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HtmlDialect {
    HtmlJinja,
    Svelte,
}

fn extract_html_seeds(text: &str, out: &mut LocalExtraction) {
    let lines = LineIndex::new(text);
    extract_jinja_regions(text, &lines, out);
    extract_html_elements(text, &lines, out, HtmlDialect::HtmlJinja);
}

/// Svelte components: `<script>` and `<style>` block contents are emitted as units tokenized
/// as TypeScript and CSS respectively, and the remaining markup is scanned by the HTML element
/// extractor with Svelte `{...}` expressions skipped (instead of Jinja tags). Single-line
/// elements whose markup is static (no dynamic attribute/directive/event, block construct or
/// nested child) are dropped so one-line tag noise is not an actionable unit.
fn extract_svelte_seeds(text: &str, out: &mut LocalExtraction) {
    let bytes = text.as_bytes();
    let lines = LineIndex::new(text);
    let mut masked = bytes.to_vec();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        if bytes[index..].starts_with(b"<!--") {
            index =
                find_bytes(bytes, index + 4, b"-->").map_or(bytes.len(), |position| position + 3);
            continue;
        }
        let Some((name, _)) = html_tag_name(bytes, index + 1) else {
            index += 1;
            continue;
        };
        if name != "script" && name != "style" {
            index = html_tag_end(bytes, index, HtmlDialect::Svelte)
                .map_or(index + 1, |(tag_end, _)| tag_end);
            continue;
        }
        let Some((tag_end, self_closing)) = html_tag_end(bytes, index, HtmlDialect::Svelte) else {
            index += 1;
            continue;
        };
        if self_closing {
            index = tag_end;
            continue;
        }
        let Some((close_start, close_end)) = find_raw_element_close(bytes, tag_end, &name) else {
            index = tag_end;
            continue;
        };
        let token_language = if name == "script" {
            CodeLanguage::TypeScript
        } else {
            CodeLanguage::Css
        };
        if let Some((start_line, end_line)) = line_range_for(text, tag_end, close_start, &lines) {
            let symbol = Some(name.clone());
            out.symbol_seeds.push(Seed {
                start_line,
                end_line,
                symbol: symbol.clone(),
                scope: UnitScope::Symbol,
                token_language: Some(token_language),
            });
            out.block_seeds.push(Seed {
                start_line,
                end_line,
                symbol,
                scope: UnitScope::Block,
                token_language: Some(token_language),
            });
        }
        for byte in &mut masked[index..close_end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        index = close_end;
    }
    let masked_text = String::from_utf8(masked).unwrap_or_else(|_| text.to_owned());
    extract_html_elements(&masked_text, &lines, out, HtmlDialect::Svelte);
}

fn jinja_keyword<'a>(inner: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = inner.strip_prefix(keyword)?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then_some(rest)
}

fn jinja_tag_name(rest: &str) -> String {
    let name: String = rest
        .trim_start()
        .chars()
        .take_while(|character| character.is_alphanumeric() || matches!(character, '_' | '-'))
        .collect();
    truncate_symbol_text(&name, MAX_LOCAL_SYMBOL_CHARS)
}

/// Jinja `{% macro name %}` and `{% block name %}` regions (symbol units) and their bodies
/// (block units).
fn extract_jinja_regions(text: &str, lines: &LineIndex, out: &mut LocalExtraction) {
    let bytes = text.as_bytes();
    let mut stack: Vec<JinjaRegion> = Vec::new();
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if bytes[index] == b'{' && bytes[index + 1] == b'#' {
            index =
                find_bytes(bytes, index + 2, b"#}").map_or(bytes.len(), |position| position + 2);
            continue;
        }
        if bytes[index] == b'{' && bytes[index + 1] == b'%' {
            let Some(close) = find_bytes(bytes, index + 2, b"%}") else {
                break;
            };
            let inner = text[index + 2..close].trim();
            let tag_end = close + 2;
            let closing_kind = if jinja_keyword(inner, "endmacro").is_some() {
                Some(JinjaRegionKind::Macro)
            } else if jinja_keyword(inner, "endblock").is_some() {
                Some(JinjaRegionKind::Block)
            } else {
                None
            };
            if let Some(kind) = closing_kind {
                if let Some(position) = stack.iter().rposition(|region| region.kind == kind) {
                    let region = stack.remove(position);
                    stack.truncate(position);
                    let start_line = lines.line_at(region.start);
                    let end_line = lines.line_at(tag_end.saturating_sub(1));
                    let too_large = end_line.saturating_sub(start_line) + 1 > MAX_HTML_UNIT_LINES
                        || tag_end.saturating_sub(region.start) > 16_384
                        || out.symbol_seeds.len() >= MAX_HTML_UNITS_PER_FILE * 2;
                    if too_large {
                        continue;
                    }
                    let symbol = if region.name.is_empty() {
                        None
                    } else {
                        Some(region.name.clone())
                    };
                    out.symbol_seeds.push(Seed {
                        start_line,
                        end_line,
                        symbol: symbol.clone(),
                        scope: UnitScope::Symbol,
                        token_language: None,
                    });
                    if let Some((start_line, end_line)) =
                        line_range_for(text, region.body_start, index, lines)
                    {
                        out.block_seeds.push(Seed {
                            start_line,
                            end_line,
                            symbol,
                            scope: UnitScope::Block,
                            token_language: None,
                        });
                    }
                }
            } else if let Some(rest) = jinja_keyword(inner, "macro") {
                stack.push(JinjaRegion {
                    kind: JinjaRegionKind::Macro,
                    name: jinja_tag_name(rest),
                    start: index,
                    body_start: tag_end,
                });
            } else if let Some(rest) = jinja_keyword(inner, "block") {
                stack.push(JinjaRegion {
                    kind: JinjaRegionKind::Block,
                    name: jinja_tag_name(rest),
                    start: index,
                    body_start: tag_end,
                });
            }
            index = tag_end;
            continue;
        }
        index += 1;
    }
}

fn skip_jinja_construct(bytes: &[u8], index: usize) -> usize {
    match bytes.get(index + 1).copied() {
        Some(b'%') => {
            find_bytes(bytes, index + 2, b"%}").map_or(bytes.len(), |position| position + 2)
        }
        Some(b'#') => {
            find_bytes(bytes, index + 2, b"#}").map_or(bytes.len(), |position| position + 2)
        }
        Some(b'{') => {
            find_bytes(bytes, index + 2, b"}}").map_or(bytes.len(), |position| position + 2)
        }
        _ => index + 1,
    }
}

fn html_tag_name(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let first = *bytes.get(start)?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let mut end = start + 1;
    while end < bytes.len() {
        let byte = bytes[end];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'_') {
            end += 1;
        } else {
            break;
        }
    }
    let name = String::from_utf8_lossy(&bytes[start..end]).to_ascii_lowercase();
    Some((name, end))
}

/// End of an HTML tag (`>` outside quotes): returns the byte after `>` and whether it was a
/// self-closing `/>` tag. Only Svelte uses mustache-aware quoted/unquoted scanning; HTML/Jinja
/// keeps the pre-existing byte scan so a lone `{` in a quoted attribute cannot pair quotes across
/// the tag delimiter and hide the element.
fn html_tag_end(bytes: &[u8], start: usize, dialect: HtmlDialect) -> Option<(usize, bool)> {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' | b'\'' => {
                index = match dialect {
                    HtmlDialect::Svelte => skip_quoted_mustache_bytes(bytes, index, bytes[index]),
                    HtmlDialect::HtmlJinja => skip_quoted_bytes(bytes, index, bytes[index]),
                };
            }
            b'{' => {
                index = match dialect {
                    HtmlDialect::Svelte => skip_brace_bytes(bytes, index).unwrap_or(index + 1),
                    HtmlDialect::HtmlJinja => skip_brace_bytes(bytes, index).unwrap_or(bytes.len()),
                };
            }
            b'>' => {
                let mut probe = index;
                while probe > start + 1 && bytes[probe - 1].is_ascii_whitespace() {
                    probe -= 1;
                }
                let self_closing = probe > start + 1 && bytes[probe - 1] == b'/';
                return Some((index + 1, self_closing));
            }
            _ => index += 1,
        }
    }
    None
}

fn find_raw_element_close(bytes: &[u8], start: usize, tag: &str) -> Option<(usize, usize)> {
    let needle = tag.as_bytes();
    let mut index = start;
    while index + 2 + needle.len() <= bytes.len() {
        if bytes[index] == b'<'
            && bytes[index + 1] == b'/'
            && bytes[index + 2..index + 2 + needle.len()].eq_ignore_ascii_case(needle)
        {
            let after = index + 2 + needle.len();
            if bytes
                .get(after)
                .is_none_or(|byte| byte.is_ascii_whitespace() || *byte == b'>')
            {
                let close_end =
                    find_bytes(bytes, after, b">").map_or(bytes.len(), |position| position + 1);
                return Some((index, close_end));
            }
        }
        index += 1;
    }
    None
}

/// Matched HTML element subtrees (symbol units) and their children content (block units).
/// The tag-stack scanner ignores comments, void/self-closing elements, Jinja tags and the raw
/// text of `script`/`style`/`textarea`.
#[allow(clippy::too_many_lines)] // reason: one linear tag-stack scanner over HTML text.
fn extract_html_elements(
    text: &str,
    lines: &LineIndex,
    out: &mut LocalExtraction,
    dialect: HtmlDialect,
) {
    let bytes = text.as_bytes();
    let mut stack: Vec<OpenElement> = Vec::new();
    let mut candidates: Vec<HtmlElementSeed> = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'{' {
            match dialect {
                HtmlDialect::HtmlJinja
                    if matches!(bytes.get(index + 1).copied(), Some(b'%' | b'{' | b'#')) =>
                {
                    index = skip_jinja_construct(bytes, index);
                    continue;
                }
                HtmlDialect::Svelte => {
                    index = skip_brace_bytes(bytes, index).unwrap_or(index + 1);
                    continue;
                }
                HtmlDialect::HtmlJinja => {}
            }
        }
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        if bytes[index..].starts_with(b"<!--") {
            index =
                find_bytes(bytes, index + 4, b"-->").map_or(bytes.len(), |position| position + 3);
            continue;
        }
        if matches!(bytes.get(index + 1).copied(), Some(b'!' | b'?')) {
            index = find_bytes(bytes, index + 2, b">").map_or(bytes.len(), |position| position + 1);
            continue;
        }
        if bytes.get(index + 1) == Some(&b'/') {
            let Some((name, _)) = html_tag_name(bytes, index + 2) else {
                index += 1;
                continue;
            };
            let Some((tag_end, _)) = html_tag_end(bytes, index, dialect) else {
                break;
            };
            let mut matched = None;
            while let Some(open) = stack.pop() {
                if open.tag == name {
                    matched = Some(open);
                    break;
                }
            }
            if let Some(open) = matched
                && let Some(candidate) = html_candidate(
                    text,
                    lines,
                    &open.tag,
                    open.marker,
                    open.start_line,
                    open.start_byte,
                    tag_end,
                    line_range_for(text, open.open_end, index, lines),
                    dialect,
                    open.open_end,
                    index,
                )
            {
                candidates.push(candidate);
            }
            index = tag_end;
            continue;
        }
        let Some((name, _)) = html_tag_name(bytes, index + 1) else {
            index += 1;
            continue;
        };
        let Some((tag_end, self_closing)) = html_tag_end(bytes, index, dialect) else {
            index += 1;
            continue;
        };
        if self_closing || HTML_VOID_ELEMENTS.contains(&name.as_str()) {
            index = tag_end;
            continue;
        }
        if matches!(name.as_str(), "script" | "style" | "textarea") {
            if let Some((close_start, close_end)) = find_raw_element_close(bytes, tag_end, &name) {
                if let Some(candidate) = html_candidate(
                    text,
                    lines,
                    &name,
                    true,
                    lines.line_at(index),
                    index,
                    close_end,
                    line_range_for(text, tag_end, close_start, lines),
                    dialect,
                    tag_end,
                    close_start,
                ) {
                    candidates.push(candidate);
                }
                index = close_end;
                continue;
            }
            index = tag_end;
            continue;
        }
        let marker = html_marked_attributes(&bytes[index..tag_end]);
        stack.push(OpenElement {
            tag: name,
            start_line: lines.line_at(index),
            start_byte: index,
            open_end: tag_end,
            marker,
        });
        index = tag_end;
    }
    // Prefer leaf-most marked components; then structural elements that do not overlap them.
    // This bounds nested duplication units and keeps exhaustive shingle sets inside memory.
    candidates.sort_by(|left, right| {
        right
            .marker
            .cmp(&left.marker)
            .then_with(|| left.span_lines().cmp(&right.span_lines()))
            .then_with(|| left.start_byte.cmp(&right.start_byte))
            .then_with(|| left.tag.cmp(&right.tag))
    });
    let mut selected: Vec<&HtmlElementSeed> = Vec::new();
    for candidate in &candidates {
        if selected.len() >= MAX_HTML_UNITS_PER_FILE {
            break;
        }
        let overlaps = selected.iter().any(|kept| {
            candidate.start_byte <= kept.end_byte && kept.start_byte <= candidate.end_byte
        });
        if overlaps {
            continue;
        }
        selected.push(candidate);
    }
    selected.sort_by_key(|candidate| candidate.start_byte);
    for candidate in selected {
        let symbol = Some(truncate_symbol_text(&candidate.tag, MAX_LOCAL_SYMBOL_CHARS));
        out.symbol_seeds.push(Seed {
            start_line: candidate.start_line,
            end_line: candidate.end_line,
            symbol: symbol.clone(),
            scope: UnitScope::Symbol,
            token_language: None,
        });
        if let Some((start_line, end_line)) = candidate.body {
            out.block_seeds.push(Seed {
                start_line,
                end_line,
                symbol,
                scope: UnitScope::Block,
                token_language: None,
            });
        }
    }
}

struct HtmlElementSeed {
    tag: String,
    marker: bool,
    start_line: u32,
    end_line: u32,
    start_byte: usize,
    end_byte: usize,
    body: Option<(u32, u32)>,
}

impl HtmlElementSeed {
    fn span_lines(&self) -> u32 {
        self.end_line.saturating_sub(self.start_line) + 1
    }
}

#[allow(clippy::too_many_arguments)] // reason: one candidate record built from scanner state.
fn html_candidate(
    text: &str,
    lines: &LineIndex,
    tag: &str,
    marker: bool,
    start_line: u32,
    start_byte: usize,
    end_byte: usize,
    body: Option<(u32, u32)>,
    dialect: HtmlDialect,
    content_start: usize,
    content_end: usize,
) -> Option<HtmlElementSeed> {
    let end_line = lines.line_at(end_byte.saturating_sub(1));
    let span_lines = end_line.saturating_sub(start_line) + 1;
    let structural = HTML_COMPONENT_TAGS.contains(&tag);
    if HTML_WRAPPER_TAGS.contains(&tag)
        || !(marker || structural)
        || span_lines > MAX_HTML_UNIT_LINES
        || end_byte.saturating_sub(start_byte) > 16_384
    {
        return None;
    }
    if dialect == HtmlDialect::Svelte
        && span_lines == 1
        && !svelte_element_is_dynamic(
            &text[start_byte..content_start],
            &text[content_start..content_end],
        )
    {
        return None;
    }
    let body = body.and_then(|(body_start, body_end)| {
        let body_lines = body_end.saturating_sub(body_start) + 1;
        (body_lines <= MAX_HTML_UNIT_LINES).then_some((body_start, body_end))
    });
    Some(HtmlElementSeed {
        tag: tag.to_owned(),
        marker,
        start_line,
        end_line,
        start_byte,
        end_byte,
        body,
    })
}

fn file_seeds(outline: &symbols::Outline, metrics: &[symbols::FunctionMetric]) -> Vec<Seed> {
    let mut function_ranges: Vec<(u32, u32)> = Vec::new();
    let mut seeds: Vec<Seed> = Vec::new();
    for metric in metrics {
        if metric.start_line == 0 || metric.end_line < metric.start_line {
            continue;
        }
        function_ranges.push((metric.start_line, metric.end_line));
        let name = metric.name.trim();
        let symbol = if name.is_empty() || name == "<anonymous>" {
            None
        } else {
            Some(name.to_owned())
        };
        seeds.push(Seed {
            start_line: metric.start_line,
            end_line: metric.end_line,
            symbol,
            scope: UnitScope::Symbol,
            token_language: None,
        });
    }
    let mut containers: Vec<Seed> = Vec::new();
    for symbol in &outline.symbols {
        if !is_container_kind(&symbol.kind)
            || symbol.start_line == 0
            || symbol.end_line < symbol.start_line
        {
            continue;
        }
        let contains_function = function_ranges
            .iter()
            .any(|&(start, end)| start >= symbol.start_line && end <= symbol.end_line);
        if contains_function {
            continue;
        }
        containers.push(Seed {
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            symbol: Some(symbol.name.clone()),
            scope: UnitScope::Symbol,
            token_language: None,
        });
    }
    containers.sort_by(|left, right| {
        left.end_line
            .saturating_sub(left.start_line)
            .cmp(&right.end_line.saturating_sub(right.start_line))
            .then_with(|| left.start_line.cmp(&right.start_line))
            .then_with(|| left.end_line.cmp(&right.end_line))
            .then_with(|| left.symbol.cmp(&right.symbol))
    });
    let mut kept_containers: Vec<Seed> = Vec::new();
    for container in containers {
        let overlaps = kept_containers.iter().any(|other| {
            container.start_line <= other.end_line && other.start_line <= container.end_line
        });
        if !overlaps {
            kept_containers.push(container);
        }
    }
    seeds.extend(kept_containers);
    seeds.sort_by(|left, right| {
        left.start_line
            .cmp(&right.start_line)
            .then_with(|| left.end_line.cmp(&right.end_line))
            .then_with(|| left.symbol.cmp(&right.symbol))
    });
    seeds.dedup_by(|left, right| {
        left.start_line == right.start_line
            && left.end_line == right.end_line
            && left.symbol == right.symbol
    });
    seeds
}

fn is_container_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class" | "struct" | "enum" | "trait" | "interface" | "union"
    )
}

fn fallback_seed(lines: &[&str], scope: UnitScope) -> Option<Seed> {
    let mut first: Option<u32> = None;
    let mut last: u32 = 0;
    for (index, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        if first.is_none() {
            first = Some(line_number);
        }
        last = line_number;
    }
    let start_line = first?;
    Some(Seed {
        start_line,
        end_line: last,
        symbol: None,
        scope,
        token_language: None,
    })
}

fn slice_lines(lines: &[&str], start_line: u32, end_line: u32) -> String {
    let start = usize::try_from(start_line.saturating_sub(1)).unwrap_or(usize::MAX);
    let end = usize::try_from(end_line).unwrap_or(usize::MAX);
    let mut out = String::new();
    if start < lines.len() {
        let stop = end.min(lines.len());
        let mut first = true;
        for line in &lines[start..stop] {
            if !first {
                out.push('\n');
            }
            out.push_str(line);
            first = false;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)] // reason: one unit-construction call carries thresholds, reasons and counters.
fn build_unit(
    path: &str,
    lines: &[&str],
    language: CodeLanguage,
    seed: &Seed,
    options: &DetectOptions,
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
    counters: &mut EngineCounters,
    budgets: &mut ShingleBudgets,
) -> Option<Unit> {
    if seed.start_line == 0 || seed.end_line < seed.start_line {
        return None;
    }
    let lines_count = seed
        .end_line
        .saturating_sub(seed.start_line)
        .saturating_add(1);
    let unit_text = slice_lines(lines, seed.start_line, seed.end_line);
    let TokenizedUnit {
        normalized_hash,
        tokens,
        meaningful,
        shingles: raw_shingles,
        ordered_four,
    } = tokenize(&unit_text, seed.token_language.unwrap_or(language));
    // Both thresholds must hold: token count and line count are an explicit conjunction.
    // Block units use their own thresholds so a repo's symbol minLines does not hide short blocks.
    let (min_tokens, min_lines) = match seed.scope {
        UnitScope::Block => (options.block_min_tokens, options.block_min_lines),
        UnitScope::Symbol | UnitScope::File => (options.min_tokens, options.min_lines),
    };
    if !meaningful || tokens < min_tokens || lines_count < min_lines {
        return None;
    }
    let exact_hash = exact_content_hash(&unit_text);
    let mut shingles = raw_shingles;
    shingles.sort_unstable();
    shingles.dedup();
    let (retained, dropped) = budgets.retain(seed.scope, shingles.len());
    let mut shingles_truncated = 0u64;
    if dropped > 0 {
        shingles_truncated = u64::try_from(dropped).unwrap_or(u64::MAX);
        reasons.insert(DuplicationTruncationReason::ShingleCap);
        counters.shingles_dropped = counters.shingles_dropped.saturating_add(shingles_truncated);
        shingles.truncate(retained);
    }
    let ordered: Vec<u64> = ordered_four
        .into_iter()
        .filter(|hash| shingles.binary_search(hash).is_ok())
        .collect();
    let index_keys = winnow(&ordered);
    let minhash = compute_minhash(&shingles);
    Some(Unit {
        scope: seed.scope,
        path: path.to_owned(),
        start_line: seed.start_line,
        end_line: seed.end_line,
        symbol: seed.symbol.clone(),
        language,
        lines: lines_count,
        tokens,
        exact_hash,
        normalized_hash,
        shingles,
        index_keys,
        minhash,
        shingles_truncated,
        stable_id: String::new(),
    })
}

fn exact_content_hash(text: &str) -> u64 {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let mut first = 0usize;
    while first < lines.len() && lines[first].trim().is_empty() {
        first += 1;
    }
    let mut last = lines.len();
    while last > first && lines[last - 1].trim().is_empty() {
        last -= 1;
    }
    let slice = &lines[first..last];
    let mut indent = usize::MAX;
    for line in slice {
        if line.trim().is_empty() {
            continue;
        }
        let leading = line
            .chars()
            .take_while(|character| *character == ' ' || *character == '\t')
            .count();
        if leading < indent {
            indent = leading;
        }
    }
    if indent == usize::MAX {
        indent = 0;
    }
    let mut hash = FNV_OFFSET_BASIS;
    for line in slice {
        if line.trim().is_empty() {
            fnv_update(&mut hash, b"\n");
            continue;
        }
        for character in line.chars().skip(indent) {
            let mut buffer = [0u8; 4];
            let encoded = character.encode_utf8(&mut buffer);
            fnv_update(&mut hash, encoded.as_bytes());
        }
        fnv_update(&mut hash, b"\n");
    }
    hash
}

fn winnow(shingles: &[u64]) -> Vec<u64> {
    if shingles.is_empty() {
        return Vec::new();
    }
    let mut selected = Vec::new();
    if shingles.len() <= WINNOW_WINDOW {
        selected.extend_from_slice(shingles);
    } else {
        for window in shingles.windows(WINNOW_WINDOW) {
            let mut minimum = u64::MAX;
            for &value in window {
                minimum = minimum.min(value);
            }
            selected.push(minimum);
        }
    }
    selected.sort_unstable();
    selected.dedup();
    selected
}

fn fnv_update(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

struct TokenizedUnit {
    normalized_hash: u64,
    tokens: u32,
    meaningful: bool,
    /// Tagged ordered 4-gram and 8-gram shingle hashes (raw, in sequence order).
    shingles: Vec<u64>,
    /// Tagged ordered 4-gram hashes in sequence order (for winnowing index keys).
    ordered_four: Vec<u64>,
}

struct TokenSink {
    normalized_hash: u64,
    token_count: usize,
    /// `Some(limit)` stops shingles after `limit` tokens (`/5` behavior); `None` keeps the
    /// complete shingle set (exhaustive `/6`).
    shingle_limit: Option<usize>,
    window: VecDeque<u64>,
    shingles: Vec<u64>,
    ordered_four: Vec<u64>,
}

impl TokenSink {
    fn new(shingle_limit: Option<usize>) -> Self {
        Self {
            normalized_hash: FNV_OFFSET_BASIS,
            token_count: 0,
            shingle_limit,
            window: VecDeque::with_capacity(SEQUENCE_SHINGLE_TOKENS),
            shingles: Vec::new(),
            ordered_four: Vec::new(),
        }
    }

    fn push(&mut self, token: &str) {
        fnv_update(&mut self.normalized_hash, token.as_bytes());
        fnv_update(&mut self.normalized_hash, &[0]);
        self.token_count = self.token_count.saturating_add(1);
        if let Some(limit) = self.shingle_limit
            && self.token_count > limit
        {
            return;
        }
        let mut token_hash = FNV_OFFSET_BASIS;
        fnv_update(&mut token_hash, token.as_bytes());
        if self.window.len() == SEQUENCE_SHINGLE_TOKENS {
            let _ = self.window.pop_front();
        }
        self.window.push_back(token_hash);
        let window_len = self.window.len();
        if window_len >= SHINGLE_TOKENS {
            let four = window_hash(&self.window, window_len - SHINGLE_TOKENS, window_len);
            let four = mix64(four ^ SHINGLE_TAG_FOUR);
            self.ordered_four.push(four);
            self.shingles.push(four);
        }
        if window_len >= SEQUENCE_SHINGLE_TOKENS {
            let eight = window_hash(&self.window, 0, window_len);
            self.shingles.push(mix64(eight ^ SHINGLE_TAG_EIGHT));
        }
    }
}

fn window_hash(window: &VecDeque<u64>, start: usize, end: usize) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for hash_value in window.iter().skip(start).take(end.saturating_sub(start)) {
        fnv_update(&mut hash, &hash_value.to_le_bytes());
    }
    hash
}

/// `splitmix64` finalizer used to mix tagged shingles and `MinHash` rows.
fn mix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// `MinHash` signature over the retained shingle set (`MINHASH_FUNCTIONS` rows).
fn compute_minhash(shingles: &[u64]) -> Vec<u64> {
    let mut signature = vec![u64::MAX; MINHASH_FUNCTIONS];
    if shingles.is_empty() {
        return vec![0; MINHASH_FUNCTIONS];
    }
    for (row, slot) in signature.iter_mut().enumerate() {
        let seed = mix64(u64::try_from(row).unwrap_or(0) ^ MINHASH_SEED);
        let mut minimum = u64::MAX;
        for &shingle in shingles {
            let hashed = mix64(shingle ^ seed);
            if hashed < minimum {
                minimum = hashed;
            }
        }
        *slot = minimum;
    }
    signature
}

fn lsh_band_keys(minhash: &[u64]) -> [u64; LSH_BANDS] {
    let mut keys = [0u64; LSH_BANDS];
    if minhash.len() < MINHASH_FUNCTIONS {
        return keys;
    }
    for (band, slot) in keys.iter_mut().enumerate() {
        let mut hash = FNV_OFFSET_BASIS;
        let start = band.saturating_mul(LSH_ROWS);
        for row in 0..LSH_ROWS {
            if let Some(value) = minhash.get(start + row) {
                fnv_update(&mut hash, &value.to_le_bytes());
            }
        }
        let band_salt = u64::try_from(band).unwrap_or(0).wrapping_add(1);
        *slot = mix64(hash ^ band_salt);
    }
    keys
}

fn tokenize(text: &str, language: CodeLanguage) -> TokenizedUnit {
    tokenize_with_limit(text, language, Some(MAX_UNIT_TOKENS_FOR_SHINGLES))
}

/// Tokenize with the complete shingle set (no 8,000-token cutoff) for exhaustive discovery.
fn tokenize_complete(text: &str, language: CodeLanguage) -> TokenizedUnit {
    tokenize_with_limit(text, language, None)
}

/// Lexer mode while tokenizing a Svelte component: markup, or the inside of a `<script>`
/// (tokenized as JavaScript/TypeScript) or `<style>` (tokenized as CSS) block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SvelteLexMode {
    Markup,
    Script,
    Style,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SvelteBlockKind {
    Script,
    Style,
}

struct SvelteBlock {
    kind: SvelteBlockKind,
    content_start: usize,
    content_end: usize,
    after_close: usize,
}

fn chars_start_with_ci(chars: &[char], start: usize, needle: &str) -> bool {
    for (offset, byte) in needle.bytes().enumerate() {
        let Some(character) = chars.get(start + offset) else {
            return false;
        };
        if !character.is_ascii() || !character.eq_ignore_ascii_case(&char::from(byte)) {
            return false;
        }
    }
    true
}

/// The script/style block opened by the `<` at `start`, with its content and closing tag
/// offsets. Returns `None` when the `<` does not open an HTML `<script>` or `<style>` tag.
fn svelte_block_at(chars: &[char], start: usize) -> Option<SvelteBlock> {
    if chars.get(start) != Some(&'<') {
        return None;
    }
    let (kind, tag) = if chars_start_with_ci(chars, start, "<script") {
        (SvelteBlockKind::Script, "script")
    } else if chars_start_with_ci(chars, start, "<style") {
        (SvelteBlockKind::Style, "style")
    } else {
        return None;
    };
    let after = start + 1 + tag.len();
    match chars.get(after) {
        Some(character) if character.is_whitespace() || *character == '>' || *character == '/' => {}
        _ => return None,
    }
    let mut index = after;
    let mut quote: Option<char> = None;
    while index < chars.len() {
        let character = chars[index];
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
        } else if character == '"' || character == '\'' {
            quote = Some(character);
        } else if character == '>' {
            break;
        }
        index += 1;
    }
    if index >= chars.len() {
        return None;
    }
    let open_end = index + 1;
    let mut probe = index;
    while probe > after && chars[probe - 1].is_whitespace() {
        probe -= 1;
    }
    if probe > after && chars[probe - 1] == '/' {
        return Some(SvelteBlock {
            kind,
            content_start: open_end,
            content_end: open_end,
            after_close: open_end,
        });
    }
    let close_needle = format!("</{tag}");
    let mut close_index = open_end;
    while close_index + close_needle.len() <= chars.len() {
        if chars[close_index] == '<'
            && chars_start_with_ci(chars, close_index, close_needle.as_str())
        {
            let boundary = close_index + close_needle.len();
            if chars
                .get(boundary)
                .is_none_or(|character| character.is_whitespace() || *character == '>')
            {
                let mut end = boundary;
                while end < chars.len() && chars[end] != '>' {
                    end += 1;
                }
                let after_close = if end < chars.len() {
                    end + 1
                } else {
                    chars.len()
                };
                return Some(SvelteBlock {
                    kind,
                    content_start: open_end,
                    content_end: close_index,
                    after_close,
                });
            }
        }
        close_index += 1;
    }
    Some(SvelteBlock {
        kind,
        content_start: open_end,
        content_end: chars.len(),
        after_close: chars.len(),
    })
}

#[allow(clippy::too_many_lines)] // reason: one lexer dispatch over every supported language.
fn tokenize_with_limit(
    text: &str,
    language: CodeLanguage,
    shingle_limit: Option<usize>,
) -> TokenizedUnit {
    let chars: Vec<char> = text.chars().collect();
    let mut sink = TokenSink::new(shingle_limit);
    let mut meaningful = false;
    let mut word = String::new();
    let mut index = 0usize;
    let mut lex_language = language;
    let mut svelte_mode = SvelteLexMode::Markup;
    let mut svelte_content_end = chars.len();
    let mut svelte_after_close = chars.len();
    while index < chars.len() {
        if language == CodeLanguage::Svelte {
            match svelte_mode {
                SvelteLexMode::Markup => {
                    if chars.get(index) == Some(&'<')
                        && let Some(block) = svelte_block_at(&chars, index)
                    {
                        svelte_mode = match block.kind {
                            SvelteBlockKind::Script => SvelteLexMode::Script,
                            SvelteBlockKind::Style => SvelteLexMode::Style,
                        };
                        lex_language = match block.kind {
                            SvelteBlockKind::Script => CodeLanguage::TypeScript,
                            SvelteBlockKind::Style => CodeLanguage::Css,
                        };
                        svelte_content_end = block.content_end;
                        svelte_after_close = block.after_close;
                        index = block.content_start;
                        continue;
                    }
                }
                SvelteLexMode::Script | SvelteLexMode::Style => {
                    if index >= svelte_content_end {
                        svelte_mode = SvelteLexMode::Markup;
                        lex_language = CodeLanguage::Svelte;
                        index = svelte_after_close;
                        continue;
                    }
                }
            }
        }
        let language = lex_language;
        let character = chars[index];
        if character.is_whitespace() {
            index += 1;
            continue;
        }
        if language == CodeLanguage::Python && character == '#' {
            index = skip_line_comment(&chars, index);
            continue;
        }
        if language == CodeLanguage::Sql && character == '-' && chars.get(index + 1) == Some(&'-') {
            index = skip_line_comment(&chars, index);
            continue;
        }
        if matches!(language, CodeLanguage::Html | CodeLanguage::Svelte)
            && character == '<'
            && chars.get(index + 1) == Some(&'!')
            && chars.get(index + 2) == Some(&'-')
            && chars.get(index + 3) == Some(&'-')
        {
            index = skip_html_comment(&chars, index);
            continue;
        }
        if language == CodeLanguage::Html && character == '{' && chars.get(index + 1) == Some(&'#')
        {
            index = skip_jinja_comment(&chars, index);
            continue;
        }
        if !matches!(
            language,
            CodeLanguage::Python
                | CodeLanguage::Html
                | CodeLanguage::Css
                | CodeLanguage::Svelte
                | CodeLanguage::Sql
        ) && character == '/'
            && index + 1 < chars.len()
            && chars[index + 1] == '/'
        {
            index = skip_line_comment(&chars, index);
            continue;
        }
        if !matches!(language, CodeLanguage::Python | CodeLanguage::Svelte)
            && character == '/'
            && index + 1 < chars.len()
            && chars[index + 1] == '*'
        {
            index = skip_block_comment(
                &chars,
                index,
                matches!(language, CodeLanguage::Rust | CodeLanguage::Sql),
            );
            continue;
        }
        if language == CodeLanguage::Rust
            && character == 'r'
            && let Some(end) = rust_raw_string_end(&chars, index)
        {
            sink.push("lit");
            index = end;
            continue;
        }
        if language == CodeLanguage::Rust
            && (character == 'b' || character == 'c')
            && index + 1 < chars.len()
        {
            let next = chars[index + 1];
            if next == '"' || next == '\'' {
                sink.push("lit");
                index = skip_quoted(&chars, index + 1, next);
                continue;
            }
            if next == 'r'
                && let Some(end) = rust_raw_string_end(&chars, index + 1)
            {
                sink.push("lit");
                index = end;
                continue;
            }
        }
        if language == CodeLanguage::Python
            && (character == '"' || character == '\'')
            && index + 2 < chars.len()
            && chars[index + 1] == character
            && chars[index + 2] == character
        {
            sink.push("lit");
            index = skip_triple_quoted(&chars, index, character);
            continue;
        }
        if language == CodeLanguage::Sql && matches!(character, '\'' | '"' | '`') {
            if character == '\'' {
                sink.push("lit");
            } else {
                sink.push("id");
                meaningful = true;
            }
            index = skip_sql_quoted(&chars, index, character);
            continue;
        }
        if language == CodeLanguage::Sql
            && character == '$'
            && let Some(delim_len) = sql_dollar_quote_delimiter_len(&chars, index)
        {
            sink.push("lit");
            index = skip_sql_dollar_quoted(&chars, index, delim_len);
            continue;
        }
        let is_string = match language {
            CodeLanguage::Rust => {
                character == '"' || (character == '\'' && is_rust_char_literal(&chars, index))
            }
            CodeLanguage::Python | CodeLanguage::Css => character == '"' || character == '\'',
            CodeLanguage::Go => character == '"' || character == '\'' || character == '`',
            CodeLanguage::JavaScript | CodeLanguage::TypeScript | CodeLanguage::Tsx => {
                character == '"' || character == '\'' || character == '`'
            }
            CodeLanguage::C | CodeLanguage::Cpp | CodeLanguage::Java | CodeLanguage::CSharp => {
                character == '"' || character == '\''
            }
            CodeLanguage::Html | CodeLanguage::Svelte => {
                (character == '"' || character == '\'')
                    && html_quote_starts_attribute_value(&chars, index)
            }
            CodeLanguage::Sql => false,
        };
        if is_string {
            sink.push("lit");
            if language == CodeLanguage::Go && character == '`' {
                index = skip_backtick_raw(&chars, index);
            } else {
                index = skip_quoted(&chars, index, character);
            }
            continue;
        }
        if language == CodeLanguage::Rust && character == '\'' {
            sink.push("'");
            index += 1;
            continue;
        }
        if is_identifier_start(character) {
            let start = index;
            index += 1;
            while index < chars.len() && is_identifier_continue(chars[index]) {
                index += 1;
            }
            word.clear();
            for letter in &chars[start..index] {
                word.push(*letter);
            }
            if is_keyword(language, &word) {
                sink.push(&word);
            } else {
                sink.push("id");
            }
            meaningful = true;
            continue;
        }
        if character.is_ascii_digit() {
            index += 1;
            while index < chars.len() {
                let next = chars[index];
                let part_of_number = next.is_ascii_alphanumeric()
                    || next == '_'
                    || (next == '.'
                        && index + 1 < chars.len()
                        && chars[index + 1].is_ascii_digit());
                if part_of_number {
                    index += 1;
                } else {
                    break;
                }
            }
            sink.push("num");
            continue;
        }
        let mut buffer = [0u8; 4];
        sink.push(character.encode_utf8(&mut buffer));
        index += 1;
    }
    TokenizedUnit {
        normalized_hash: sink.normalized_hash,
        tokens: u32::try_from(sink.token_count).unwrap_or(u32::MAX),
        meaningful,
        shingles: sink.shingles,
        ordered_four: sink.ordered_four,
    }
}

fn is_identifier_start(character: char) -> bool {
    character.is_alphabetic() || character == '_'
}

fn is_identifier_continue(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Skip an HTML comment `<!-- ... -->` starting at `<`.
fn skip_html_comment(chars: &[char], start: usize) -> usize {
    let mut index = start + 4;
    while index + 2 < chars.len() {
        if chars[index] == '-' && chars[index + 1] == '-' && chars[index + 2] == '>' {
            return index + 3;
        }
        index += 1;
    }
    chars.len()
}

/// Skip a Jinja comment `{# ... #}` starting at `{`.
fn skip_jinja_comment(chars: &[char], start: usize) -> usize {
    let mut index = start + 2;
    while index + 1 < chars.len() {
        if chars[index] == '#' && chars[index + 1] == '}' {
            return index + 2;
        }
        index += 1;
    }
    chars.len()
}

/// True when the quote at `index` directly follows `=` (ignoring whitespace), the shape of an
/// HTML attribute value. Other apostrophes in text stay punctuation so prose like "don't"
/// cannot swallow the rest of the unit.
fn html_quote_starts_attribute_value(chars: &[char], index: usize) -> bool {
    let mut probe = index;
    while probe > 0 {
        probe -= 1;
        let previous = chars[probe];
        if previous.is_whitespace() {
            continue;
        }
        return previous == '=';
    }
    false
}

fn skip_line_comment(chars: &[char], start: usize) -> usize {
    let mut index = start;
    while index < chars.len() && chars[index] != '\n' {
        index += 1;
    }
    if index < chars.len() {
        index + 1
    } else {
        index
    }
}

fn skip_block_comment(chars: &[char], start: usize, nested: bool) -> usize {
    let mut index = start + 2;
    let mut depth = 1usize;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        if nested && current == '/' && next == Some('*') {
            depth = depth.saturating_add(1);
            index += 2;
            continue;
        }
        if current == '*' && next == Some('/') {
            depth = depth.saturating_sub(1);
            index += 2;
            if depth == 0 {
                return index;
            }
            continue;
        }
        index += 1;
    }
    chars.len()
}

fn skip_quoted(chars: &[char], start: usize, quote: char) -> usize {
    let mut index = start + 1;
    while index < chars.len() {
        let current = chars[index];
        if current == '\\' {
            index = index.saturating_add(2);
            continue;
        }
        if current == quote {
            return index + 1;
        }
        index += 1;
    }
    chars.len()
}

fn skip_backtick_raw(chars: &[char], start: usize) -> usize {
    let mut index = start + 1;
    while index < chars.len() {
        if chars[index] == '`' {
            return index + 1;
        }
        index += 1;
    }
    chars.len()
}

fn skip_triple_quoted(chars: &[char], start: usize, quote: char) -> usize {
    let mut index = start + 3;
    while index < chars.len() {
        if chars[index] == '\\' {
            index = index.saturating_add(2);
            continue;
        }
        if chars[index] == quote
            && chars.get(index + 1) == Some(&quote)
            && chars.get(index + 2) == Some(&quote)
        {
            return index + 3;
        }
        index += 1;
    }
    chars.len()
}

fn is_rust_char_literal(chars: &[char], start: usize) -> bool {
    let Some(&next) = chars.get(start + 1) else {
        return false;
    };
    if next == '\\' {
        let limit = start.saturating_add(16).min(chars.len());
        let mut index = start + 2;
        while index < limit {
            if chars.get(index) == Some(&'\'') {
                return true;
            }
            index += 1;
        }
        return false;
    }
    chars.get(start + 2) == Some(&'\'')
}

fn rust_raw_string_end(chars: &[char], start: usize) -> Option<usize> {
    let mut index = start + 1;
    let mut hashes = 0usize;
    while chars.get(index) == Some(&'#') {
        hashes = hashes.saturating_add(1);
        index += 1;
    }
    if chars.get(index) != Some(&'"') {
        return None;
    }
    index += 1;
    while index < chars.len() {
        if chars[index] == '"' {
            let mut probe = index + 1;
            let mut matched = 0usize;
            while matched < hashes && chars.get(probe) == Some(&'#') {
                matched += 1;
                probe += 1;
            }
            if matched == hashes {
                return Some(probe);
            }
        }
        index += 1;
    }
    Some(chars.len())
}

#[allow(clippy::match_same_arms)] // reason: language keyword tables stay readable per language.
#[allow(clippy::too_many_lines)] // reason: one keyword table per supported language.
fn is_keyword(language: CodeLanguage, word: &str) -> bool {
    match language {
        CodeLanguage::Rust => matches!(
            word,
            "as" | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "dyn"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "union"
                | "unsafe"
                | "use"
                | "where"
                | "while"
                | "macro_rules"
        ),
        CodeLanguage::Python => matches!(
            word,
            "False"
                | "None"
                | "True"
                | "and"
                | "as"
                | "assert"
                | "async"
                | "await"
                | "break"
                | "case"
                | "class"
                | "continue"
                | "def"
                | "del"
                | "elif"
                | "else"
                | "except"
                | "finally"
                | "for"
                | "from"
                | "global"
                | "if"
                | "import"
                | "in"
                | "is"
                | "lambda"
                | "match"
                | "nonlocal"
                | "not"
                | "or"
                | "pass"
                | "raise"
                | "return"
                | "try"
                | "while"
                | "with"
                | "yield"
        ),
        CodeLanguage::JavaScript | CodeLanguage::TypeScript | CodeLanguage::Tsx => matches!(
            word,
            "abstract"
                | "any"
                | "as"
                | "async"
                | "await"
                | "boolean"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "constructor"
                | "continue"
                | "debugger"
                | "declare"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "false"
                | "finally"
                | "for"
                | "from"
                | "function"
                | "get"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "instanceof"
                | "interface"
                | "let"
                | "new"
                | "null"
                | "number"
                | "of"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "return"
                | "set"
                | "static"
                | "string"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "type"
                | "typeof"
                | "undefined"
                | "var"
                | "void"
                | "while"
                | "with"
                | "yield"
        ),
        CodeLanguage::Go => matches!(
            word,
            "break"
                | "case"
                | "chan"
                | "const"
                | "continue"
                | "default"
                | "defer"
                | "else"
                | "fallthrough"
                | "false"
                | "for"
                | "func"
                | "go"
                | "goto"
                | "if"
                | "import"
                | "interface"
                | "map"
                | "nil"
                | "package"
                | "range"
                | "return"
                | "select"
                | "struct"
                | "switch"
                | "true"
                | "type"
                | "var"
        ),
        CodeLanguage::C | CodeLanguage::Cpp => matches!(
            word,
            "auto"
                | "bool"
                | "break"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "const_cast"
                | "constexpr"
                | "continue"
                | "default"
                | "define"
                | "delete"
                | "do"
                | "double"
                | "dynamic_cast"
                | "else"
                | "endif"
                | "enum"
                | "explicit"
                | "extern"
                | "false"
                | "float"
                | "for"
                | "friend"
                | "goto"
                | "if"
                | "ifdef"
                | "ifndef"
                | "include"
                | "inline"
                | "int"
                | "long"
                | "mutable"
                | "namespace"
                | "new"
                | "noexcept"
                | "nullptr"
                | "operator"
                | "override"
                | "pragma"
                | "private"
                | "protected"
                | "public"
                | "register"
                | "reinterpret_cast"
                | "restrict"
                | "return"
                | "short"
                | "signed"
                | "sizeof"
                | "static"
                | "static_cast"
                | "struct"
                | "switch"
                | "template"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typedef"
                | "typename"
                | "union"
                | "unsigned"
                | "using"
                | "virtual"
                | "void"
                | "volatile"
                | "while"
        ),
        CodeLanguage::Java => matches!(
            word,
            "abstract"
                | "assert"
                | "boolean"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "extends"
                | "false"
                | "final"
                | "finally"
                | "float"
                | "for"
                | "goto"
                | "if"
                | "implements"
                | "import"
                | "instanceof"
                | "int"
                | "interface"
                | "long"
                | "native"
                | "new"
                | "null"
                | "package"
                | "permits"
                | "private"
                | "protected"
                | "public"
                | "record"
                | "return"
                | "sealed"
                | "short"
                | "static"
                | "strictfp"
                | "super"
                | "switch"
                | "synchronized"
                | "this"
                | "throw"
                | "throws"
                | "transient"
                | "true"
                | "try"
                | "var"
                | "void"
                | "volatile"
                | "while"
                | "yield"
        ),
        CodeLanguage::CSharp => matches!(
            word,
            "abstract"
                | "as"
                | "async"
                | "await"
                | "base"
                | "bool"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "checked"
                | "class"
                | "const"
                | "continue"
                | "decimal"
                | "default"
                | "delegate"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "event"
                | "explicit"
                | "extern"
                | "false"
                | "finally"
                | "fixed"
                | "float"
                | "for"
                | "foreach"
                | "get"
                | "goto"
                | "if"
                | "implicit"
                | "in"
                | "init"
                | "int"
                | "interface"
                | "internal"
                | "is"
                | "lock"
                | "long"
                | "namespace"
                | "new"
                | "null"
                | "object"
                | "operator"
                | "out"
                | "override"
                | "params"
                | "partial"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "record"
                | "ref"
                | "return"
                | "sbyte"
                | "sealed"
                | "set"
                | "short"
                | "sizeof"
                | "stackalloc"
                | "static"
                | "string"
                | "struct"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typeof"
                | "uint"
                | "ulong"
                | "unchecked"
                | "unsafe"
                | "ushort"
                | "using"
                | "var"
                | "virtual"
                | "void"
                | "volatile"
                | "where"
                | "while"
                | "yield"
        ),
        CodeLanguage::Sql => {
            let lower = word.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "all"
                    | "alter"
                    | "and"
                    | "as"
                    | "asc"
                    | "begin"
                    | "between"
                    | "by"
                    | "case"
                    | "check"
                    | "column"
                    | "commit"
                    | "constraint"
                    | "create"
                    | "default"
                    | "delete"
                    | "desc"
                    | "distinct"
                    | "drop"
                    | "else"
                    | "end"
                    | "exists"
                    | "foreign"
                    | "from"
                    | "full"
                    | "group"
                    | "having"
                    | "in"
                    | "index"
                    | "inner"
                    | "insert"
                    | "into"
                    | "is"
                    | "join"
                    | "key"
                    | "left"
                    | "limit"
                    | "not"
                    | "null"
                    | "offset"
                    | "on"
                    | "or"
                    | "order"
                    | "outer"
                    | "primary"
                    | "references"
                    | "returning"
                    | "right"
                    | "rollback"
                    | "select"
                    | "set"
                    | "table"
                    | "then"
                    | "union"
                    | "unique"
                    | "update"
                    | "values"
                    | "view"
                    | "when"
                    | "where"
                    | "with"
            )
        }
        CodeLanguage::Html | CodeLanguage::Css | CodeLanguage::Svelte => false,
    }
}

fn units_overlap(left: &Unit, right: &Unit) -> bool {
    left.path == right.path
        && left.start_line <= right.end_line
        && right.start_line <= left.end_line
}

/// Drop members whose line span overlaps an already-kept member in the same file. A block
/// window and a shifted window over the same statements are the same code, not a clone.
fn filter_overlapping_members(units: &[Unit], mut members: Vec<usize>) -> Vec<usize> {
    members
        .sort_by(|&left, &right| location_order(&units[left]).cmp(&location_order(&units[right])));
    let mut kept: Vec<usize> = Vec::with_capacity(members.len());
    for index in members {
        if kept
            .iter()
            .any(|&kept_index| units_overlap(&units[kept_index], &units[index]))
        {
            continue;
        }
        kept.push(index);
    }
    kept
}

fn cluster_units(
    units: &[Unit],
    options: &DetectOptions,
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
    counters: &mut EngineCounters,
) -> Vec<Cluster> {
    let mut assigned = vec![false; units.len()];
    let mut clusters: Vec<Cluster> = Vec::new();
    if options.kinds.exact {
        clusters.extend(exact_clusters(units, &mut assigned));
    }
    if options.kinds.normalized {
        clusters.extend(normalized_clusters(units, &mut assigned));
    }
    if options.kinds.near {
        clusters.extend(near_clusters(
            units,
            &mut assigned,
            options.min_similarity_bp,
            reasons,
            counters,
        ));
    }
    sort_clusters(&mut clusters, units);
    clusters
}

fn exact_clusters(units: &[Unit], assigned: &mut [bool]) -> Vec<Cluster> {
    let mut groups: BTreeMap<(UnitScope, CodeLanguage, u64), Vec<usize>> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        groups
            .entry((unit.scope, unit.language, unit.exact_hash))
            .or_default()
            .push(index);
    }
    let mut clusters = Vec::new();
    for ((scope, language, _), members) in groups {
        let members = filter_overlapping_members(units, members);
        if members.len() < 2 {
            continue;
        }
        for &index in &members {
            assigned[index] = true;
        }
        clusters.push(make_cluster(
            DuplicationKind::Exact,
            scope,
            language,
            members,
            units,
            10_000,
        ));
    }
    clusters
}

fn normalized_clusters(units: &[Unit], assigned: &mut [bool]) -> Vec<Cluster> {
    let mut groups: BTreeMap<(UnitScope, CodeLanguage, u64, u32), Vec<usize>> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        if assigned[index] {
            continue;
        }
        groups
            .entry((unit.scope, unit.language, unit.normalized_hash, unit.tokens))
            .or_default()
            .push(index);
    }
    let mut clusters = Vec::new();
    for ((scope, language, _, _), members) in groups {
        let members = filter_overlapping_members(units, members);
        if members.len() < 2 {
            continue;
        }
        for &index in &members {
            assigned[index] = true;
        }
        clusters.push(make_cluster(
            DuplicationKind::Normalized,
            scope,
            language,
            members,
            units,
            10_000,
        ));
    }
    clusters
}

fn near_clusters(
    units: &[Unit],
    assigned: &mut [bool],
    min_similarity_bp: u16,
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
    counters: &mut EngineCounters,
) -> Vec<Cluster> {
    // LSH band index over MinHash signatures (bounded: 16 bands per unit) plus a winnowed
    // ordered-shingle index for recall. No candidate is dropped by hash order: candidates are
    // ranked by shared LSH bands and winnow keys before the per-seed verification cap.
    let mut band_index: BTreeMap<(UnitScope, CodeLanguage, u64), Vec<usize>> = BTreeMap::new();
    let mut index_map: BTreeMap<(UnitScope, CodeLanguage, u64), Vec<usize>> = BTreeMap::new();
    for (unit_index, unit) in units.iter().enumerate() {
        if assigned[unit_index] || unit.shingles.is_empty() {
            continue;
        }
        for key in lsh_band_keys(&unit.minhash) {
            band_index
                .entry((unit.scope, unit.language, key))
                .or_default()
                .push(unit_index);
        }
        for &key in &unit.index_keys {
            index_map
                .entry((unit.scope, unit.language, key))
                .or_default()
                .push(unit_index);
        }
    }
    let mut clusters = Vec::new();
    for seed_index in 0..units.len() {
        if assigned[seed_index] {
            continue;
        }
        let seed = &units[seed_index];
        if seed.shingles.is_empty() || seed.minhash.is_empty() {
            continue;
        }
        let matches = near_candidates(
            seed_index,
            seed,
            &band_index,
            &index_map,
            units,
            assigned,
            min_similarity_bp,
            reasons,
            counters,
        );
        if matches.is_empty() {
            continue;
        }
        let mut members = vec![seed_index];
        let mut minimum_similarity = 10_000u16;
        for (candidate, similarity) in matches {
            if members
                .iter()
                .any(|&member| units_overlap(&units[member], &units[candidate]))
            {
                continue;
            }
            // Every member must be similar to every accepted member, not only to the seed: a
            // seed star can otherwise join pairs that are below the threshold to each other.
            let mut candidate_min = similarity;
            let mut accepted = true;
            for &member in &members {
                if member == seed_index {
                    continue;
                }
                let Some(pair) =
                    pair_similarity_bp(&units[member], &units[candidate], min_similarity_bp)
                else {
                    accepted = false;
                    break;
                };
                candidate_min = candidate_min.min(pair);
            }
            if !accepted {
                continue;
            }
            members.push(candidate);
            minimum_similarity = minimum_similarity.min(candidate_min);
        }
        if members.len() < 2 {
            continue;
        }
        for &index in &members {
            assigned[index] = true;
        }
        clusters.push(make_cluster(
            DuplicationKind::Near,
            seed.scope,
            seed.language,
            members,
            units,
            minimum_similarity,
        ));
    }
    clusters
}

#[allow(clippy::too_many_arguments)] // reason: one candidate scan carries the indexes, options and counters.
fn near_candidates(
    seed_index: usize,
    seed: &Unit,
    band_index: &BTreeMap<(UnitScope, CodeLanguage, u64), Vec<usize>>,
    index_map: &BTreeMap<(UnitScope, CodeLanguage, u64), Vec<usize>>,
    units: &[Unit],
    assigned: &[bool],
    min_similarity_bp: u16,
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
    counters: &mut EngineCounters,
) -> Vec<(usize, u16)> {
    let mut candidate_hits: BTreeMap<usize, u32> = BTreeMap::new();
    let mut saturated = false;
    for key in lsh_band_keys(&seed.minhash) {
        let Some(bucket) = band_index.get(&(seed.scope, seed.language, key)) else {
            continue;
        };
        if bucket.len() > MAX_LSH_BUCKET {
            saturated = true;
        }
        for &candidate in bucket.iter().take(MAX_LSH_BUCKET) {
            if candidate == seed_index || assigned[candidate] {
                continue;
            }
            *candidate_hits.entry(candidate).or_insert(0) += LSH_BAND_HIT;
        }
    }
    // Rarest winnow buckets first so a common boilerplate shingle cannot crowd out a true
    // partner before the per-seed scan bound is reached.
    let mut keys: Vec<(usize, u64)> = seed
        .index_keys
        .iter()
        .map(|&key| {
            let len = index_map
                .get(&(seed.scope, seed.language, key))
                .map_or(0, Vec::len);
            (len, key)
        })
        .filter(|(len, _)| *len > 0 && *len <= MAX_WINNOW_BUCKET)
        .collect();
    keys.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let mut scanned = 0usize;
    'keys: for (len, key) in keys {
        let Some(bucket) = index_map.get(&(seed.scope, seed.language, key)) else {
            continue;
        };
        for &candidate in bucket.iter().take(len.min(MAX_WINNOW_BUCKET)) {
            if candidate == seed_index || assigned[candidate] {
                continue;
            }
            if scanned >= MAX_NEAR_CANDIDATE_SCAN {
                saturated = true;
                break 'keys;
            }
            scanned += 1;
            *candidate_hits.entry(candidate).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(usize, u32)> = candidate_hits.into_iter().collect();
    ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    if ranked.len() > MAX_NEAR_CANDIDATES {
        saturated = true;
    }
    if saturated {
        reasons.insert(DuplicationTruncationReason::NearCandidateCap);
        counters.near_candidate_saturated_seeds =
            counters.near_candidate_saturated_seeds.saturating_add(1);
    }
    counters.candidate_pairs = counters
        .candidate_pairs
        .saturating_add(u64::try_from(ranked.len()).unwrap_or(u64::MAX));
    let mut matches = Vec::new();
    for (candidate, _) in ranked.into_iter().take(MAX_NEAR_CANDIDATES) {
        if units_overlap(seed, &units[candidate]) {
            continue;
        }
        counters.pairs_verified = counters.pairs_verified.saturating_add(1);
        if let Some(similarity) = pair_similarity_bp(seed, &units[candidate], min_similarity_bp) {
            matches.push((candidate, similarity));
        }
    }
    matches
}

/// Sequence-aware near similarity: Jaccard over the combined set of tagged ordered 4-token and
/// 8-token shingles (local token order and longer ordered runs both contribute).
fn pair_similarity_bp(left: &Unit, right: &Unit, min_similarity_bp: u16) -> Option<u16> {
    if left.language != right.language || left.scope != right.scope {
        return None;
    }
    if left.shingles.is_empty() || right.shingles.is_empty() {
        return None;
    }
    let shared = intersection_size(&left.shingles, &right.shingles);
    // Require at least half of the smaller shingle set (and the absolute floor) so a
    // small unit contained in a large one is not reported as a 50%-similar clone.
    let smaller = left.shingles.len().min(right.shingles.len());
    let required_shared = MIN_NEAR_SHARED.max(smaller.div_ceil(2));
    if shared < required_shared {
        return None;
    }
    let union = left
        .shingles
        .len()
        .saturating_add(right.shingles.len())
        .saturating_sub(shared);
    if union == 0 {
        return None;
    }
    let similarity = similarity_basis_points(shared, union);
    (similarity >= min_similarity_bp).then_some(similarity)
}

fn intersection_size(left: &[u64], right: &[u64]) -> usize {
    let mut left_index = 0usize;
    let mut right_index = 0usize;
    let mut shared = 0usize;
    while left_index < left.len() && right_index < right.len() {
        match left[left_index].cmp(&right[right_index]) {
            Ordering::Less => left_index += 1,
            Ordering::Greater => right_index += 1,
            Ordering::Equal => {
                shared += 1;
                left_index += 1;
                right_index += 1;
            }
        }
    }
    shared
}

fn similarity_basis_points(shared: usize, union: usize) -> u16 {
    if union == 0 {
        return 0;
    }
    let shared_scaled = u64::try_from(shared).unwrap_or(u64::MAX);
    let union_scaled = u64::try_from(union).unwrap_or(u64::MAX);
    let scaled = shared_scaled
        .saturating_mul(10_000)
        .saturating_add(union_scaled / 2)
        / union_scaled;
    u16::try_from(scaled.min(10_000)).unwrap_or(10_000)
}

fn make_cluster(
    kind: DuplicationKind,
    scope: UnitScope,
    language: CodeLanguage,
    mut members: Vec<usize>,
    units: &[Unit],
    similarity: u16,
) -> Cluster {
    members
        .sort_by(|&left, &right| location_order(&units[left]).cmp(&location_order(&units[right])));
    let mut tokens = 0u32;
    let mut lines = 0u32;
    for &index in &members {
        let unit = &units[index];
        tokens = tokens.max(unit.tokens);
        lines = lines.max(unit.lines);
    }
    Cluster {
        kind,
        scope,
        language,
        tokens,
        lines,
        similarity,
        min_pairwise_similarity_bp: similarity,
        members,
    }
}

fn location_order(unit: &Unit) -> (&str, u32, u32, &str) {
    (
        unit.path.as_str(),
        unit.start_line,
        unit.end_line,
        unit.symbol.as_deref().unwrap_or(""),
    )
}

fn sort_clusters(clusters: &mut [Cluster], units: &[Unit]) {
    clusters.sort_by(|left, right| {
        left.kind
            .rank()
            .cmp(&right.kind.rank())
            .then_with(|| right.lines.cmp(&left.lines))
            .then_with(|| right.tokens.cmp(&left.tokens))
            .then_with(|| right.members.len().cmp(&left.members.len()))
            .then_with(|| {
                let left_unit = &units[left.members[0]];
                let right_unit = &units[right.members[0]];
                location_order(left_unit).cmp(&location_order(right_unit))
            })
            .then_with(|| left.language.cmp(&right.language))
    });
}

/// The `duplicated-lines-union/v1` metric: the union of line ranges covered by cluster member
/// spans, merged per path (adjacent or overlapping ranges count once). A deduplicated union,
/// NOT the sum of cluster `lines`, and not comparable to jscpd.
fn estimate_duplicated_lines(
    clusters: &[Cluster],
    units: &[Unit],
    include_kind: impl Fn(DuplicationKind) -> bool,
    skip_canonical: bool,
) -> u64 {
    let mut intervals: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
    for cluster in clusters {
        if !include_kind(cluster.kind) {
            continue;
        }
        let members: &[usize] = if skip_canonical && !cluster.members.is_empty() {
            &cluster.members[1..]
        } else {
            &cluster.members
        };
        for &unit_index in members {
            let unit = &units[unit_index];
            intervals
                .entry(unit.path.as_str())
                .or_default()
                .push((unit.start_line, unit.end_line));
        }
    }
    let mut total: u64 = 0;
    for ranges in intervals.values_mut() {
        ranges.sort_unstable();
        let mut current: Option<(u32, u32)> = None;
        for &(start, end) in ranges.as_slice() {
            match current {
                None => current = Some((start, end)),
                Some((current_start, current_end)) => {
                    if start <= current_end.saturating_add(1) {
                        current = Some((current_start, current_end.max(end)));
                    } else {
                        total = total.saturating_add(line_span(current_start, current_end));
                        current = Some((start, end));
                    }
                }
            }
        }
        if let Some((start, end)) = current {
            total = total.saturating_add(line_span(start, end));
        }
    }
    total
}

fn kind_totals(clusters: &[Cluster], units: &[Unit]) -> Vec<KindTotals> {
    let mut totals = Vec::with_capacity(3);
    for kind in [
        DuplicationKind::Exact,
        DuplicationKind::Normalized,
        DuplicationKind::Near,
    ] {
        let matching: Vec<&Cluster> = clusters
            .iter()
            .filter(|cluster| cluster.kind == kind)
            .collect();
        let duplicated_lines = estimate_duplicated_lines(clusters, units, |k| k == kind, false);
        let removable_lines = estimate_duplicated_lines(clusters, units, |k| k == kind, true);
        let mut files: BTreeSet<&str> = BTreeSet::new();
        let mut locations = 0usize;
        for cluster in &matching {
            locations = locations.saturating_add(cluster.members.len());
            for &index in &cluster.members {
                files.insert(units[index].path.as_str());
            }
        }
        totals.push(KindTotals {
            kind: kind.as_str().to_owned(),
            clusters: matching.len(),
            locations,
            files: files.len(),
            duplicated_lines,
            removable_lines,
        });
    }
    totals
}

fn distinct_files(clusters: &[Cluster], units: &[Unit]) -> u64 {
    let mut files: BTreeSet<&str> = BTreeSet::new();
    for cluster in clusters {
        for &index in &cluster.members {
            files.insert(units[index].path.as_str());
        }
    }
    u64::try_from(files.len()).unwrap_or(u64::MAX)
}

fn line_span(start: u32, end: u32) -> u64 {
    u64::from(end.saturating_sub(start).saturating_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(path: &str, text: &str) -> InputFile {
        InputFile {
            path: path.to_owned(),
            text: text.to_owned(),
        }
    }

    #[test]
    fn exact_duplicate_functions_are_one_exact_cluster() {
        let source = "def add(a, b):\n    total = a + b\n    return total\n";
        let files = vec![input("a.py", source), input("b.py", source)];
        let report = detect(&files, false);
        assert_eq!(report.files, 2);
        assert_eq!(report.clusters, 1);
        assert_eq!(report.items.len(), 1);
        let cluster = &report.items[0];
        assert_eq!(cluster.kind, "exact");
        assert_eq!(cluster.language, "Python");
        assert_eq!(cluster.tokens, 15);
        assert_eq!(cluster.lines, 3);
        assert_eq!(cluster.similarity, 10_000);
        assert_eq!(cluster.locations.len(), 2);
        let first = &cluster.locations[0];
        assert_eq!(first.path, "a.py");
        assert_eq!(first.start_line, 1);
        assert_eq!(first.end_line, 3);
        assert_eq!(first.symbol.as_deref(), Some("add"));
        assert_eq!(report.duplicated_lines, 6);
        assert!(!report.truncated);
        assert!(report.complete);
        assert!(report.coverage.complete);
    }

    #[test]
    fn renamed_identifier_duplicate_is_normalized() {
        let left = "def add(left, right):\n    total = left + right\n    return total\n";
        let right =
            "def accumulate(first, second):\n    value = first + second\n    return value\n";
        let report = detect(&[input("a.py", left), input("b.py", right)], false);
        assert_eq!(report.clusters, 1);
        let cluster = &report.items[0];
        assert_eq!(cluster.kind, "normalized");
        assert_eq!(cluster.tokens, 15);
        assert_eq!(cluster.similarity, 10_000);
        assert_eq!(cluster.locations.len(), 2);
        assert_eq!(cluster.locations[0].symbol.as_deref(), Some("add"));
        assert_eq!(cluster.locations[1].symbol.as_deref(), Some("accumulate"));
    }

    #[test]
    fn near_duplicate_is_reported_with_similarity_below_exact() {
        let left = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total + row.value\n        else:\n            total = total - row.value\n    return total\n";
        let right = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total * row.value\n        else:\n            total = total - row.value\n    return total\n";
        let report = detect(&[input("a.py", left), input("b.py", right)], false);
        assert_eq!(report.clusters, 1, "{report:?}");
        let cluster = &report.items[0];
        assert_eq!(cluster.kind, "near");
        assert!(
            (5_000..10_000).contains(&cluster.similarity),
            "similarity {}",
            cluster.similarity
        );
        assert_eq!(cluster.locations.len(), 2);
    }

    #[test]
    fn clean_tree_returns_zero_clusters() {
        let left = "def alpha(value):\n    adjusted = value + 1\n    return adjusted\n";
        let right = "def beta(items):\n    result = []\n    for item in items:\n        if item > 0:\n            result.append(item)\n    return result\n";
        let report = detect(&[input("a.py", left), input("b.py", right)], false);
        assert_eq!(report.files, 2);
        assert_eq!(report.clusters, 0);
        assert_eq!(report.items, Vec::<DuplicationCluster>::new());
        assert_eq!(report.duplicated_lines, 0);
        assert!(report.complete);
        assert!(!report.truncated);
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).expect("serialises"))
                .expect("parses");
        assert_eq!(json["complete"], true);
    }

    #[test]
    fn legacy_detect_marks_truncated_walk_incomplete() {
        let source = "def add(a, b):\n    total = a + b\n    return total\n";
        let files = vec![input("a.py", source), input("b.py", source)];
        let report = detect(&files, true);
        assert!(report.truncated);
        assert!(!report.complete);
        assert!(!report.coverage.complete);
        assert!(
            report
                .truncation_reasons
                .contains(&DuplicationTruncationReason::FileCap)
        );
    }

    #[test]
    fn empty_and_unparseable_files_are_not_duplicates() {
        let files = vec![
            input("empty_a.py", ""),
            input("empty_b.py", ""),
            input("blank_a.py", "   \n\n# comment only\n"),
            input("blank_b.py", "   \n\n# comment only\n"),
            input("junk_a.py", "\u{0}\u{1}{}{}\n"),
            input("junk_b.py", "\u{0}\u{1}{}{}\n"),
            input("tiny_a.py", "x = 1\n"),
            input("tiny_b.py", "x = 1\n"),
        ];
        let report = detect(&files, false);
        assert_eq!(report.files, 8);
        assert_eq!(report.clusters, 0);
        assert_eq!(report.items, Vec::<DuplicationCluster>::new());
        assert_eq!(report.duplicated_lines, 0);
    }

    #[test]
    fn clusters_and_locations_are_bounded_with_true_counts() {
        let mut left = String::new();
        let mut right = String::new();
        for index in 1..=(MAX_DUPLICATION_CLUSTERS + 5) {
            let mut body = format!("def fn{index}(value):\n");
            for _ in 0..index {
                body.push_str("    value = value + 1\n");
            }
            body.push_str("    return value\n");
            left.push_str(&body);
            left.push('\n');
            right.push_str(&body);
            right.push('\n');
        }
        let report = detect(&[input("a.py", &left), input("b.py", &right)], false);
        assert_eq!(report.clusters, MAX_DUPLICATION_CLUSTERS + 5);
        assert_eq!(report.items.len(), MAX_DUPLICATION_CLUSTERS);
        assert!(report.truncated);
        assert!(!report.complete);
        assert!(report.coverage.complete, "file coverage had no gap");

        let shared = "def repeated(value):\n    result = value + 1\n    return result\n";
        let files: Vec<InputFile> = (0..25)
            .map(|index| input(&format!("f{index}.py"), shared))
            .collect();
        let report = detect(&files, false);
        assert_eq!(report.clusters, 1);
        let cluster = &report.items[0];
        assert_eq!(cluster.locations.len(), MAX_DUPLICATION_LOCATIONS);
        assert!(report.truncated);
        assert!(!report.complete);
        assert!(
            report
                .truncation_reasons
                .contains(&DuplicationTruncationReason::LocationCap)
        );
        assert_eq!(report.duplicated_lines, 25 * 3);
    }

    #[test]
    fn generated_snapshot_and_locale_paths_are_excluded() {
        let source = "def add(a, b):\n    total = a + b\n    return total\n";
        let files = vec![
            input("src/a.py", source),
            input("src/generated/b.py", source),
            input("__snapshots__/c.py", source),
            input("locales/d.py", source),
            input("src/app.min.js", "function add(a, b) { return a + b; }"),
        ];
        let report = detect(&files, false);
        assert_eq!(report.files, 1);
        assert_eq!(report.clusters, 0);
    }

    #[test]
    fn thresholds_require_both_tokens_and_lines() {
        let short = "def add(a, b):\n    return a + b\n";
        let files = vec![input("a.py", short), input("b.py", short)];
        let options = DetectOptions {
            min_tokens: 50,
            ..DetectOptions::default()
        };
        assert_eq!(detect_with_options(&files, &options, false).clusters, 0);

        let long = "def compute(values):\n    total = 0\n    for value in values:\n        if value > 0:\n            total += value\n    return total\n";
        let files = vec![input("a.py", long), input("b.py", long)];
        let accepted = DetectOptions {
            min_tokens: 10,
            min_lines: 6,
            ..DetectOptions::default()
        };
        assert_eq!(detect_with_options(&files, &accepted, false).clusters, 1);
        let too_many_lines = DetectOptions {
            min_tokens: 10,
            min_lines: 7,
            ..DetectOptions::default()
        };
        assert_eq!(
            detect_with_options(&files, &too_many_lines, false).clusters,
            0
        );
        let too_many_tokens = DetectOptions {
            min_tokens: 1_000,
            min_lines: 1,
            ..DetectOptions::default()
        };
        assert_eq!(
            detect_with_options(&files, &too_many_tokens, false).clusters,
            0
        );
    }

    #[test]
    fn kind_selection_skips_passes_without_consuming_units() {
        let source = "def add(a, b):\n    total = a + b\n    return total\n";
        let files = vec![input("a.py", source), input("b.py", source)];
        let options = DetectOptions {
            kinds: KindSelection {
                exact: false,
                normalized: true,
                near: true,
            },
            ..DetectOptions::default()
        };
        let outcome = detect_with_options(&files, &options, false);
        assert_eq!(outcome.clusters, 1);
        assert_eq!(outcome.retained[0].kind, "normalized");
        let none = DetectOptions {
            kinds: KindSelection {
                exact: false,
                normalized: false,
                near: false,
            },
            ..DetectOptions::default()
        };
        assert_eq!(detect_with_options(&files, &none, false).clusters, 0);
    }

    #[test]
    fn near_similarity_threshold_is_configurable() {
        let left = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total + row.value\n        else:\n            total = total - row.value\n    return total\n";
        let right = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total * row.value\n        else:\n            total = total - row.value\n    return total\n";
        let files = vec![input("a.py", left), input("b.py", right)];
        assert_eq!(
            detect_with_options(&files, &DetectOptions::default(), false).clusters,
            1
        );
        let strict = DetectOptions {
            min_similarity_bp: 10_000,
            ..DetectOptions::default()
        };
        assert_eq!(detect_with_options(&files, &strict, false).clusters, 0);
    }

    #[test]
    fn default_exclusions_can_be_disabled() {
        let source = "def add(a, b):\n    total = a + b\n    return total\n";
        let files = vec![
            input("src/generated/a.py", source),
            input("src/generated/b.py", source),
        ];
        assert_eq!(
            detect_with_options(&files, &DetectOptions::default(), false).clusters,
            0
        );
        let options = DetectOptions {
            exclusions: ExclusionRules::build(false, &[]).expect("rules"),
            ..DetectOptions::default()
        };
        assert_eq!(detect_with_options(&files, &options, false).clusters, 1);
    }

    #[test]
    fn ratio_is_half_up_basis_points_and_never_overflows() {
        assert_eq!(ratio_bp(1, 3), 3_333);
        assert_eq!(ratio_bp(2, 3), 6_667);
        assert_eq!(ratio_bp(0, 0), 0);
        assert_eq!(ratio_bp(u64::MAX, u64::MAX), 10_000);
        assert_eq!(ratio_bp(u64::MAX, 1), 10_000);
        assert_eq!(ratio_bp(1, 100_000), 0);
    }

    #[test]
    fn report_marks_item_cap_and_truncation_reasons() {
        let mut left = String::new();
        let mut right = String::new();
        for index in 1..=(MAX_DUPLICATION_CLUSTERS + 2) {
            let mut body = format!("def fn{index}(value):\n");
            for _ in 0..index {
                body.push_str("    value = value + 1\n");
            }
            body.push_str("    return value\n");
            left.push_str(&body);
            left.push('\n');
            right.push_str(&body);
            right.push('\n');
        }
        let report = detect(&[input("a.py", &left), input("b.py", &right)], false);
        assert_eq!(report.clusters, MAX_DUPLICATION_CLUSTERS + 2);
        assert_eq!(report.items_returned, MAX_DUPLICATION_CLUSTERS);
        assert_eq!(report.items_omitted, 2);
        assert!(
            report
                .truncation_reasons
                .contains(&DuplicationTruncationReason::ItemCap)
        );
        assert_eq!(
            report.truncated,
            !report.truncation_reasons.is_empty() || report.items_omitted > 0
        );
        assert!(!report.complete);
        assert!(report.coverage.complete);
        assert_eq!(
            report.engine.contract,
            crate::runner::result::DUPLICATION_CONTRACT
        );
    }

    #[test]
    fn gate_compares_exact_unrounded_ratio() {
        // 1/3 = 3333.33 bp rounds down to 3333: a 3333 bp threshold must fail, 3334 must pass.
        assert_eq!(ratio_bp(1, 3), 3_333);
        assert!(!gate_passes(1, 3, 3_333));
        assert!(gate_passes(1, 3, 3_334));
        assert!(gate_passes(100, 10_000, 100));
        assert!(!gate_passes(101, 10_000, 100));
        assert!(gate_passes(0, 0, 0));
    }

    #[test]
    fn kind_priority_ranks_exact_and_normalized_ahead_of_larger_near_clusters() {
        let exact = "def tiny(a):\n    return a + 1\n";
        let near_left = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total + row.value\n        else:\n            total = total - row.value\n    return total\n";
        let near_right = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total * row.value\n        else:\n            total = total - row.value\n    return total\n";
        let files = vec![
            input("a.py", exact),
            input("b.py", exact),
            input("c.py", near_left),
            input("d.py", near_right),
        ];
        let options = DetectOptions {
            min_tokens: 10,
            min_lines: 1,
            min_similarity_bp: 5_000,
            ..DetectOptions::default()
        };
        let outcome = detect_with_options(&files, &options, false);
        assert_eq!(outcome.retained.len(), 2, "{outcome:?}");
        assert_eq!(outcome.retained[0].kind, "exact");
        assert_eq!(outcome.retained[0].similarity_metric, "content_identity");
        assert_eq!(outcome.retained[0].locations_total, 2);
        assert_eq!(outcome.retained[0].cluster_id.len(), 16);
        assert_eq!(outcome.retained[1].kind, "near");
        assert_eq!(outcome.retained[1].similarity_metric, NEAR_METRIC_ID);
        assert!(outcome.retained[1].lines > outcome.retained[0].lines);
        let kinds: Vec<&str> = outcome.by_kind.iter().map(|t| t.kind.as_str()).collect();
        assert_eq!(kinds, vec!["exact", "normalized", "near"]);
        assert_eq!(outcome.by_kind[0].clusters, 1);
        assert_eq!(outcome.by_kind[0].duplicated_lines, 4);
        assert_eq!(outcome.by_kind[1].clusters, 0);
        assert_eq!(outcome.by_kind[2].clusters, 1);
        // Metrics are computed from full retained membership and are reproducible from them.
        assert_eq!(outcome.duplicated_lines, 4 + 16);
        assert_eq!(outcome.removable_lines, 2 + 8);
        assert_eq!(outcome.exact_normalized_duplicated_lines, 4);
        assert_eq!(outcome.files_with_duplicates, 4);
        assert_eq!(outcome.clusters_retained, 2);
        assert_eq!(outcome.clusters_omitted, 0);
        assert_eq!(outcome.units.files_parsed, 4);
        assert_eq!(outcome.units.loc_parsed, 20);
    }

    #[test]
    fn default_near_threshold_is_six_thousand_five_hundred_bp() {
        assert_eq!(DetectOptions::default().min_similarity_bp, 6_500);
        assert_eq!(NEAR_THRESHOLD_BP, 6_500);
        assert!(DetectOptions::default().granularity.symbol);
        assert!(!DetectOptions::default().granularity.block);
    }

    fn block_options() -> DetectOptions {
        DetectOptions {
            min_tokens: 10,
            min_lines: 2,
            min_similarity_bp: 10_000,
            granularity: GranularitySelection {
                symbol: true,
                block: true,
            },
            block_min_tokens: 10,
            block_min_lines: 2,
            ..DetectOptions::default()
        }
    }

    #[test]
    fn block_granularity_finds_partial_function_clone_missed_by_symbol_units() {
        let left = "def alpha(rows, enabled):\n    if enabled:\n        count = 1\n    else:\n        count = 2\n    total = 0\n    for row in rows:\n        total += row.value\n    if total > 0:\n        total = total - 1\n    return total\n";
        let right = "def beta(rows):\n    count = 0\n    total = 0\n    for row in rows:\n        total += row.value\n    if total > 0:\n        total = total - 1\n    return total\n";
        let files = vec![input("a.py", left), input("b.py", right)];
        let symbol_only = DetectOptions {
            min_tokens: 10,
            min_lines: 2,
            min_similarity_bp: 10_000,
            ..DetectOptions::default()
        };
        let symbols = detect_with_options(&files, &symbol_only, false);
        assert!(
            symbols
                .retained
                .iter()
                .all(|cluster| cluster.granularity == "symbol"),
            "{symbols:?}"
        );
        let blocks = detect_with_options(&files, &block_options(), false);
        assert!(!blocks.retained.is_empty(), "{blocks:?}");
        assert!(
            blocks
                .retained
                .iter()
                .all(|cluster| cluster.granularity == "block"),
            "{blocks:?}"
        );
        let cluster = &blocks.retained[0];
        assert_eq!(cluster.locations_total, 2);
        assert_eq!(cluster.locations.len(), 2);
        let paths: Vec<&str> = cluster
            .locations
            .iter()
            .map(|location| location.path.as_str())
            .collect();
        assert!(
            paths.contains(&"a.py") && paths.contains(&"b.py"),
            "{paths:?}"
        );
        assert!(blocks.units.block_collected >= 1);
        assert!(blocks.units.seeds_total >= 2);
    }

    #[test]
    fn block_granularity_finds_top_level_mapping_clone() {
        let mapping =
            "LABELS = {\n    \"a\": \"one\",\n    \"b\": \"two\",\n    \"c\": \"three\",\n}\n";
        let files = vec![input("x.py", mapping), input("y.py", mapping)];
        let options = DetectOptions {
            min_similarity_bp: 10_000,
            granularity: GranularitySelection {
                symbol: false,
                block: true,
            },
            block_min_tokens: 10,
            block_min_lines: 2,
            ..DetectOptions::default()
        };
        let outcome = detect_with_options(&files, &options, false);
        assert_eq!(outcome.retained.len(), 1, "{outcome:?}");
        assert_eq!(outcome.retained[0].granularity, "block");
        assert_eq!(outcome.retained[0].kind, "exact");
        assert_eq!(outcome.retained[0].locations_total, 2);
        assert_eq!(outcome.retained[0].lines, 5);
    }

    #[test]
    fn block_cluster_contained_in_symbol_cluster_is_pruned() {
        let function = "def f(rows):\n    total = 0\n    for row in rows:\n        total += row.value\n    return total\n";
        let files = vec![input("a.py", function), input("b.py", function)];
        let outcome = detect_with_options(&files, &block_options(), false);
        assert_eq!(outcome.retained.len(), 1, "{outcome:?}");
        assert_eq!(outcome.retained[0].granularity, "symbol");
        assert_eq!(outcome.retained[0].kind, "exact");
    }

    #[test]
    fn overlapping_same_file_block_windows_are_not_clustered() {
        // Three-statement windows carry 15 tokens each (block_min_tokens = 10); the two copies
        // at lines 2-4 and 5-7 are disjoint, so the cluster is kept with non-overlapping members.
        let source = "def alpha():\n    total = total + 1\n    count = count + 1\n    flag = flag or True\n    total = total + 1\n    count = count + 1\n    flag = flag or True\n    return total + count + int(flag)\n";
        let files = vec![input("a.py", source)];
        let outcome = detect_with_options(&files, &block_options(), false);
        assert!(!outcome.retained.is_empty(), "{outcome:?}");
        for cluster in &outcome.retained {
            for (left_index, left) in cluster.locations.iter().enumerate() {
                for right in cluster.locations.iter().skip(left_index + 1) {
                    let overlaps = left.path == right.path
                        && left.start_line <= right.end_line
                        && right.start_line <= left.end_line;
                    assert!(!overlaps, "overlapping members in {cluster:?}");
                }
            }
        }
    }

    const NEAR_LEFT: &str = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total + row.value\n        else:\n            total = total - row.value\n    return total\n";
    const NEAR_RIGHT: &str = "def compute(rows):\n    total = 0\n    for row in rows:\n        if row.active:\n            total = total * row.value\n        else:\n            total = total - row.value\n    return total\n";

    #[test]
    fn near_metric_is_sequence_aware_and_records_min_pairwise() {
        let outcome = detect_with_options(
            &[input("a.py", NEAR_LEFT), input("b.py", NEAR_RIGHT)],
            &DetectOptions::default(),
            false,
        );
        assert_eq!(outcome.retained.len(), 1, "{outcome:?}");
        assert_eq!(outcome.engine_clusters.len(), outcome.retained.len());
        let cluster = &outcome.engine_clusters[0];
        assert_eq!(cluster.kind, "near");
        assert_eq!(cluster.similarity_metric, NEAR_METRIC_ID);
        assert_eq!(cluster.min_pairwise_similarity_bp, cluster.similarity);
        assert!(
            cluster.similarity >= NEAR_THRESHOLD_BP,
            "{}",
            cluster.similarity
        );
        assert_eq!(outcome.near_metric, NEAR_METRIC_ID);
        assert!(!outcome.min_similarity_bp_lowered);
        assert!(!DetectOptions::default().min_similarity_bp_lowered());

        let lowered = DetectOptions {
            min_similarity_bp: 5_000,
            ..DetectOptions::default()
        };
        assert!(lowered.min_similarity_bp_lowered());
        let lowered_outcome = detect_with_options(
            &[input("a.py", NEAR_LEFT), input("b.py", NEAR_RIGHT)],
            &lowered,
            false,
        );
        assert!(lowered_outcome.min_similarity_bp_lowered);
        assert_eq!(lowered_outcome.retained.len(), 1);

        // Reordered statements keep the token bag but destroy the ordered shingle n-grams.
        let reordered_left = "def alpha(flag):\n    if flag:\n        return 1\n    while flag:\n        flag = False\n    return 0\n";
        let reordered_right = "def alpha(flag):\n    while flag:\n        flag = False\n    if flag:\n        return 1\n    return 0\n";
        let reordered = detect_with_options(
            &[
                input("a.py", reordered_left),
                input("b.py", reordered_right),
            ],
            &DetectOptions::default(),
            false,
        );
        assert_eq!(reordered.clusters, 0, "{reordered:?}");
    }

    #[test]
    fn lsh_candidates_find_a_near_pair_among_many_units() {
        let mut files = vec![
            input("src/near_a.py", NEAR_LEFT),
            input("src/near_b.py", NEAR_RIGHT),
        ];
        for index in 0..40 {
            let body = format!(
                "def filler_{index}(items):\n    result = []\n    for item in items:\n        if item > {index}:\n            result.append(item)\n        else:\n            result.append(item - {index})\n    return result\n"
            );
            files.push(input(&format!("src/filler_{index}.py"), &body));
        }
        let outcome = detect_with_options(&files, &DetectOptions::default(), false);
        let found = outcome.retained.iter().any(|cluster| {
            cluster.kind == "near"
                && cluster
                    .locations
                    .iter()
                    .any(|location| location.path == "src/near_a.py")
                && cluster
                    .locations
                    .iter()
                    .any(|location| location.path == "src/near_b.py")
        });
        assert!(found, "{outcome:?}");
    }

    #[test]
    fn engine_clusters_expose_roles_same_file_overlap_and_actionable() {
        let dup = "def add(a, b):\n    total = a + b\n    return total\n";
        let same_file_source = format!("{dup}\n{dup}");
        let same_file = detect_with_options(
            &[input("src/a.py", &same_file_source)],
            &DetectOptions::default(),
            false,
        );
        assert_eq!(same_file.engine_clusters.len(), 1, "{same_file:?}");
        let cluster = &same_file.engine_clusters[0];
        assert_eq!(cluster.kind, "exact");
        assert!(cluster.same_file);
        assert!(!cluster.actionable);
        assert_eq!(cluster.overlap_lines, 0);
        assert!(
            cluster
                .locations
                .iter()
                .all(|location| location.role == ROLE_PRODUCTION)
        );

        let across = detect_with_options(
            &[input("src/a.py", dup), input("tests/test_a.py", dup)],
            &DetectOptions::default(),
            false,
        );
        assert_eq!(across.engine_clusters.len(), 1, "{across:?}");
        let cluster = &across.engine_clusters[0];
        assert!(!cluster.same_file);
        assert!(cluster.actionable);
        assert_eq!(cluster.overlap_lines, 0);
        let roles: Vec<&str> = cluster
            .locations
            .iter()
            .map(|location| location.role)
            .collect();
        assert!(
            roles.contains(&ROLE_PRODUCTION) && roles.contains(&ROLE_TEST),
            "{roles:?}"
        );

        assert_eq!(
            cluster_overlap_lines(&[
                EngineLocation {
                    path: "a.py".to_owned(),
                    start_line: 1,
                    end_line: 5,
                    symbol: None,
                    role: ROLE_PRODUCTION,
                },
                EngineLocation {
                    path: "a.py".to_owned(),
                    start_line: 3,
                    end_line: 8,
                    symbol: None,
                    role: ROLE_PRODUCTION,
                },
            ]),
            3
        );
        assert_eq!(path_role("src/lib.rs"), ROLE_PRODUCTION);
        assert_eq!(path_role("tests/test_x.py"), ROLE_TEST);
        assert_eq!(path_role("web/app.spec.ts"), ROLE_TEST);
        assert_eq!(path_role("src/generated/x.py"), ROLE_GENERATED);
    }

    #[test]
    fn per_file_seed_accounting_and_sampling_are_consistent() {
        let dup = "def add(a, b):\n    total = a + b\n    return total\n";
        let files = vec![input("a.py", dup), input("b.py", dup)];
        let outcome = detect_with_options(&files, &DetectOptions::default(), false);
        assert!(outcome.sampling.exhaustive);
        assert_eq!(
            outcome.sampling.seeds_total, 2,
            "unused fallbacks are not counted as seeds"
        );
        assert_eq!(outcome.sampling.seeds_attempted, 2);
        assert_eq!(outcome.sampling.seeds_unattempted, 0);
        assert_eq!(outcome.units.seeds_attempted, 2);
        assert_eq!(outcome.units.per_file.len(), 2);
        assert!(
            outcome
                .units
                .per_file
                .iter()
                .all(|entry| entry.seeds_total == 1
                    && entry.seeds_attempted == 1
                    && entry.seeds_omitted == 0),
            "{:?}",
            outcome.units.per_file
        );
        assert_eq!(outcome.engine_clusters.len(), outcome.retained.len());

        // A script with no symbols uses its whole-file fallback seed.
        let script = "value = 1\nother = value + 2\nresult = other * 3\n";
        let scripts = vec![input("s1.py", script), input("s2.py", script)];
        let outcome = detect_with_options(&scripts, &DetectOptions::default(), false);
        assert_eq!(outcome.sampling.seeds_total, 2);
        assert_eq!(outcome.sampling.seeds_attempted, 2);
        assert_eq!(outcome.clusters, 1, "{outcome:?}");
        assert_eq!(outcome.retained[0].granularity, "file");
        assert!(
            outcome
                .units
                .per_file
                .iter()
                .all(|entry| entry.seeds_total == 1 && entry.seeds_attempted == 1)
        );

        let truncated = detect_with_options(&files, &DetectOptions::default(), true);
        assert!(
            !truncated.sampling.exhaustive,
            "a walk cap makes sampling non-exhaustive"
        );
    }

    #[test]
    fn shingle_budgets_are_separate_and_partial_retention_keeps_units() {
        let source = "def long_function(items):\n    total = 0\n    for item in items:\n        if item > 0:\n            total = total + item\n        else:\n            total = total - item\n    return total\n";
        let seed = Seed {
            start_line: 1,
            end_line: 8,
            symbol: Some("long_function".to_owned()),
            scope: UnitScope::Symbol,
            token_language: None,
        };
        let lines: Vec<&str> = source.lines().collect();
        let mut reasons = BTreeSet::new();
        let mut counters = EngineCounters::default();
        let mut budgets = ShingleBudgets::new();
        let full = build_unit(
            "a.py",
            &lines,
            CodeLanguage::Python,
            &seed,
            &DetectOptions::default(),
            &mut reasons,
            &mut counters,
            &mut budgets,
        )
        .expect("unit");
        assert!(full.shingles.len() > 3, "{}", full.shingles.len());

        let mut budgets = ShingleBudgets {
            symbol_used: MAX_SYMBOL_SHINGLES - 3,
            symbol_cap: MAX_SYMBOL_SHINGLES,
            block_used: 0,
            block_cap: MAX_BLOCK_SHINGLES,
        };
        let mut reasons = BTreeSet::new();
        let mut counters = EngineCounters::default();
        let partial = build_unit(
            "a.py",
            &lines,
            CodeLanguage::Python,
            &seed,
            &DetectOptions::default(),
            &mut reasons,
            &mut counters,
            &mut budgets,
        )
        .expect("partial unit");
        assert_eq!(partial.shingles.len(), 3);
        assert_eq!(
            partial.shingles_truncated,
            u64::try_from(full.shingles.len() - 3).unwrap_or(u64::MAX)
        );
        assert!(reasons.contains(&DuplicationTruncationReason::ShingleCap));
        assert_eq!(counters.shingles_dropped, partial.shingles_truncated);
        assert_eq!(partial.minhash.len(), MINHASH_FUNCTIONS);
        // The block budget is independent of the exhausted symbol budget.
        assert_eq!(budgets.retain(UnitScope::Block, 5), (5, 0));

        let mut fresh = ShingleBudgets::new();
        assert_eq!(
            fresh.retain(UnitScope::Symbol, MAX_SYMBOL_SHINGLES + 5),
            (MAX_SYMBOL_SHINGLES, 5)
        );
        assert_eq!(fresh.retain(UnitScope::Block, 10), (10, 0));
    }

    #[test]
    fn seed_priority_prefers_production_then_larger_spans() {
        let big_prod = Seed {
            start_line: 1,
            end_line: 50,
            symbol: Some("big".to_owned()),
            scope: UnitScope::Symbol,
            token_language: None,
        };
        let small_prod = Seed {
            start_line: 1,
            end_line: 10,
            symbol: Some("small".to_owned()),
            scope: UnitScope::Symbol,
            token_language: None,
        };
        let big_test = Seed {
            start_line: 1,
            end_line: 100,
            symbol: Some("test".to_owned()),
            scope: UnitScope::Symbol,
            token_language: None,
        };
        assert_eq!(
            compare_seed_priority("src/a.py", &big_prod, "tests/a.py", &big_test),
            Ordering::Less
        );
        assert_eq!(
            compare_seed_priority("src/a.py", &big_prod, "src/a.py", &small_prod),
            Ordering::Less
        );
        let seeds = vec![small_prod, big_prod];
        assert_eq!(ordered_seed_indices(&seeds), vec![1, 0]);
    }

    #[test]
    fn cluster_id_is_stable_across_line_moves() {
        let source = "def add(a, b):\n    total = a + b\n    return total\n";
        let moved = format!("\n\n\n{source}");
        let base = detect_with_options(
            &[input("a.py", source), input("b.py", source)],
            &DetectOptions::default(),
            false,
        );
        let shifted = detect_with_options(
            &[input("a.py", &moved), input("b.py", source)],
            &DetectOptions::default(),
            false,
        );
        assert_eq!(base.retained.len(), 1, "{base:?}");
        assert_eq!(shifted.retained.len(), 1, "{shifted:?}");
        assert_eq!(base.retained[0].cluster_id, shifted.retained[0].cluster_id);
        assert_ne!(
            base.retained[0].locations[0].start_line,
            shifted.retained[0].locations[0].start_line
        );
    }

    fn engine_cluster_fixture(
        id: &str,
        kind: &'static str,
        actionable: bool,
        similarity: u16,
        locations: Vec<EngineLocation>,
    ) -> EngineCluster {
        let locations_total = locations.len();
        EngineCluster {
            cluster_id: id.to_owned(),
            kind,
            language: "Python",
            tokens: 10,
            lines: 5,
            similarity,
            similarity_metric: if kind == "near" {
                NEAR_METRIC_ID
            } else {
                "content_identity"
            },
            min_pairwise_similarity_bp: similarity,
            granularity: "symbol",
            same_file: !actionable,
            overlap_lines: 0,
            actionable,
            locations_total,
            locations_omitted: 0,
            locations,
        }
    }

    fn report_cluster_fixture(
        id: &str,
        kind: &str,
        similarity: u16,
        locations: Vec<DuplicationLocation>,
    ) -> DuplicationCluster {
        let locations_total = locations.len();
        DuplicationCluster {
            cluster_id: id.to_owned(),
            kind: kind.to_owned(),
            language: "Python".to_owned(),
            tokens: 10,
            lines: 5,
            similarity,
            similarity_metric: if kind == "near" {
                NEAR_METRIC_ID.to_owned()
            } else {
                "content_identity".to_owned()
            },
            granularity: "symbol".to_owned(),
            same_file: false,
            overlap_lines: 0,
            min_pairwise_similarity_bp: similarity,
            actionable: locations
                .iter()
                .any(|location| location.role == ROLE_PRODUCTION),
            locations_total,
            locations_omitted: 0,
            locations,
        }
    }

    fn engine_location(path: &str, role: &'static str) -> EngineLocation {
        EngineLocation {
            path: path.to_owned(),
            start_line: 1,
            end_line: 5,
            symbol: Some("f".to_owned()),
            role,
        }
    }

    fn report_location(path: &str) -> DuplicationLocation {
        DuplicationLocation {
            path: path.to_owned(),
            start_line: 1,
            end_line: 5,
            symbol: Some("f".to_owned()),
            role: path_role(path).to_owned(),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one ranking fixture table exercises every bucket.
    fn inline_ranking_includes_actionable_near_before_non_actionable_exact() {
        let prod = vec![
            engine_location("src/a.py", ROLE_PRODUCTION),
            engine_location("src/b.py", ROLE_PRODUCTION),
        ];
        let test = vec![
            engine_location("tests/test_a.py", ROLE_TEST),
            engine_location("tests/test_b.py", ROLE_TEST),
        ];
        let exact_prod =
            engine_cluster_fixture("c-exact-prod", "exact", true, 10_000, prod.clone());
        let near_low = engine_cluster_fixture("c-near-low", "near", true, 6_600, prod.clone());
        let near_high = engine_cluster_fixture("c-near-high", "near", true, 9_000, prod);
        let exact_test = engine_cluster_fixture("c-exact-test", "exact", false, 10_000, test);
        let retained = vec![exact_test, near_low, exact_prod, near_high.clone()];
        let mut reasons = BTreeSet::new();
        let items = project_engine_inline_items(&retained, &mut reasons);
        let ids: Vec<&str> = items.iter().map(|item| item.cluster_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["c-exact-prod", "c-near-high", "c-near-low", "c-exact-test"]
        );
        assert!(reasons.is_empty());

        // Actionable near outranks 30 non-actionable exact clusters for the top-30 inline list.
        let mut many: Vec<EngineCluster> = (0..30)
            .map(|index| {
                engine_cluster_fixture(
                    &format!("c-nonactionable-{index}"),
                    "exact",
                    false,
                    10_000,
                    vec![
                        engine_location("tests/test_a.py", ROLE_TEST),
                        engine_location("tests/test_b.py", ROLE_TEST),
                    ],
                )
            })
            .collect();
        many.push(near_high);
        let items = project_engine_inline_items(&many, &mut reasons);
        assert_eq!(items.len(), MAX_DUPLICATION_CLUSTERS);
        assert_eq!(items[0].cluster_id, "c-near-high");

        // The legacy projection ranks DuplicationCluster values the same way.
        let report = vec![
            report_cluster_fixture(
                "r-exact-test",
                "exact",
                10_000,
                vec![
                    report_location("tests/test_a.py"),
                    report_location("tests/test_b.py"),
                ],
            ),
            report_cluster_fixture(
                "r-near-prod",
                "near",
                8_000,
                vec![report_location("src/a.py"), report_location("src/b.py")],
            ),
            report_cluster_fixture(
                "r-exact-prod",
                "exact",
                10_000,
                vec![report_location("src/a.py"), report_location("src/b.py")],
            ),
        ];
        let mut reasons = BTreeSet::new();
        let items = project_inline_items(&report, &mut reasons);
        let ids: Vec<&str> = items.iter().map(|item| item.cluster_id.as_str()).collect();
        assert_eq!(ids, vec!["r-exact-prod", "r-near-prod", "r-exact-test"]);
    }

    fn test_unit(
        scope: UnitScope,
        path: &str,
        start_line: u32,
        end_line: u32,
        symbol: &str,
    ) -> Unit {
        Unit {
            scope,
            path: path.to_owned(),
            start_line,
            end_line,
            symbol: Some(symbol.to_owned()),
            language: CodeLanguage::Python,
            lines: end_line.saturating_sub(start_line).saturating_add(1),
            tokens: 20,
            exact_hash: 1,
            normalized_hash: 1,
            shingles: vec![1, 2],
            index_keys: Vec::new(),
            minhash: vec![0; MINHASH_FUNCTIONS],
            shingles_truncated: 0,
            stable_id: String::new(),
        }
    }

    #[test]
    fn html_and_css_paths_are_supported_languages() {
        for path in [
            "templates/index.html",
            "page.htm",
            "card.jinja",
            "card.jinja2",
            "card.j2",
            "styles/app.css",
            "src/App.svelte",
            "migrations/0001_create_users.sql",
        ] {
            assert!(supports_path(path), "{path} must be supported");
            assert!(
                CodeLanguage::from_path(path).is_some_and(CodeLanguage::is_local_extracted),
                "{path} must use the local extractor"
            );
        }
        assert_eq!(CodeLanguage::from_path("a.html"), Some(CodeLanguage::Html));
        assert_eq!(CodeLanguage::from_path("a.j2"), Some(CodeLanguage::Html));
        assert_eq!(CodeLanguage::from_path("a.css"), Some(CodeLanguage::Css));
        assert_eq!(
            CodeLanguage::from_path("a.svelte"),
            Some(CodeLanguage::Svelte)
        );
        assert_eq!(CodeLanguage::from_path("a.sql"), Some(CodeLanguage::Sql));
        assert_eq!(CodeLanguage::Html.name(), "HTML");
        assert_eq!(CodeLanguage::Css.name(), "CSS");
        assert_eq!(CodeLanguage::Svelte.name(), "Svelte");
        assert_eq!(CodeLanguage::Sql.name(), "SQL");
        assert_eq!(CodeLanguage::from_path("a.scss"), None);
        assert!(!supports_path("a.scss"));
        assert!(!supports_path("README.md"));
    }

    #[test]
    fn svelte_script_style_and_markup_units_are_local_clusters() {
        let left = "<script lang=\"ts\">\n  // alpha comment\n  export let items = [];\n  const total = items.reduce((acc, item) => acc + item.price, 0);\n  return total;\n</script>\n\n<style>\n  .card { padding: 12px 16px; border: 1px solid #ddd; }\n  .title { color: #333; font-weight: 600; }\n</style>\n\n<section class=\"panel\">\n  <p>Static summary content</p>\n</section>\n";
        let right = "<script>\n  export let rows = [];\n  const sum = rows.reduce((carry, row) => carry + row.price, 0);\n  return sum;\n</script>\n\n<style>\n  .card { padding: 12px 16px; border: 1px solid #ddd; }\n  .title { color: #333; font-weight: 600; }\n</style>\n\n<section class=\"panel\">\n  <p>Static summary content</p>\n</section>\n";
        let report = detect(
            &[input("src/a.svelte", left), input("src/b.svelte", right)],
            false,
        );
        let script = report
            .items
            .iter()
            .find(|cluster| {
                cluster.kind == "normalized"
                    && cluster.language == "Svelte"
                    && cluster.granularity == "symbol"
                    && cluster
                        .locations
                        .iter()
                        .all(|location| location.symbol.as_deref() == Some("script"))
            })
            .unwrap_or_else(|| panic!("no normalized Svelte script cluster: {report:?}"));
        assert_eq!(script.locations.len(), 2);
        for symbol in ["style", "section"] {
            let cluster = report
                .items
                .iter()
                .find(|cluster| {
                    cluster.kind == "exact"
                        && cluster.language == "Svelte"
                        && cluster.granularity == "symbol"
                        && cluster
                            .locations
                            .iter()
                            .all(|location| location.symbol.as_deref() == Some(symbol))
                })
                .unwrap_or_else(|| panic!("no exact Svelte {symbol} cluster: {report:?}"));
            assert_eq!(cluster.locations.len(), 2);
        }
    }

    #[test]
    fn svelte_static_single_line_tag_markup_is_not_emitted() {
        let source = "<div class=\"page\">\n  <p class=\"muted\">Loading…</p>\n  <span class=\"muted\">—</span>\n  <td class=\"r\">12</td>\n  <button class=\"btn\" type=\"button\">Save</button>\n</div>\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
        let symbols: Vec<Option<&str>> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| seed.symbol.as_deref())
            .collect();
        for tag in ["p", "span", "td", "button"] {
            assert!(
                !symbols.contains(&Some(tag)),
                "static single-line <{tag}> must not be emitted: {symbols:?}"
            );
        }
        assert!(
            symbols.contains(&Some("div")),
            "multi-line container stays an element unit: {symbols:?}"
        );
    }

    #[test]
    fn svelte_single_line_text_interpolation_is_emitted() {
        let source = "<div class=\"chat\">\n  <span class=\"sk-sender\">{you ? customerName : agentName}</span>\n  <time class=\"sk-ts\">{formatTime(m.at, lang)}</time>\n  <span class=\"onto-pill\">{SCOPE_LABEL[entity.scope] ?? entity.scope}</span>\n  <p class=\"muted\">{t('common.loading')}</p>\n</div>\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
        let seeds: Vec<(Option<&str>, u32, u32)> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| (seed.symbol.as_deref(), seed.start_line, seed.end_line))
            .collect();
        for (tag, line) in [("span", 2), ("time", 3), ("span", 4), ("p", 5)] {
            assert!(
                seeds.iter().any(|&(symbol, start, end)| symbol == Some(tag)
                    && start == line
                    && end == line),
                "single-line text interpolation <{tag}> on line {line} must be emitted: {seeds:?}"
            );
        }
    }

    #[test]
    fn svelte_quoted_attribute_interpolation_is_emitted() {
        let source = "<div class=\"page\">\n  <span class=\"onto-pill {entity.scope}\">Static</span>\n</div>\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
        let seeds: Vec<(Option<&str>, u32, u32)> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| (seed.symbol.as_deref(), seed.start_line, seed.end_line))
            .collect();
        assert!(
            seeds
                .iter()
                .any(|&(symbol, start, end)| symbol == Some("span") && start == 2 && end == 2),
            "quoted-attribute interpolation <span> must be emitted: {seeds:?}"
        );
    }

    #[test]
    fn svelte_shorthand_attribute_is_emitted() {
        let source = "<div class=\"page\">\n  <p class=\"field\" {id}>Static</p>\n</div>\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
        let seeds: Vec<(Option<&str>, u32, u32)> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| (seed.symbol.as_deref(), seed.start_line, seed.end_line))
            .collect();
        assert!(
            seeds
                .iter()
                .any(|&(symbol, start, end)| symbol == Some("p") && start == 2 && end == 2),
            "shorthand-attribute <p> must be emitted: {seeds:?}"
        );
    }

    #[test]
    fn svelte_elements_with_bindings_and_directives_are_emitted() {
        let source = "<div class=\"page\">\n  <textarea rows=\"1\" bind:value={text}></textarea>\n  <button class=\"btn\" onclick={save}>Save</button>\n  <span class=\"state\" class:active={on}>State</span>\n  <div data-id={id}>Row</div>\n  <button class=\"btn\" on:click={legacy}>Legacy</button>\n  <div class=\"slot\">{@render children()}</div>\n</div>\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
        let seeds: Vec<(Option<&str>, u32, u32)> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| (seed.symbol.as_deref(), seed.start_line, seed.end_line))
            .collect();
        for (tag, line) in [
            ("textarea", 2),
            ("button", 3),
            ("span", 4),
            ("div", 5),
            ("button", 6),
            ("div", 7),
        ] {
            assert!(
                seeds.iter().any(|&(symbol, start, end)| symbol == Some(tag)
                    && start == line
                    && end == line),
                "dynamic <{tag}> on line {line} must be emitted: {seeds:?}"
            );
        }
    }

    #[test]
    fn svelte_script_and_style_blocks_survive_the_static_markup_filter() {
        let source = "<script lang=\"ts\">\n  const total = items.length;\n</script>\n<style>\n  .card { color: red; }\n</style>\n<div class=\"page\">\n  <span class=\"muted\">—</span>\n</div>\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
        for block in ["script", "style"] {
            assert!(
                extraction
                    .symbol_seeds
                    .iter()
                    .any(|seed| seed.symbol.as_deref() == Some(block)
                        && seed.token_language.is_some()),
                "symbol {block} block must be emitted: {:?}",
                extraction.symbol_seeds
            );
            assert!(
                extraction
                    .block_seeds
                    .iter()
                    .any(|seed| seed.symbol.as_deref() == Some(block)),
                "block {block} block must be emitted: {:?}",
                extraction.block_seeds
            );
        }
        assert!(
            extraction
                .symbol_seeds
                .iter()
                .all(|seed| seed.symbol.as_deref() != Some("span")),
            "static span still filtered: {:?}",
            extraction.symbol_seeds
        );
    }

    fn svelte_single_line_seeds(source: &str) -> Vec<(Option<String>, u32, u32)> {
        let extraction = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
        extraction
            .symbol_seeds
            .into_iter()
            .map(|seed| (seed.symbol, seed.start_line, seed.end_line))
            .collect()
    }

    fn assert_svelte_single_line_emitted(source: &str, expected: &[(&str, u32)]) {
        let seeds = svelte_single_line_seeds(source);
        for &(tag, line) in expected {
            assert!(
                seeds
                    .iter()
                    .any(|(symbol, start, end)| symbol.as_deref() == Some(tag)
                        && *start == line
                        && *end == line),
                "single-line <{tag}> on line {line} must be emitted: {seeds:?}"
            );
        }
    }

    #[test]
    fn svelte_attribute_mustache_with_same_delimiter_quotes_is_emitted() {
        let source = "<div class=\"page\">\n  <span class=\"x {a ? \"b\" : \"c\"}\">Text</span>\n  <span class=\"x {c === '\"' ? 'a' : 'b'}\">Text</span>\n  <span class='x {a ? \"b\" : \"c\"}'>Text</span>\n  <span class=\"x {find('}')}\">Text</span>\n</div>\n";
        assert_svelte_single_line_emitted(
            source,
            &[("span", 2), ("span", 3), ("span", 4), ("span", 5)],
        );
        for open in [
            "<span class=\"x {a ? \"b\" : \"c\"}\">",
            "<span class=\"x {c === '\"' ? 'a' : 'b'}\">",
            "<span class='x {a ? \"b\" : \"c\"}'>",
            "<span class=\"x {find('}')}\">",
        ] {
            assert!(
                svelte_open_tag_is_dynamic(open),
                "open tag with same-delimiter quotes in attribute mustache is dynamic: {open}"
            );
        }
    }

    #[test]
    fn svelte_backslash_before_brace_is_not_an_escape() {
        let source = "<div class=\"page\">\n  <div class=\"x\">\\{@render children()}</div>\n  <span class=\"x\">C:\\{path}</span>\n</div>\n";
        assert_svelte_single_line_emitted(source, &[("div", 2), ("span", 3)]);
        assert!(svelte_content_is_dynamic("\\{@render children()}"));
        assert!(svelte_content_is_dynamic("C:\\{path}"));
    }

    #[test]
    fn svelte_stray_open_brace_does_not_hide_later_mustache() {
        let source = "<div class=\"page\">\n  <span class=\"x\">{ stray {value}</span>\n  <span class=\"x { stray {value}\">Text</span>\n  <span class=\"x\">{ stray {value} tail</span>\n  <span class=\"x { stray {value} tail\">Text</span>\n</div>\n";
        assert_svelte_single_line_emitted(
            source,
            &[("span", 2), ("span", 3), ("span", 4), ("span", 5)],
        );
        assert!(svelte_content_is_dynamic("{ stray {value}"));
        assert!(svelte_open_tag_is_dynamic(
            "<span class=\"x { stray {value}\">"
        ));
        assert!(svelte_content_is_dynamic("{ stray {value} tail"));
        assert!(svelte_open_tag_is_dynamic(
            "<span class=\"x { stray {value} tail\">"
        ));
        assert!(!svelte_mustache_at(b"{a{b}", 0));
        assert!(svelte_mustache_at(b"{a{b}}", 0));
    }

    #[test]
    fn svelte_nested_and_quoted_braces_are_dynamic() {
        let source = "<div class=\"page\">\n  <span class=\"x\">{format({a: {b: 1}})}</span>\n  <span class=\"x\">{find(\"}\")}</span>\n  <span class=\"x\">{find('{')}</span>\n  <span class=\"x\">{a ? \"opposite ' quote\" : 'opposite \" quote'}</span>\n</div>\n";
        assert_svelte_single_line_emitted(
            source,
            &[("span", 2), ("span", 3), ("span", 4), ("span", 5)],
        );
        assert!(svelte_content_is_dynamic("{format({a: {b: 1}})}"));
        assert!(svelte_content_is_dynamic("{find(\"}\")}"));
        assert!(svelte_content_is_dynamic(
            "{a ? \"opposite ' quote\" : 'opposite \" quote'}"
        ));
    }

    #[test]
    fn svelte_block_constructs_in_content_are_dynamic() {
        let source = "<div class=\"page\">\n  <span class=\"x\">{#if on}A{/if}</span>\n  <span class=\"x\">{#if on}A{:else}B{/if}</span>\n  <span class=\"x\">{#each items as item}{item}{/each}</span>\n</div>\n";
        assert_svelte_single_line_emitted(source, &[("span", 2), ("span", 3), ("span", 4)]);
        assert!(svelte_content_is_dynamic("{#if on}A{/if}"));
        assert!(svelte_content_is_dynamic("{:else}"));
        assert!(svelte_content_is_dynamic("{/if}"));
    }

    #[test]
    fn svelte_malformed_markup_does_not_hang() {
        for open in [
            "<span class=\"x {a ? \"b\" : \"c\"}\">",
            "<span class=\"x {c === '\"' ? 'a' : 'b'}\">",
            "<span class=\"x \"stray\">",
            "<span = \"x\">",
            "<span \"",
            "<span class=\"unterminated {a>",
            "<span {{{>",
            "<span a={unclosed>",
            "<span class='x {a ? \"b' : 'c\">",
        ] {
            let _ = svelte_open_tag_is_dynamic(open);
        }
        for content in ["{", "{a{b}", "C:\\{", "{#if", "{{{{", "\"{"] {
            let _ = svelte_content_is_dynamic(content);
        }
        let source = "<div class=\"page\">\n  <span class=\"x {a ? \"b\">Text</span>\n  <p class=\"m\">{after}</p>\n</div>\n";
        let _ = local_seed_extraction(source, CodeLanguage::Svelte, 100, 100);
    }

    #[test]
    fn html_quoted_attribute_brace_and_apostrophe_still_emits_element() {
        for source in [
            "<div title=\"a { b'\" class=\"x\">it's }</div>\n",
            "<div title='a { b' class=\"x\">it's a } b</div>\n",
        ] {
            let extraction = local_seed_extraction(source, CodeLanguage::Html, 100, 100);
            assert!(
                extraction
                    .symbol_seeds
                    .iter()
                    .any(|seed| seed.symbol.as_deref() == Some("div")),
                "HTML/Jinja element must be emitted for {source:?}: {:?}",
                extraction.symbol_seeds
            );
        }
    }

    #[test]
    fn html_static_single_line_marked_markup_is_still_emitted() {
        let source = "<div class=\"page\">\n  <span class=\"muted\">—</span>\n</div>\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Html, 100, 100);
        assert!(
            extraction
                .symbol_seeds
                .iter()
                .any(|seed| seed.symbol.as_deref() == Some("span")),
            "HTML/Jinja extraction is unchanged: {:?}",
            extraction.symbol_seeds
        );
    }

    #[test]
    fn duplicate_sql_statements_split_on_top_level_semicolons() {
        let source = "-- leading; comment\nCREATE TABLE users (\n  id BIGINT PRIMARY KEY,\n  note TEXT DEFAULT 'a; b'' c'\n);\n/* block; comment */\nINSERT INTO audit VALUES ('x; y'' z', \"odd; name\");\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Sql, 100, 100);
        assert_eq!(
            extraction.symbol_seeds.len(),
            2,
            "expected two statements: {:?}",
            extraction.symbol_seeds
        );
        assert_eq!(extraction.block_seeds.len(), 2);
        let spans: Vec<(u32, u32)> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| (seed.start_line, seed.end_line))
            .collect();
        assert_eq!(spans, vec![(1, 5), (6, 7)]);
        let symbols: Vec<Option<String>> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| seed.symbol.clone())
            .collect();
        assert_eq!(
            symbols,
            vec![
                Some("CREATE TABLE users (".to_string()),
                Some("INSERT INTO audit VALUES ('x; y'' z', \"odd; name\")".to_string()),
            ],
            "statement labels must skip leading comment lines"
        );
    }

    #[test]
    fn sql_dollar_quoted_bodies_stay_one_statement() {
        let source = "-- create function\nDO $$\nBEGIN\n  PERFORM 1;\n  PERFORM 2;\nEND $$;\n/* second */\nCREATE FUNCTION f() RETURNS int LANGUAGE sql AS $body$SELECT 1$body$;\n";
        let extraction = local_seed_extraction(source, CodeLanguage::Sql, 100, 100);
        assert_eq!(
            extraction.symbol_seeds.len(),
            2,
            "dollar-quoted bodies must not split on inner semicolons: {:?}",
            extraction.symbol_seeds
        );
        let spans: Vec<(u32, u32)> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| (seed.start_line, seed.end_line))
            .collect();
        assert_eq!(spans, vec![(1, 6), (7, 8)]);
        let symbols: Vec<Option<String>> = extraction
            .symbol_seeds
            .iter()
            .map(|seed| seed.symbol.clone())
            .collect();
        assert_eq!(
            symbols,
            vec![
                Some("DO $$".to_string()),
                Some(
                    "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS $body$SELECT 1$body$"
                        .to_string()
                ),
            ]
        );
    }

    #[test]
    fn dollar_quoted_sql_bodies_tokenize_as_literals() {
        let left = "DO $$\nBEGIN\n  PERFORM 1;\nEND $$;\n";
        let right = "DO $body$\nBEGIN\n  PERFORM 2;\nEND $body$;\n";
        let options = DetectOptions {
            min_tokens: 3,
            block_min_tokens: 3,
            block_min_lines: 1,
            ..DetectOptions::default()
        };
        let outcome = detect_with_options(
            &[input("sql/a.sql", left), input("sql/b.sql", right)],
            &options,
            false,
        );
        assert!(
            outcome.retained.iter().any(|cluster| {
                cluster.language == "SQL"
                    && matches!(cluster.kind.as_str(), "exact" | "normalized")
                    && cluster.locations.len() == 2
            }),
            "expected a SQL cluster across dollar-quoted bodies: {:?}",
            outcome.retained
        );
    }

    #[test]
    fn renamed_sql_statement_with_comments_and_literals_is_normalized() {
        let left = "SELECT alpha.id, alpha.name\nFROM accounts AS alpha\nWHERE alpha.status = 'active' AND alpha.note <> 'it''s; fine';\n";
        let right = "-- different; comment\nSELECT beta.id, beta.name\nFROM accounts AS beta\nWHERE beta.status = 'pending' AND beta.note <> 'other''s; okay';\n";
        let report = detect(
            &[input("sql/a.sql", left), input("sql/b.sql", right)],
            false,
        );
        let cluster = report
            .items
            .iter()
            .find(|cluster| {
                cluster.kind == "normalized"
                    && cluster.language == "SQL"
                    && cluster.granularity == "symbol"
            })
            .unwrap_or_else(|| panic!("no normalized SQL cluster: {report:?}"));
        assert_eq!(cluster.locations.len(), 2);
        assert_eq!(cluster.locations[0].path, "sql/a.sql");
        assert_eq!(cluster.locations[1].path, "sql/b.sql");
    }

    #[test]
    fn svelte_and_sql_produce_block_clusters_for_granularity_both() {
        let svelte_left = "<div class=\"card\">\n  Intro text for alpha card\n  <ul>\n    <li>Alpha</li>\n    <li>Beta</li>\n  </ul>\n</div>\n";
        let svelte_right = "<section id=\"panel\" data-role=\"list\">\n  Intro text for alpha card\n  <ul>\n    <li>Alpha</li>\n    <li>Beta</li>\n  </ul>\n</section>\n";
        let sql = "SELECT alpha, beta, gamma FROM records WHERE active = 1;\n";
        let options = DetectOptions {
            granularity: GranularitySelection {
                symbol: true,
                block: true,
            },
            block_min_tokens: 10,
            block_min_lines: 1,
            kinds: KindSelection {
                exact: true,
                normalized: true,
                near: false,
            },
            ..DetectOptions::default()
        };
        let files = vec![
            input("a.svelte", svelte_left),
            input("b.svelte", svelte_right),
            input("a.sql", sql),
            input("b.sql", sql),
        ];
        let outcome = detect_with_options(&files, &options, false);
        assert!(
            outcome.units.block_collected >= 4,
            "expected Svelte and SQL block units: {:?}",
            outcome.units
        );
        let block = outcome
            .retained
            .iter()
            .find(|cluster| {
                cluster.granularity == "block"
                    && cluster.language == "Svelte"
                    && cluster.locations.len() == 2
            })
            .unwrap_or_else(|| panic!("no Svelte block cluster: {:?}", outcome.retained));
        assert!(
            matches!(block.kind.as_str(), "exact" | "normalized"),
            "{block:?}"
        );
        let sql_cluster = outcome
            .retained
            .iter()
            .find(|cluster| {
                cluster.granularity == "symbol"
                    && cluster.language == "SQL"
                    && cluster.locations.len() == 2
            })
            .unwrap_or_else(|| panic!("no SQL symbol cluster: {:?}", outcome.retained));
        assert_eq!(sql_cluster.kind, "exact");
    }

    #[test]
    fn exact_jinja_macro_pair_is_an_exact_html_cluster() {
        let source = "{% macro card(title, items) %}\n  <div class=\"card\">\n    <h2>{{ title }}</h2>\n    {% for item in items %}\n      <span>{{ item.name }}</span>\n    {% endfor %}\n  </div>\n{% endmacro %}\n";
        let report = detect(
            &[
                input("templates/a.jinja", source),
                input("templates/b.jinja2", source),
            ],
            false,
        );
        let cluster = report
            .items
            .iter()
            .find(|cluster| {
                cluster.kind == "exact"
                    && cluster.language == "HTML"
                    && cluster.granularity == "symbol"
                    && cluster
                        .locations
                        .iter()
                        .any(|location| location.symbol.as_deref() == Some("card"))
            })
            .unwrap_or_else(|| panic!("no exact Jinja macro cluster: {report:?}"));
        assert_eq!(cluster.locations.len(), 2);
        assert!(
            cluster
                .locations
                .iter()
                .all(|location| location.symbol.as_deref() == Some("card")),
            "{cluster:?}"
        );
    }

    #[test]
    fn renamed_html_element_pair_is_a_normalized_cluster() {
        let left = "<div class=\"panel\" data-role=\"summary\">\n  <h2>{{ user.name }}</h2>\n  <p>Total: {{ total }}</p>\n</div>\n";
        let right = "<div class=\"card\" data-kind=\"detail\">\n  <h2>{{ item.label }}</h2>\n  <p>Amount: {{ sum }}</p>\n</div>\n";
        let report = detect(&[input("a.html", left), input("b.html", right)], false);
        let cluster = report
            .items
            .iter()
            .find(|cluster| {
                cluster.kind == "normalized"
                    && cluster.language == "HTML"
                    && cluster.granularity == "symbol"
                    && cluster
                        .locations
                        .iter()
                        .all(|location| location.symbol.as_deref() == Some("div"))
            })
            .unwrap_or_else(|| panic!("no normalized HTML element cluster: {report:?}"));
        assert_eq!(cluster.locations.len(), 2);
        let paths: Vec<&str> = cluster
            .locations
            .iter()
            .map(|location| location.path.as_str())
            .collect();
        assert_eq!(paths, vec!["a.html", "b.html"]);
    }

    #[test]
    fn duplicate_css_rule_is_an_exact_css_cluster() {
        let css = ".card {\n  color: #333;\n  padding: 12px 16px;\n  border-radius: 4px;\n}\n";
        let report = detect(&[input("a.css", css), input("b.css", css)], false);
        let cluster = report
            .items
            .iter()
            .find(|cluster| {
                cluster.kind == "exact"
                    && cluster.language == "CSS"
                    && cluster.granularity == "symbol"
                    && cluster
                        .locations
                        .iter()
                        .all(|location| location.symbol.as_deref() == Some(".card"))
            })
            .unwrap_or_else(|| panic!("no exact CSS rule cluster: {report:?}"));
        assert_eq!(cluster.locations.len(), 2);
        assert_eq!(cluster.locations[0].start_line, 1);
        assert_eq!(cluster.locations[0].end_line, 5);
    }

    #[test]
    fn html_and_css_produce_block_clusters_for_granularity_both() {
        let css_left = "a {\n  color: red;\n  padding: 8px;\n  margin: 4px;\n}\n";
        let css_right = "#b {\n  color: red;\n  padding: 8px;\n  margin: 4px;\n}\n";
        let html_left = "<div class=\"card\">\n  Intro text for alpha card\n  <ul>\n    <li>Alpha</li>\n    <li>Beta</li>\n  </ul>\n</div>\n";
        let html_right = "<section id=\"panel\" data-role=\"list\">\n  Intro text for alpha card\n  <ul>\n    <li>Alpha</li>\n    <li>Beta</li>\n  </ul>\n</section>\n";
        let options = DetectOptions {
            granularity: GranularitySelection {
                symbol: true,
                block: true,
            },
            block_min_tokens: 10,
            block_min_lines: 1,
            kinds: KindSelection {
                exact: true,
                normalized: true,
                near: false,
            },
            ..DetectOptions::default()
        };
        let files = vec![
            input("a.css", css_left),
            input("b.css", css_right),
            input("a.html", html_left),
            input("b.html", html_right),
        ];
        let outcome = detect_with_options(&files, &options, false);
        assert!(
            outcome.units.block_collected >= 2,
            "expected CSS and HTML block units: {:?}",
            outcome.units
        );
        for language in ["CSS", "HTML"] {
            let block = outcome
                .retained
                .iter()
                .find(|cluster| {
                    cluster.granularity == "block"
                        && cluster.language == language
                        && cluster.locations.len() == 2
                })
                .unwrap_or_else(|| {
                    panic!("no block cluster for {language}: {:?}", outcome.retained)
                });
            assert!(
                matches!(block.kind.as_str(), "exact" | "normalized"),
                "{block:?}"
            );
        }
    }

    #[test]
    fn exhaustive_discovery_counts_html_jinja_and_css_files() {
        let files = vec![
            input(
                "templates/a.jinja",
                "{% macro m(x) %}\n<p>{{ x }}</p>\n{% endmacro %}\n",
            ),
            input("templates/b.html", "<div><span>hi</span></div>\n"),
            input(
                "styles/c.css",
                ".card {\n  color: red;\n  padding: 8px;\n  margin: 4px;\n}\n",
            ),
            input("src/d.py", "def f(x):\n    return x + 1\n"),
            input(
                "src/e.svelte",
                "<script>\n  const total = items.length;\n</script>\n<section class=\"panel\">\n  <p>{total}</p>\n</section>\n",
            ),
            input(
                "sql/f.sql",
                "SELECT id, email FROM users WHERE active = 1;\n",
            ),
        ];
        let options = DetectOptions {
            mode: DuplicationMode::Exhaustive,
            kinds: KindSelection {
                exact: false,
                normalized: false,
                near: false,
            },
            ..DetectOptions::default()
        };
        let outcome = detect_with_options(&files, &options, false);
        assert_eq!(outcome.files_analyzed, 6, "{:?}", outcome.units);
        let paths: Vec<&str> = outcome
            .units
            .per_file
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                "sql/f.sql",
                "src/d.py",
                "src/e.svelte",
                "styles/c.css",
                "templates/a.jinja",
                "templates/b.html"
            ]
        );
        for entry in &outcome.units.per_file {
            assert!(entry.seeds_total >= 1, "{entry:?}");
            assert_eq!(entry.seeds_attempted, entry.seeds_total, "{entry:?}");
        }
        let seeds_total: u64 = outcome
            .units
            .per_file
            .iter()
            .map(|entry| entry.seeds_total)
            .sum();
        assert_eq!(
            outcome.discovery.enumeration.units_total, seeds_total,
            "{:?}",
            outcome.discovery.enumeration
        );
        assert!(outcome.discovery.complete, "{:?}", outcome.discovery);
        assert!(outcome.units.collected >= 1);
    }

    #[test]
    fn near_block_spans_inside_any_symbol_unit_are_pruned() {
        let units = vec![
            test_unit(UnitScope::Symbol, "a.py", 1, 20, "f"),
            test_unit(UnitScope::Symbol, "b.py", 1, 20, "g"),
            test_unit(UnitScope::Block, "a.py", 5, 10, "f"),
            test_unit(UnitScope::Block, "b.py", 5, 10, "g"),
        ];
        let cluster = |kind: DuplicationKind| Cluster {
            kind,
            scope: UnitScope::Block,
            language: CodeLanguage::Python,
            tokens: 20,
            lines: 6,
            similarity: 7_000,
            min_pairwise_similarity_bp: 7_000,
            members: vec![2, 3],
        };
        let near = prune_contained_block_clusters(vec![cluster(DuplicationKind::Near)], &units);
        assert!(
            near.is_empty(),
            "near block inside unclustered symbol span: {near:?}"
        );
        let exact = prune_contained_block_clusters(vec![cluster(DuplicationKind::Exact)], &units);
        assert_eq!(exact.len(), 1, "exact block clone is kept: {exact:?}");
    }
}

#[cfg(test)]
mod exhaustive_tests {
    use std::fmt::Write as _;

    use super::*;

    fn input(path: &str, text: &str) -> InputFile {
        InputFile {
            path: path.to_owned(),
            text: text.to_owned(),
        }
    }

    fn exhaustive_options() -> DetectOptions {
        DetectOptions {
            mode: DuplicationMode::Exhaustive,
            ..DetectOptions::default()
        }
    }

    fn exhaustive_units_for(files: &[InputFile], options: &DetectOptions) -> Vec<Unit> {
        let mut reasons = BTreeSet::new();
        build_exhaustive_units(files, options, &mut reasons).units
    }

    fn oracle_near_matches(units: &[Unit], min_similarity_bp: u16) -> BTreeSet<(usize, usize)> {
        let mut matches = BTreeSet::new();
        for left in 0..units.len() {
            for right in (left + 1)..units.len() {
                if units[left].scope != units[right].scope
                    || units[left].language != units[right].language
                {
                    continue;
                }
                if units_overlap(&units[left], &units[right]) {
                    continue;
                }
                if pair_similarity_bp(&units[left], &units[right], min_similarity_bp).is_some() {
                    matches.insert((left, right));
                }
            }
        }
        matches
    }

    fn near_variant_function(index: usize) -> String {
        const OPERATORS: [char; 8] = ['+', '-', '*', '/', '&', '|', '^', '%'];
        let position = index % 40;
        let alternate_offset = 1 + (index / 40) % (OPERATORS.len() - 1);
        let alternative =
            OPERATORS[(position % OPERATORS.len() + alternate_offset) % OPERATORS.len()];
        let mut source = format!("def variant_{index}(x):\n");
        for statement in 0..40 {
            let base = OPERATORS[statement % OPERATORS.len()];
            let operator = if statement == position {
                alternative
            } else {
                base
            };
            let _ = writeln!(source, "    x = x {operator} 1");
        }
        source.push_str("    return x\n");
        source
    }

    /// Thousands of varied-token statements so late tokens produce new shingles past the
    /// bounded 8,000-token cutoff.
    fn huge_varied_source() -> String {
        const OPERATORS: [char; 10] = ['+', '-', '*', '/', '%', '&', '|', '^', '<', '>'];
        let mut source = String::from("def huge(x):\n");
        let mut state: u64 = 0x1234_5678;
        let operator_count = u64::try_from(OPERATORS.len()).unwrap_or(u64::MAX);
        for line in 0..800usize {
            source.push_str("    x = x");
            // The first three operators encode the line number in base 10, so every line
            // has a unique leading 8-gram and later lines add shingles past the cutoff.
            for digit in [line / 100, (line / 10) % 10, line % 10] {
                source.push(' ');
                source.push(OPERATORS[digit]);
                source.push_str(" x");
            }
            for _ in 0..7 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let index = usize::try_from((state >> 33) % operator_count).unwrap_or(0);
                source.push(' ');
                source.push(OPERATORS[index]);
                source.push_str(" x");
            }
            source.push('\n');
        }
        source.push_str("    return x\n");
        source
    }

    fn joined_functions(functions: &[String]) -> String {
        let mut out = String::new();
        for (index, function) in functions.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            out.push_str(function);
        }
        out
    }

    fn near_dense_corpus(count: usize) -> String {
        let functions: Vec<String> = (0..count).map(near_variant_function).collect();
        joined_functions(&functions)
    }

    fn exhaustive_block_options() -> DetectOptions {
        DetectOptions {
            min_tokens: 10,
            min_lines: 2,
            min_similarity_bp: 10_000,
            granularity: GranularitySelection {
                symbol: true,
                block: true,
            },
            block_min_tokens: 10,
            block_min_lines: 2,
            mode: DuplicationMode::Exhaustive,
            ..DetectOptions::default()
        }
    }

    fn synthetic_unit(
        scope: UnitScope,
        path: &str,
        start_line: u32,
        end_line: u32,
        symbol: &str,
    ) -> Unit {
        Unit {
            scope,
            path: path.to_owned(),
            start_line,
            end_line,
            symbol: Some(symbol.to_owned()),
            language: CodeLanguage::Python,
            lines: end_line.saturating_sub(start_line).saturating_add(1),
            tokens: 20,
            exact_hash: 1,
            normalized_hash: 1,
            shingles: vec![1, 2],
            index_keys: Vec::new(),
            minhash: vec![0; MINHASH_FUNCTIONS],
            shingles_truncated: 0,
            stable_id: format!("{path}:{scope:?}:{start_line}"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one end-to-end oracle check across exact, normalized and near clusters.
    fn exhaustive_near_join_matches_brute_force_oracle() {
        let a_source = joined_functions(&[
            near_variant_function(0),
            near_variant_function(1),
            near_variant_function(2),
            near_variant_function(4),
            near_variant_function(5),
        ]);
        let renamed = near_variant_function(0).replace("variant_0", "renamed_entry");
        let files = vec![
            input("a.py", &a_source),
            input("b.py", &renamed),
            input("c.py", &near_variant_function(3)),
            input("d.py", &near_variant_function(3)),
            input(
                "e.py",
                "def unrelated(values):\n    result = []\n    for item in values:\n        if item > 0:\n            result.append(item * item)\n    return result\n",
            ),
        ];
        let options = DetectOptions {
            mode: DuplicationMode::Exhaustive,
            min_similarity_bp: 5_000,
            ..DetectOptions::default()
        };
        let units = exhaustive_units_for(&files, &options);
        let mut assigned = vec![false; units.len()];
        let exact = exact_clusters(&units, &mut assigned);
        let normalized = normalized_clusters(&units, &mut assigned);
        assert!(
            !exact.is_empty(),
            "corpus must exercise exact clusters: {exact:?}"
        );
        assert!(
            !normalized.is_empty(),
            "corpus must exercise normalized clusters: {normalized:?}"
        );
        let oracle = oracle_near_matches(&units, options.min_similarity_bp);
        assert!(
            !oracle.is_empty(),
            "corpus must produce near matches: {oracle:?}"
        );
        let candidates: BTreeSet<(usize, usize)> =
            exhaustive_candidate_pairs(&units, options.min_similarity_bp)
                .into_iter()
                .collect();
        for &pair in &oracle {
            assert!(
                candidates.contains(&pair),
                "prefix/length filter dropped oracle pair {pair:?}"
            );
        }
        let verified = exhaustive_near_verify(&units, options.min_similarity_bp, None, None)
            .expect("unbudgeted verification");
        let verified_pairs: BTreeSet<(usize, usize)> = verified
            .matched_pairs
            .iter()
            .map(|&(left, right, _)| (left, right))
            .collect();
        assert_eq!(verified_pairs, oracle);
        assert_eq!(verified.pairs_remaining, 0);
        assert!(verified.verified_complete);

        let outcome = detect_with_options(&files, &options, false);
        assert_eq!(outcome.mode, DuplicationMode::Exhaustive);
        assert!(outcome.discovery.complete, "{:?}", outcome.discovery);
        assert!(
            outcome.discovery.enumeration.units_total
                >= outcome.discovery.enumeration.units_eligible
        );
        assert_eq!(
            outcome.discovery.enumeration.units_represented
                + outcome.discovery.enumeration.units_unrepresentable,
            outcome.discovery.enumeration.units_eligible
        );
        assert_eq!(
            outcome.discovery.candidates.candidate_pairs,
            u64::try_from(candidates.len()).unwrap_or(u64::MAX)
        );
        assert_eq!(
            outcome.discovery.verification.pairs_verified,
            outcome.discovery.candidates.candidate_pairs
        );
        assert_eq!(
            outcome.discovery.clustering.clusters_derived,
            u64::try_from(outcome.clusters).unwrap_or(u64::MAX)
        );
        assert!(outcome.sampling.exhaustive);
        assert_eq!(
            outcome.sampling.seeds_total,
            outcome.discovery.enumeration.units_total
        );
        assert_eq!(
            outcome.sampling.seeds_attempted,
            outcome.sampling.seeds_total
        );
        for cluster in &outcome.retained {
            if cluster.kind != "near" {
                continue;
            }
            for (index, left) in cluster.locations.iter().enumerate() {
                for right in cluster.locations.iter().skip(index + 1) {
                    let overlaps = left.path == right.path
                        && left.start_line <= right.end_line
                        && right.start_line <= left.end_line;
                    assert!(
                        !overlaps,
                        "near cluster overlaps on same file: {left:?} {right:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn exhaustive_near_finds_every_pair_beyond_old_candidate_limits() {
        const UNIT_COUNT: usize = 280;
        let files = vec![input("dense.py", &near_dense_corpus(UNIT_COUNT))];
        let options = DetectOptions {
            mode: DuplicationMode::Exhaustive,
            min_similarity_bp: 5_000,
            ..DetectOptions::default()
        };
        let expected = u64::try_from(UNIT_COUNT * (UNIT_COUNT - 1) / 2).unwrap_or(u64::MAX);
        assert!(expected > u64::try_from(MAX_NEAR_CANDIDATES).unwrap_or(u64::MAX));

        let outcome = detect_with_options(&files, &options, false);
        assert_eq!(
            outcome.discovery.candidates.candidate_pairs, expected,
            "{:?}",
            outcome.discovery
        );
        assert_eq!(outcome.discovery.verification.pairs_verified, expected);
        assert_eq!(outcome.discovery.verification.pairs_remaining, 0);
        assert!(outcome.discovery.complete, "{:?}", outcome.discovery);
        assert!(outcome.reasons.is_empty(), "{:?}", outcome.reasons);
        assert_eq!(outcome.retained.len(), 1, "{outcome:?}");
        assert_eq!(outcome.retained[0].kind, "near");
        assert_eq!(outcome.retained[0].locations_total, UNIT_COUNT);
        assert_eq!(outcome.retained[0].overlap_lines, 0);
        assert!(!outcome.discovery.budget_exhausted);

        let bounded_options = DetectOptions {
            mode: DuplicationMode::Bounded,
            ..options.clone()
        };
        let bounded = detect_with_options(&files, &bounded_options, false);
        assert!(
            bounded
                .reasons
                .contains(&DuplicationTruncationReason::NearCandidateCap)
        );
        assert!(!bounded.sampling.exhaustive);
        assert!(
            bounded
                .retained
                .iter()
                .all(|cluster| cluster.locations_total < UNIT_COUNT)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one cursor shard table plus slice-partition audit.
    fn exhaustive_budget_cursor_partitions_and_resumes_exactly() {
        let files = vec![input("variants.py", &near_dense_corpus(8))];
        let unbudgeted_options = DetectOptions {
            mode: DuplicationMode::Exhaustive,
            min_similarity_bp: 5_000,
            ..DetectOptions::default()
        };
        let baseline = detect_with_options(&files, &unbudgeted_options, false);
        assert!(baseline.discovery.complete);
        let total_pairs = baseline.discovery.candidates.candidate_pairs;
        assert!(
            total_pairs > 5,
            "need multiple budget shards, got {total_pairs}"
        );

        let mut cursor: Option<String> = None;
        let mut total_verified = 0u64;
        let mut final_outcome = None;
        for _ in 0..100 {
            let mut options = unbudgeted_options.clone();
            options.max_pairs_verified = Some(5);
            options.cursor = cursor.clone();
            let shard = detect_with_options(&files, &options, false);
            assert_eq!(shard.discovery.candidates.candidate_pairs, total_pairs);
            total_verified =
                total_verified.saturating_add(shard.discovery.verification.pairs_verified);
            if shard.discovery.complete {
                assert!(!shard.discovery.budget_exhausted);
                assert!(shard.discovery.cursor.is_none());
                assert_eq!(shard.discovery.verification.pairs_remaining, 0);
                final_outcome = Some(shard);
                break;
            }
            assert!(shard.discovery.budget_exhausted);
            assert!(!shard.discovery.complete);
            assert!(!shard.sampling.exhaustive);
            let next = shard
                .discovery
                .cursor
                .clone()
                .expect("budgeted shard must expose a cursor");
            assert_ne!(
                cursor.as_deref(),
                Some(next.as_str()),
                "cursor must advance"
            );
            cursor = Some(next);
        }
        let final_outcome = final_outcome.expect("budgeted run must complete");
        assert_eq!(total_verified, total_pairs);
        assert_eq!(final_outcome.retained.len(), baseline.retained.len());
        for (left, right) in final_outcome.retained.iter().zip(&baseline.retained) {
            assert_eq!(left.cluster_id, right.cluster_id);
            assert_eq!(left.kind, right.kind);
            assert_eq!(left.similarity, right.similarity);
            assert_eq!(left.locations.len(), right.locations.len());
            for (left_loc, right_loc) in left.locations.iter().zip(&right.locations) {
                assert_eq!(left_loc.path, right_loc.path);
                assert_eq!(left_loc.start_line, right_loc.start_line);
                assert_eq!(left_loc.end_line, right_loc.end_line);
                assert_eq!(left_loc.symbol, right_loc.symbol);
            }
        }
        assert_eq!(final_outcome.duplicated_lines, baseline.duplicated_lines);
        assert_eq!(
            final_outcome.exact_normalized_duplicated_lines,
            baseline.exact_normalized_duplicated_lines
        );

        let mut zero_options = unbudgeted_options.clone();
        zero_options.max_pairs_verified = Some(0);
        assert!(validate_detect_options(&zero_options).is_err());
        let zero = detect_with_options(&files, &zero_options, false);
        assert!(zero.option_error.is_some());
        assert!(!zero.discovery.complete);
        assert!(!zero.discovery.budget_exhausted);
        assert_eq!(zero.discovery.verification.pairs_verified, 0);

        let units = exhaustive_units_for(&files, &unbudgeted_options);
        let base_near =
            exhaustive_near_verify(&units, 5_000, None, None).expect("unbudgeted near verify");
        let baseline_keys: BTreeSet<(usize, usize)> = base_near
            .matched_pairs
            .iter()
            .map(|&(left, right, _)| (left, right))
            .collect();
        let mut seen = BTreeSet::new();
        let mut slice_cursor: Option<String> = None;
        for _ in 0..100 {
            let out = exhaustive_near_verify(&units, 5_000, slice_cursor.as_deref(), Some(5))
                .expect("shard near verify");
            for &(left, right, _) in &out.slice_matches {
                assert!(seen.insert((left, right)), "pair duplicated across shards");
            }
            if out.verified_complete {
                break;
            }
            slice_cursor = out.cursor;
        }
        assert_eq!(seen, baseline_keys);
    }

    #[test]
    fn exhaustive_complete_shingles_beyond_token_cutoff() {
        let source = huge_varied_source();
        let lines: Vec<&str> = source.lines().collect();
        let end_line = u32::try_from(lines.len()).unwrap_or(u32::MAX);
        let seed = Seed {
            start_line: 1,
            end_line,
            symbol: Some("huge".to_owned()),
            scope: UnitScope::Symbol,
            token_language: None,
        };
        let options = DetectOptions::default();
        let BuildUnitOutcome::Built(exhaustive_unit) =
            build_unit_exhaustive("huge.py", &lines, CodeLanguage::Python, &seed, &options)
        else {
            panic!("exhaustive unit must build");
        };
        let mut reasons = BTreeSet::new();
        let mut counters = EngineCounters::default();
        let mut budgets = ShingleBudgets::new();
        let bounded_unit = build_unit(
            "huge.py",
            &lines,
            CodeLanguage::Python,
            &seed,
            &options,
            &mut reasons,
            &mut counters,
            &mut budgets,
        )
        .expect("bounded unit");
        assert!(
            exhaustive_unit.tokens
                > u32::try_from(MAX_UNIT_TOKENS_FOR_SHINGLES).unwrap_or(u32::MAX)
        );
        assert_eq!(exhaustive_unit.shingles_truncated, 0);
        assert_eq!(bounded_unit.tokens, exhaustive_unit.tokens);
        assert!(
            exhaustive_unit.shingles.len() > bounded_unit.shingles.len(),
            "exhaustive {} bounded {}",
            exhaustive_unit.shingles.len(),
            bounded_unit.shingles.len()
        );
        assert_eq!(exhaustive_unit.exact_hash, bounded_unit.exact_hash);
        assert_eq!(
            exhaustive_unit.normalized_hash,
            bounded_unit.normalized_hash
        );

        let files = vec![input("a.py", &source), input("b.py", &source)];
        let outcome = detect_with_options(&files, &exhaustive_options(), false);
        assert!(outcome.discovery.complete, "{:?}", outcome.discovery);
        assert!(outcome.discovery.representation.complete);
        assert_eq!(
            outcome
                .discovery
                .representation
                .units_with_complete_shingles,
            outcome.discovery.enumeration.units_represented
        );
        assert_eq!(outcome.discovery.enumeration.units_unrepresentable, 0);
        assert!(
            !outcome
                .reasons
                .contains(&DuplicationTruncationReason::ShingleCap)
        );
        let per_unit_shingles = u64::try_from(exhaustive_unit.shingles.len()).unwrap_or(u64::MAX);
        assert!(
            outcome.discovery.representation.shingles_total >= per_unit_shingles.saturating_mul(2),
            "{} < 2 * {per_unit_shingles}",
            outcome.discovery.representation.shingles_total
        );
    }

    #[test]
    fn exhaustive_enumerates_past_symbols_per_file_cap() {
        let mut source = String::new();
        for index in 0..1_100 {
            let _ = writeln!(source, "def f{index}(x):\n    return x + 1\n");
        }
        let files = vec![input("one.py", &source)];
        let quiet_kinds = KindSelection {
            exact: false,
            normalized: false,
            near: false,
        };
        let exhaustive = detect_with_options(
            &files,
            &DetectOptions {
                mode: DuplicationMode::Exhaustive,
                kinds: quiet_kinds,
                ..DetectOptions::default()
            },
            false,
        );
        assert_eq!(exhaustive.units.collected, 1_100);
        assert_eq!(exhaustive.discovery.enumeration.units_total, 1_100);
        assert_eq!(exhaustive.discovery.enumeration.units_eligible, 1_100);
        assert_eq!(exhaustive.discovery.enumeration.units_represented, 1_100);
        assert_eq!(exhaustive.discovery.enumeration.units_unrepresentable, 0);
        assert!(exhaustive.discovery.enumeration.complete);
        assert!(exhaustive.sampling.exhaustive);
        assert_eq!(exhaustive.units.per_file.len(), 1);
        assert_eq!(exhaustive.units.per_file[0].seeds_total, 1_100);

        let bounded = detect_with_options(
            &files,
            &DetectOptions {
                kinds: quiet_kinds,
                ..DetectOptions::default()
            },
            false,
        );
        assert_eq!(bounded.units.collected, symbols::MAX_SYMBOLS_PER_FILE);
        assert!(
            bounded
                .reasons
                .contains(&DuplicationTruncationReason::SymbolsCap)
        );
        assert_eq!(bounded.units.per_file[0].seeds_total, 1_000);
    }

    #[test]
    fn exhaustive_enumerates_past_unit_caps() {
        const FILE_COUNT: usize = 6;
        const PER_FILE: usize = 900;
        let files: Vec<InputFile> = (0..FILE_COUNT)
            .map(|file_index| {
                let mut text = String::new();
                for index in 0..PER_FILE {
                    let _ = writeln!(text, "def f{file_index}_{index}(x):\n    return x + 1\n");
                }
                input(&format!("f{file_index}.py"), &text)
            })
            .collect();
        let quiet_kinds = KindSelection {
            exact: false,
            normalized: false,
            near: false,
        };
        let exhaustive = detect_with_options(
            &files,
            &DetectOptions {
                mode: DuplicationMode::Exhaustive,
                kinds: quiet_kinds,
                ..DetectOptions::default()
            },
            false,
        );
        assert_eq!(exhaustive.units.collected, FILE_COUNT * PER_FILE);
        assert_eq!(
            exhaustive.discovery.enumeration.units_total,
            u64::try_from(FILE_COUNT * PER_FILE).unwrap_or(u64::MAX)
        );
        assert!(exhaustive.discovery.complete, "{:?}", exhaustive.discovery);
        assert_eq!(exhaustive.discovery.enumeration.units_unrepresentable, 0);
        assert!(
            exhaustive.reasons.is_empty(),
            "unexpected reasons: {:?}",
            exhaustive.reasons
        );

        let bounded = detect_with_options(
            &files,
            &DetectOptions {
                kinds: quiet_kinds,
                ..DetectOptions::default()
            },
            false,
        );
        assert_eq!(bounded.units.collected, MAX_DUPLICATION_UNITS);
        assert!(
            bounded
                .reasons
                .contains(&DuplicationTruncationReason::UnitCap)
        );
        assert!(!bounded.sampling.exhaustive);
    }

    #[test]
    fn exhaustive_enumerates_past_block_seed_cap() {
        let mut source = String::from("def many(x):\n");
        for _ in 0..300 {
            source.push_str("    x = x + 1\n");
        }
        source.push_str("    return x\n");
        let quiet_kinds = KindSelection {
            exact: false,
            normalized: false,
            near: false,
        };
        let options = DetectOptions {
            granularity: GranularitySelection {
                symbol: false,
                block: true,
            },
            block_min_tokens: 10,
            block_min_lines: 1,
            kinds: quiet_kinds,
            mode: DuplicationMode::Exhaustive,
            ..DetectOptions::default()
        };
        let files = vec![input("many.py", &source)];
        let exhaustive = detect_with_options(&files, &options, false);
        assert!(
            exhaustive.units.block_collected > MAX_BLOCK_SEEDS_PER_FILE,
            "blocks collected {}",
            exhaustive.units.block_collected
        );
        assert!(
            exhaustive.discovery.enumeration.units_total
                >= u64::try_from(exhaustive.units.block_collected).unwrap_or(u64::MAX)
        );
        assert!(exhaustive.discovery.complete, "{:?}", exhaustive.discovery);
        assert!(
            !exhaustive
                .reasons
                .contains(&DuplicationTruncationReason::BlockCap)
        );

        let bounded_options = DetectOptions {
            mode: DuplicationMode::Bounded,
            ..options.clone()
        };
        let bounded = detect_with_options(&files, &bounded_options, false);
        assert!(bounded.units.block_collected <= MAX_BLOCK_SEEDS_PER_FILE);
        assert!(
            bounded
                .reasons
                .contains(&DuplicationTruncationReason::BlockCap)
        );
        assert_eq!(bounded.counters.block_truncated_files, 1);
    }

    #[test]
    fn exhaustive_counts_unrepresentable_units_explicitly() {
        let files = vec![input("a.py", "x = 1\n"), input("b.py", "y = 2\n")];
        let options = DetectOptions {
            mode: DuplicationMode::Exhaustive,
            min_tokens: 1,
            min_lines: 1,
            kinds: KindSelection {
                exact: false,
                normalized: false,
                near: false,
            },
            ..DetectOptions::default()
        };
        let outcome = detect_with_options(&files, &options, false);
        assert_eq!(outcome.discovery.enumeration.units_total, 2);
        assert_eq!(outcome.discovery.enumeration.units_eligible, 2);
        assert_eq!(outcome.discovery.enumeration.units_represented, 0);
        assert_eq!(outcome.discovery.enumeration.units_unrepresentable, 2);
        assert!(outcome.discovery.enumeration.complete);
        assert!(!outcome.discovery.representation.complete);
        assert!(!outcome.discovery.complete);
        assert!(!outcome.sampling.exhaustive);
        assert_eq!(outcome.units.collected, 0);
    }

    #[test]
    fn exhaustive_unit_ids_are_stable_across_line_moves() {
        let source = "def alpha(x):\n    total = x + 1\n    if total > 2:\n        total = total - 1\n    return total\n\ndef beta(x):\n    value = x * 2\n    return value\n";
        let moved = format!("\n\n{source}");
        let options = exhaustive_options();
        let base_units = exhaustive_units_for(&[input("a.py", source)], &options);
        let moved_units = exhaustive_units_for(&[input("a.py", &moved)], &options);
        let ids_for_symbol = |units: &[Unit], symbol: &str| -> String {
            let mut ids: Vec<String> = units
                .iter()
                .filter(|unit| unit.symbol.as_deref() == Some(symbol))
                .map(|unit| unit.stable_id.clone())
                .collect();
            ids.sort();
            ids.join(",")
        };
        let alpha_ids = ids_for_symbol(&base_units, "alpha");
        assert!(!alpha_ids.is_empty(), "missing alpha ids: {alpha_ids:?}");
        assert_eq!(
            ids_for_symbol(&base_units, "alpha"),
            ids_for_symbol(&moved_units, "alpha")
        );
        assert_eq!(
            ids_for_symbol(&base_units, "beta"),
            ids_for_symbol(&moved_units, "beta")
        );
        let alpha_moved = moved_units
            .iter()
            .find(|unit| unit.symbol.as_deref() == Some("alpha"))
            .expect("moved alpha unit");
        assert_eq!(alpha_moved.start_line, 3);

        let alpha_function = "def alpha(x):\n    total = x + 1\n    if total > 2:\n        total = total - 1\n    return total\n";
        let duplicate = format!("{alpha_function}\n{alpha_function}");
        let duplicate_moved = format!("\n\n{duplicate}");
        let duplicate_units = exhaustive_units_for(&[input("a.py", &duplicate)], &options);
        let shifted_units = exhaustive_units_for(&[input("a.py", &duplicate_moved)], &options);
        let mut duplicate_ids: Vec<String> = duplicate_units
            .iter()
            .map(|unit| unit.stable_id.clone())
            .collect();
        let mut shifted_ids: Vec<String> = shifted_units
            .iter()
            .map(|unit| unit.stable_id.clone())
            .collect();
        duplicate_ids.sort();
        shifted_ids.sort();
        assert_eq!(duplicate_ids.len(), 2);
        assert_eq!(duplicate_ids, shifted_ids);
        let unique: BTreeSet<&str> = duplicate_ids.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            2,
            "identical units in one file need distinct ids"
        );
    }

    #[test]
    fn cursors_and_bounded_options_are_validated() {
        assert_eq!(duplication_cursor(0), "pairs:0");
        assert_eq!(duplication_cursor(42), "pairs:42");
        assert_eq!(parse_duplication_cursor("pairs:0"), Some(0));
        assert_eq!(parse_duplication_cursor("pairs:42"), Some(42));
        for bad in [
            "",
            "0",
            "pairs:",
            "pairs:-1",
            "pairs:01",
            "pairs:abc",
            "pairs: 1",
            "d6p:1",
            "pairs:1x",
        ] {
            assert!(
                parse_duplication_cursor(bad).is_none(),
                "cursor {bad:?} must be rejected"
            );
        }

        let sample = "def add(a, b):\n    total = a + b\n    return total\n";
        let bounded_cursor = DetectOptions {
            cursor: Some("pairs:0".to_owned()),
            ..DetectOptions::default()
        };
        assert_eq!(bounded_cursor.mode, DuplicationMode::Bounded);
        assert!(validate_detect_options(&bounded_cursor).is_err());
        assert!(try_detect_with_options(&[input("a.py", sample)], &bounded_cursor, false).is_err());
        let outcome = detect_with_options(&[input("a.py", sample)], &bounded_cursor, false);
        assert!(outcome.option_error.is_some());
        assert!(!outcome.discovery.complete);
        assert!(
            outcome.retained.is_empty(),
            "unexpected retained clusters: {:?}",
            outcome.retained
        );

        let bounded_budget = DetectOptions {
            max_pairs_verified: Some(1),
            ..DetectOptions::default()
        };
        assert!(validate_detect_options(&bounded_budget).is_err());

        let mut malformed = exhaustive_options();
        malformed.cursor = Some("nonsense".to_owned());
        assert!(validate_detect_options(&malformed).is_err());
        assert!(try_detect_with_options(&[input("a.py", sample)], &malformed, false).is_err());

        let zero_budget = DetectOptions {
            max_pairs_verified: Some(0),
            ..exhaustive_options()
        };
        let zero_error =
            validate_detect_options(&zero_budget).expect_err("zero budget must be rejected");
        assert!(zero_error.contains("at least 1"), "{zero_error}");

        let files = vec![
            input("a.py", sample),
            input("b.rs", "fn other(x: i32) -> i32 {\n    x + 1\n}\n"),
        ];
        let mut beyond = DetectOptions {
            min_similarity_bp: 5_000,
            ..exhaustive_options()
        };
        beyond.cursor = Some(duplication_cursor(1));
        let error = try_detect_with_options(&files, &beyond, false)
            .expect_err("cursor beyond candidate pairs must be rejected");
        assert!(error.contains("beyond"), "{error}");
        beyond.cursor = Some(duplication_cursor(0));
        let completed =
            try_detect_with_options(&files, &beyond, false).expect("zero cursor completes");
        assert!(completed.discovery.complete);
        assert_eq!(completed.discovery.candidates.candidate_pairs, 0);
    }

    #[test]
    fn exhaustive_verification_covers_all_units_before_cluster_assignment() {
        let duplicate = "def add(left, right):\n    total = left + right\n    return total\n";
        let files: Vec<InputFile> = ["a.py", "b.py", "c.py", "d.py"]
            .into_iter()
            .map(|path| input(path, duplicate))
            .collect();
        let mut budgeted = exhaustive_options();
        budgeted.max_pairs_verified = Some(1);
        let partial = detect_with_options(&files, &budgeted, false);
        assert_eq!(partial.discovery.candidates.candidate_pairs, 6);
        assert_eq!(partial.discovery.verification.pairs_verified, 1);
        assert_eq!(partial.discovery.verification.pairs_remaining, 5);
        assert!(partial.discovery.budget_exhausted);
        assert!(!partial.discovery.complete);
        assert_eq!(partial.discovery.cursor.as_deref(), Some("pairs:1"));
        assert!(!partial.sampling.exhaustive);

        let mut resumed_options = exhaustive_options();
        resumed_options.cursor = Some("pairs:1".to_owned());
        let resumed = detect_with_options(&files, &resumed_options, false);
        assert!(resumed.discovery.complete, "{:?}", resumed.discovery);
        assert!(!resumed.discovery.budget_exhausted);
        assert_eq!(resumed.discovery.verification.pairs_verified, 5);
        assert_eq!(resumed.discovery.verification.pairs_remaining, 0);
        assert!(resumed.discovery.cursor.is_none());
        assert!(resumed.sampling.exhaustive);
        assert_eq!(resumed.retained.len(), 1, "{resumed:?}");
        assert_eq!(resumed.retained[0].kind, "exact");
    }

    #[test]
    fn exhaustive_block_clusters_keep_containment_and_overlap_rules() {
        let function = "def f(rows):\n    total = 0\n    for row in rows:\n        total += row.value\n    return total\n";
        let files = vec![input("a.py", function), input("b.py", function)];
        let outcome = detect_with_options(&files, &exhaustive_block_options(), false);
        assert_eq!(outcome.retained.len(), 1, "{outcome:?}");
        assert_eq!(outcome.retained[0].granularity, "symbol");
        assert_eq!(outcome.retained[0].kind, "exact");

        let source = "def alpha():\n    total = total + 1\n    count = count + 1\n    flag = flag or True\n    total = total + 1\n    count = count + 1\n    flag = flag or True\n    return total + count + int(flag)\n";
        let files = vec![input("a.py", source)];
        let outcome = detect_with_options(&files, &exhaustive_block_options(), false);
        assert!(!outcome.retained.is_empty(), "{outcome:?}");
        for cluster in &outcome.retained {
            for (left_index, left) in cluster.locations.iter().enumerate() {
                for right in cluster.locations.iter().skip(left_index + 1) {
                    let overlaps = left.path == right.path
                        && left.start_line <= right.end_line
                        && right.start_line <= left.end_line;
                    assert!(!overlaps, "{cluster:?} has overlapping members");
                }
            }
        }

        let units = vec![
            synthetic_unit(UnitScope::Symbol, "a.py", 1, 20, "f"),
            synthetic_unit(UnitScope::Symbol, "b.py", 1, 20, "g"),
            synthetic_unit(UnitScope::Block, "a.py", 5, 10, "f"),
            synthetic_unit(UnitScope::Block, "b.py", 5, 10, "g"),
        ];
        let cluster = |kind: DuplicationKind| Cluster {
            kind,
            scope: UnitScope::Block,
            language: CodeLanguage::Python,
            tokens: 20,
            lines: 6,
            similarity: 7_000,
            min_pairwise_similarity_bp: 7_000,
            members: vec![2, 3],
        };
        let near = prune_contained_block_clusters(vec![cluster(DuplicationKind::Near)], &units);
        assert!(near.is_empty(), "near block inside symbol span: {near:?}");
        let exact = prune_contained_block_clusters(vec![cluster(DuplicationKind::Exact)], &units);
        assert_eq!(exact.len(), 1, "exact block clone is kept: {exact:?}");
    }
}
