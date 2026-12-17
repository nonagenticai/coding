//! Deterministic, bounded code-duplication detection for the `analyze` family.
//!
//! Files are walked by the caller and passed here as [`InputFile`]s. Units are taken at
//! function/method/container granularity from the same tree-sitter outline and function metrics
//! as [`crate::symbols`]; a file with no qualifying symbols falls back to one whole-file unit
//! tokenized into normalised shingles. Three clone kinds are reported:
//!
//! * `exact` — identical normalised source content (line endings, trailing whitespace and common
//!   indentation removed);
//! * `normalized` — identical normalised token streams with identifier names, literals, comments
//!   and whitespace ignored (Type-2);
//! * `near` — winnowed shingle-fingerprint candidate pairs whose full shingle-set Jaccard
//!   similarity is at least 50% (Type-3).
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
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::runner::duplication_config::{self, ExclusionRules};
use crate::runner::result::{
    DuplicationCluster, DuplicationCoverage, DuplicationEngine, DuplicationKindSummary,
    DuplicationLocation, DuplicationReport, DuplicationTruncationReason, DuplicationUnitStats,
    MAX_DUPLICATION_CLUSTERS, MAX_DUPLICATION_LOCATIONS,
};
use crate::symbols;

pub(crate) const MAX_DUPLICATION_UNITS: usize = 5_000;
pub(crate) const MAX_DUPLICATION_SHINGLES: usize = 500_000;
pub(crate) const MAX_NEAR_CANDIDATES: usize = 256;
pub(crate) const MAX_UNIT_TOKENS_FOR_SHINGLES: usize = 8_000;
pub(crate) const SHINGLE_TOKENS: usize = 4;
pub(crate) const WINNOW_WINDOW: usize = 4;
pub(crate) const MIN_UNIT_TOKENS: u32 = 10;
pub(crate) const MIN_NEAR_SHARED: usize = 2;
pub(crate) const NEAR_THRESHOLD_BP: u16 = 6_500;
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

/// Detection thresholds, kind selection and exclusions for one duplication run.
#[derive(Debug, Clone)]
pub(crate) struct DetectOptions {
    pub(crate) min_tokens: u32,
    pub(crate) min_lines: u32,
    pub(crate) min_similarity_bp: u16,
    pub(crate) kinds: KindSelection,
    pub(crate) exclusions: ExclusionRules,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            min_tokens: MIN_UNIT_TOKENS,
            min_lines: 1,
            min_similarity_bp: NEAR_THRESHOLD_BP,
            kinds: KindSelection::default(),
            exclusions: ExclusionRules::build(true, &[]).unwrap_or_else(|_| ExclusionRules::none()),
        }
    }
}

/// Engine counters surfaced as truncation details.
#[derive(Debug, Clone, Default)]
pub(crate) struct EngineCounters {
    pub(crate) shingles_dropped: u64,
    pub(crate) symbols_truncated_files: u64,
    pub(crate) near_candidate_saturated_seeds: u64,
}

/// Unit extraction accounting.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnitAccounting {
    pub(crate) cap: usize,
    pub(crate) collected: usize,
    pub(crate) files_parsed: u64,
    pub(crate) files_unit_skipped: u64,
    pub(crate) loc_parsed: u64,
    pub(crate) loc_unit_skipped: u64,
}

/// Per-kind totals computed from retained clusters.
#[derive(Debug, Clone)]
pub(crate) struct KindTotals {
    pub(crate) kind: String,
    pub(crate) clusters: usize,
    pub(crate) locations: usize,
    pub(crate) files: usize,
    pub(crate) duplicated_lines: u64,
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
    /// Total retained locations (full membership).
    pub(crate) locations: usize,
    pub(crate) by_kind: Vec<KindTotals>,
    pub(crate) units: UnitAccounting,
    pub(crate) counters: EngineCounters,
    pub(crate) reasons: BTreeSet<DuplicationTruncationReason>,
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
            files_in_scope: files_analyzed,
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
        files_parsed: units.files_parsed,
        files_unit_skipped: units.files_unit_skipped,
        loc_parsed: units.loc_parsed,
        loc_unit_skipped: units.loc_unit_skipped,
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
            ratio_bp: ratio_bp(totals.duplicated_lines, denominator),
        })
        .collect()
}

/// Project the inline top-N cluster list from the retained full clusters: kind priority
/// order is preserved, locations are bounded at [`MAX_DUPLICATION_LOCATIONS`] and the omitted
/// count is recorded per item.
pub(crate) fn project_inline_items(
    retained: &[DuplicationCluster],
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
) -> Vec<DuplicationCluster> {
    let mut items: Vec<DuplicationCluster> = retained
        .iter()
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

/// Detect duplicate units with explicit thresholds, kinds and exclusions; returns every
/// retained cluster (full membership) and counts for the complete artifact and the report.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one bounded walk, unit collection, clustering and outcome pass.
pub(crate) fn detect_with_options(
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
    let mut units: Vec<Unit> = Vec::new();
    let mut files_analyzed: u64 = 0;
    let mut loc: u64 = 0;
    let mut shingle_budget: usize = 0;
    let mut counters = EngineCounters::default();
    let mut unit_accounting = UnitAccounting {
        cap: MAX_DUPLICATION_UNITS,
        ..UnitAccounting::default()
    };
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
        if units.len() >= MAX_DUPLICATION_UNITS {
            reasons.insert(DuplicationTruncationReason::UnitCap);
            unit_accounting.files_unit_skipped =
                unit_accounting.files_unit_skipped.saturating_add(1);
            unit_accounting.loc_unit_skipped =
                unit_accounting.loc_unit_skipped.saturating_add(file_lines);
            continue;
        }
        unit_accounting.files_parsed = unit_accounting.files_parsed.saturating_add(1);
        unit_accounting.loc_parsed = unit_accounting.loc_parsed.saturating_add(file_lines);
        let mut outline = symbols::Outline::default();
        symbols::parse_file(&file.path, &file.text, &mut outline);
        if outline.truncated {
            reasons.insert(DuplicationTruncationReason::SymbolsCap);
            counters.symbols_truncated_files = counters.symbols_truncated_files.saturating_add(1);
        }
        let metrics =
            symbols::function_metrics(&file.path, &file.text, symbols::MAX_SYMBOLS_PER_FILE);
        if metrics.len() > symbols::MAX_SYMBOLS_PER_FILE {
            reasons.insert(DuplicationTruncationReason::SymbolsCap);
            counters.symbols_truncated_files = counters.symbols_truncated_files.saturating_add(1);
        }
        let seeds = file_seeds(&outline, &metrics);
        let mut collected = 0usize;
        for seed in &seeds {
            if units.len() >= MAX_DUPLICATION_UNITS {
                reasons.insert(DuplicationTruncationReason::UnitCap);
                break;
            }
            if let Some(unit) = build_unit(
                &file.path,
                &lines,
                language,
                seed,
                options,
                &mut reasons,
                &mut counters,
                &mut shingle_budget,
            ) {
                units.push(unit);
                collected += 1;
            }
        }
        if collected == 0
            && units.len() < MAX_DUPLICATION_UNITS
            && let Some(seed) = fallback_seed(&lines)
            && let Some(unit) = build_unit(
                &file.path,
                &lines,
                language,
                &seed,
                options,
                &mut reasons,
                &mut counters,
                &mut shingle_budget,
            )
        {
            units.push(unit);
        }
    }
    unit_accounting.collected = units.len();
    let mut clusters = cluster_units(&units, options, &mut reasons, &mut counters);
    let total_clusters = clusters.len();
    if clusters.len() > MAX_DUPLICATION_ENGINE_CLUSTERS {
        reasons.insert(DuplicationTruncationReason::ClusterCap);
        clusters.truncate(MAX_DUPLICATION_ENGINE_CLUSTERS);
    }
    let clusters_retained = clusters.len();
    let clusters_omitted = total_clusters.saturating_sub(clusters_retained);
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
    let mut retained = Vec::with_capacity(clusters.len());
    let mut locations_total = 0usize;
    for cluster in &clusters {
        let mut locations = Vec::with_capacity(cluster.members.len());
        for &unit_index in &cluster.members {
            let unit = &units[unit_index];
            locations.push(DuplicationLocation {
                path: unit.path.clone(),
                start_line: unit.start_line,
                end_line: unit.end_line,
                symbol: unit.symbol.clone(),
            });
        }
        locations_total = locations_total.saturating_add(locations.len());
        let cluster_id =
            cluster_fingerprint(cluster.kind, cluster.language, &units, &cluster.members);
        let locations_len = locations.len();
        retained.push(DuplicationCluster {
            cluster_id,
            kind: cluster.kind.as_str().to_owned(),
            language: cluster.language.name().to_owned(),
            tokens: cluster.tokens,
            lines: cluster.lines,
            similarity: cluster.similarity,
            similarity_metric: cluster.kind.similarity_metric().to_owned(),
            locations_total: locations_len,
            locations_omitted: 0,
            locations,
        });
    }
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
        locations: locations_total,
        by_kind,
        units: unit_accounting,
        counters,
        reasons,
    }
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
}

impl CodeLanguage {
    fn from_path(path: &str) -> Option<Self> {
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
        }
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
            Self::Near => "token_set_jaccard",
        }
    }
}

/// Stable cluster fingerprint over kind, language and canonical full member locations.
fn cluster_fingerprint(
    kind: DuplicationKind,
    language: CodeLanguage,
    units: &[Unit],
    members: &[usize],
) -> String {
    let mut canonical = format!("{}|{}", kind.as_str(), language.name());
    for &index in members {
        let unit = &units[index];
        canonical.push('|');
        canonical.push_str(&unit.path);
        canonical.push(':');
        canonical.push_str(&unit.start_line.to_string());
        canonical.push('-');
        canonical.push_str(&unit.end_line.to_string());
        canonical.push(':');
        canonical.push_str(unit.symbol.as_deref().unwrap_or(""));
    }
    let hash = crate::workspace::sha256_hex(canonical.as_bytes());
    hash.chars().take(16).collect()
}

#[derive(Debug, Clone)]
struct Seed {
    start_line: u32,
    end_line: u32,
    symbol: Option<String>,
}

struct Unit {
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
}

struct Cluster {
    kind: DuplicationKind,
    language: CodeLanguage,
    tokens: u32,
    lines: u32,
    similarity: u16,
    members: Vec<usize>,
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

fn fallback_seed(lines: &[&str]) -> Option<Seed> {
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
    shingle_budget: &mut usize,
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
    } = tokenize(&unit_text, language);
    // Both thresholds must hold: token count and line count are an explicit conjunction.
    if !meaningful || tokens < options.min_tokens || lines_count < options.min_lines {
        return None;
    }
    let exact_hash = exact_content_hash(&unit_text);
    let mut index_keys = winnow(&raw_shingles);
    let mut shingles = raw_shingles;
    shingles.sort_unstable();
    shingles.dedup();
    let remaining = MAX_DUPLICATION_SHINGLES.saturating_sub(*shingle_budget);
    if shingles.len() > remaining {
        reasons.insert(DuplicationTruncationReason::ShingleCap);
        counters.shingles_dropped = counters.shingles_dropped.saturating_add(
            u64::try_from(shingles.len().saturating_sub(remaining)).unwrap_or(u64::MAX),
        );
        shingles.clear();
        index_keys.clear();
    } else {
        *shingle_budget += shingles.len();
    }
    Some(Unit {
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
    shingles: Vec<u64>,
}

struct TokenSink {
    normalized_hash: u64,
    token_count: usize,
    window: VecDeque<u64>,
    shingles: Vec<u64>,
}

impl TokenSink {
    fn new() -> Self {
        Self {
            normalized_hash: FNV_OFFSET_BASIS,
            token_count: 0,
            window: VecDeque::with_capacity(SHINGLE_TOKENS),
            shingles: Vec::new(),
        }
    }

    fn push(&mut self, token: &str) {
        fnv_update(&mut self.normalized_hash, token.as_bytes());
        fnv_update(&mut self.normalized_hash, &[0]);
        self.token_count = self.token_count.saturating_add(1);
        if self.token_count > MAX_UNIT_TOKENS_FOR_SHINGLES {
            return;
        }
        let mut token_hash = FNV_OFFSET_BASIS;
        fnv_update(&mut token_hash, token.as_bytes());
        if self.window.len() == SHINGLE_TOKENS {
            let _ = self.window.pop_front();
        }
        self.window.push_back(token_hash);
        if self.window.len() == SHINGLE_TOKENS {
            let mut shingle_hash = FNV_OFFSET_BASIS;
            for hash in &self.window {
                fnv_update(&mut shingle_hash, &hash.to_le_bytes());
            }
            self.shingles.push(shingle_hash);
        }
    }
}

#[allow(clippy::too_many_lines)] // reason: one lexer dispatch over every supported language.
fn tokenize(text: &str, language: CodeLanguage) -> TokenizedUnit {
    let chars: Vec<char> = text.chars().collect();
    let mut sink = TokenSink::new();
    let mut meaningful = false;
    let mut word = String::new();
    let mut index = 0usize;
    while index < chars.len() {
        let character = chars[index];
        if character.is_whitespace() {
            index += 1;
            continue;
        }
        if language == CodeLanguage::Python && character == '#' {
            index = skip_line_comment(&chars, index);
            continue;
        }
        if language != CodeLanguage::Python
            && character == '/'
            && index + 1 < chars.len()
            && chars[index + 1] == '/'
        {
            index = skip_line_comment(&chars, index);
            continue;
        }
        if language != CodeLanguage::Python
            && character == '/'
            && index + 1 < chars.len()
            && chars[index + 1] == '*'
        {
            index = skip_block_comment(&chars, index, language == CodeLanguage::Rust);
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
        let is_string = match language {
            CodeLanguage::Rust => {
                character == '"' || (character == '\'' && is_rust_char_literal(&chars, index))
            }
            CodeLanguage::Python => character == '"' || character == '\'',
            CodeLanguage::Go => character == '"' || character == '\'' || character == '`',
            CodeLanguage::JavaScript | CodeLanguage::TypeScript | CodeLanguage::Tsx => {
                character == '"' || character == '\'' || character == '`'
            }
            CodeLanguage::C | CodeLanguage::Cpp | CodeLanguage::Java | CodeLanguage::CSharp => {
                character == '"' || character == '\''
            }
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
    }
}

fn is_identifier_start(character: char) -> bool {
    character.is_alphabetic() || character == '_'
}

fn is_identifier_continue(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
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
    }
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
    let mut groups: BTreeMap<(CodeLanguage, u64), Vec<usize>> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        groups
            .entry((unit.language, unit.exact_hash))
            .or_default()
            .push(index);
    }
    let mut clusters = Vec::new();
    for ((language, _), members) in groups {
        if members.len() < 2 {
            continue;
        }
        for &index in &members {
            assigned[index] = true;
        }
        clusters.push(make_cluster(
            DuplicationKind::Exact,
            language,
            members,
            units,
            10_000,
        ));
    }
    clusters
}

fn normalized_clusters(units: &[Unit], assigned: &mut [bool]) -> Vec<Cluster> {
    let mut groups: BTreeMap<(CodeLanguage, u64, u32), Vec<usize>> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        if assigned[index] {
            continue;
        }
        groups
            .entry((unit.language, unit.normalized_hash, unit.tokens))
            .or_default()
            .push(index);
    }
    let mut clusters = Vec::new();
    for ((language, _, _), members) in groups {
        if members.len() < 2 {
            continue;
        }
        for &index in &members {
            assigned[index] = true;
        }
        clusters.push(make_cluster(
            DuplicationKind::Normalized,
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
    let mut index_map: BTreeMap<(CodeLanguage, u64), Vec<usize>> = BTreeMap::new();
    for (unit_index, unit) in units.iter().enumerate() {
        if assigned[unit_index] || unit.index_keys.is_empty() || unit.shingles.is_empty() {
            continue;
        }
        for &key in &unit.index_keys {
            index_map
                .entry((unit.language, key))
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
        if seed.index_keys.is_empty() || seed.shingles.is_empty() {
            continue;
        }
        let matches = near_candidates(
            seed_index,
            seed,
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
            members.push(candidate);
            if similarity < minimum_similarity {
                minimum_similarity = similarity;
            }
        }
        for &index in &members {
            assigned[index] = true;
        }
        clusters.push(make_cluster(
            DuplicationKind::Near,
            seed.language,
            members,
            units,
            minimum_similarity,
        ));
    }
    clusters
}

#[allow(clippy::too_many_arguments)] // reason: one candidate scan carries the index, options and counters.
fn near_candidates(
    seed_index: usize,
    seed: &Unit,
    index_map: &BTreeMap<(CodeLanguage, u64), Vec<usize>>,
    units: &[Unit],
    assigned: &[bool],
    min_similarity_bp: u16,
    reasons: &mut BTreeSet<DuplicationTruncationReason>,
    counters: &mut EngineCounters,
) -> Vec<(usize, u16)> {
    let mut candidate_indices: BTreeSet<usize> = BTreeSet::new();
    let mut saturated = false;
    'collect: for &key in &seed.index_keys {
        let Some(bucket) = index_map.get(&(seed.language, key)) else {
            continue;
        };
        for &candidate in bucket {
            if candidate == seed_index || assigned[candidate] {
                continue;
            }
            if !candidate_indices.contains(&candidate) {
                if candidate_indices.len() >= MAX_NEAR_CANDIDATES {
                    saturated = true;
                    break 'collect;
                }
                candidate_indices.insert(candidate);
            }
        }
    }
    if saturated {
        reasons.insert(DuplicationTruncationReason::NearCandidateCap);
        counters.near_candidate_saturated_seeds =
            counters.near_candidate_saturated_seeds.saturating_add(1);
    }
    let mut matches = Vec::new();
    for candidate in candidate_indices {
        let other = &units[candidate];
        if other.language != seed.language {
            continue;
        }
        let shared = intersection_size(&seed.shingles, &other.shingles);
        // Require at least half of the smaller shingle set (and the absolute floor) so a
        // small unit contained in a large one is not reported as a 50%-similar clone.
        let smaller = seed.shingles.len().min(other.shingles.len());
        let required_shared = MIN_NEAR_SHARED.max(smaller.div_ceil(2));
        if shared < required_shared {
            continue;
        }
        let union = seed
            .shingles
            .len()
            .saturating_add(other.shingles.len())
            .saturating_sub(shared);
        if union == 0 {
            continue;
        }
        let similarity = similarity_basis_points(shared, union);
        if similarity >= min_similarity_bp {
            matches.push((candidate, similarity));
        }
    }
    matches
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
        language,
        tokens,
        lines,
        similarity,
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
        assert_eq!(outcome.retained[1].similarity_metric, "token_set_jaccard");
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
    }
}
