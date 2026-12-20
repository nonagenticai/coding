// Result-shape dispatch and readable formatting for job results and events.

import type {
	AnalysisReport,
	Capabilities,
	CheckResult,
	DuplicationCluster,
	DuplicationLocation,
	DuplicationReport,
	JobEvent,
} from '$lib/api/types';
import { languageLabel, languagesForFamily } from './capabilities';

export type ResultViewKind =
	| 'analysis'
	| 'checks'
	| 'closure'
	| 'hunt'
	| 'command'
	| 'intelligence'
	| 'files'
	| 'tests'
	| 'sbom'
	| 'crate_map'
	| 'parity'
	| 'generic';

function asRecord(value: unknown): Record<string, unknown> | null {
	return value && typeof value === 'object' && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

function safeCount(value: unknown): number {
	return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

function optionalCount(value: unknown): number | null {
	return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

function safeString(value: unknown, fallback = ''): string {
	return typeof value === 'string' ? value : fallback;
}

function optionalString(value: unknown): string | null {
	return typeof value === 'string' ? value : null;
}

function stringList(value: unknown): string[] {
	return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function recordList(value: unknown): Record<string, unknown>[] {
	return Array.isArray(value)
		? value.filter((item): item is Record<string, unknown> => asRecord(item) !== null)
		: [];
}

function numberMap(value: unknown): Record<string, number> {
	const record = asRecord(value);
	if (!record) return {};
	const out: Record<string, number> = {};
	for (const [key, item] of Object.entries(record)) {
		if (typeof item === 'number' && Number.isFinite(item) && item >= 0) out[key] = item;
	}
	return out;
}

function nonEmptyArray(value: unknown): boolean {
	return Array.isArray(value) && value.length > 0;
}

/** Which primary structured view fits a job result object. */
export function resultKind(result: unknown): ResultViewKind {
	const record = asRecord(result);
	if (!record) return 'generic';
	if (nonEmptyArray(record.analysis)) return 'analysis';
	if (isClosureResultRecord(record)) return 'closure';
	if (isHuntResultRecord(record)) return 'hunt';
	if (intelligenceKind(record)) return 'intelligence';
	if (hasParity(record)) return 'parity';
	if (nonEmptyArray(record.sboms)) return 'sbom';
	if (nonEmptyArray(record.crate_maps)) return 'crate_map';
	if (hasTests(record)) return 'tests';
	if (hasCommandOutput(record)) return 'command';
	if (hasFiles(record)) return 'files';
	if (nonEmptyArray(record.checks)) return 'checks';
	return 'generic';
}

function isClosureResultRecord(record: Record<string, unknown>): boolean {
	const schema = typeof record.schema === 'string' ? record.schema : '';
	return (
		schema === 'coding.closure_audit/1' ||
		schema.startsWith('coding.closure_audit/') ||
		schema === 'coding.closures.export/1'
	);
}

function isHuntResultRecord(record: Record<string, unknown>): boolean {
	const schema = typeof record.schema === 'string' ? record.schema : '';
	if (schema === 'coding.hunt/1' || schema.startsWith('coding.hunt')) return true;
	const findings = Array.isArray(record.findings);
	if (!findings) return false;
	const summary = asRecord(record.summary);
	const mode = typeof record.mode === 'string' ? record.mode : '';
	return (
		mode === 'hunt' ||
		mode === 'recheck' ||
		typeof record.files_scanned === 'number' ||
		asRecord(record.recheck) !== null ||
		(summary !== null && typeof summary.total === 'number')
	);
}

function hasCommandOutput(record: Record<string, unknown>): boolean {
	return typeof record.stdout === 'string' || typeof record.stderr === 'string';
}

function hasFiles(record: Record<string, unknown>): boolean {
	if (asRecord(record.files_artifact) !== null) return true;
	return Array.isArray(record.files) && record.files.some((item) => asRecord(item) !== null);
}

function hasTests(record: Record<string, unknown>): boolean {
	return (
		nonEmptyArray(record.tests) || asRecord(record.coverage) !== null || asRecord(record.list_tests) !== null
	);
}

function hasParity(record: Record<string, unknown>): boolean {
	return (
		asRecord(record.parity) !== null ||
		asRecord(record.parity_schema) !== null ||
		asRecord(record.parity_behaviour) !== null
	);
}

export function resultAnalysis(result: unknown): AnalysisReport[] {
	const record = asRecord(result);
	if (!record || !Array.isArray(record.analysis)) return [];
	return record.analysis.filter((item): item is AnalysisReport => !!item && typeof item === 'object');
}

export function resultChecks(result: unknown): CheckResult[] {
	const record = asRecord(result);
	if (!record || !Array.isArray(record.checks)) return [];
	return record.checks.filter((item): item is CheckResult => !!item && typeof item === 'object');
}

/**
 * Checks worth showing under an analysis result (non-analysis checks, or checks that carry
 * findings/output). Plain `analysis:*` status checks are already rendered by the family view.
 */
export function auxiliaryChecks(result: unknown): CheckResult[] {
	if (resultKind(result) !== 'analysis') return [];
	return resultChecks(result).filter(
		(check) =>
			!!check.findings ||
			!!check.output_tail ||
			(typeof check.name === 'string' && !check.name.startsWith('analysis')),
	);
}

export interface NormalizedLocation {
	path: string;
	start_line: number | null;
	end_line: number | null;
	symbol: string | null;
	role: string | null;
}

export interface NormalizedCluster {
	cluster_id: string | null;
	kind: string;
	language: string;
	tokens: number;
	lines: number;
	similarity: number | null;
	similarity_metric: string | null;
	granularity: string | null;
	locations_total: number | null;
	locations_omitted: number | null;
	min_pairwise_similarity_bp: number | null;
	same_file: boolean | null;
	overlap_lines: number | null;
	actionable: boolean | null;
	locations: NormalizedLocation[];
}

export interface NormalizedEngine {
	name: string | null;
	version: string | null;
	contract: string | null;
}

export interface NormalizedKindRow {
	kind: string;
	clusters: number | null;
	locations: number | null;
	files: number | null;
	duplicated_lines: number | null;
	removable_lines: number | null;
	ratio_bp: number | null;
	reported: boolean;
}

export interface NormalizedKindDetail {
	kind: string;
	granularity: string | null;
	role: string | null;
	clusters: number | null;
	locations: number | null;
	files: number | null;
	duplicated_lines: number | null;
	removable_lines: number | null;
	ratio_bp: number | null;
}

export interface NormalizedGateMetric {
	id: string;
	kinds: string[];
	value_bp: number | null;
	passed: boolean | null;
	verdict: string | null;
	advisory: boolean;
}

export interface NormalizedGate {
	metric: string | null;
	basis: string | null;
	kinds: string[];
	threshold_bp: number | null;
	threshold_origin: string | null;
	value_bp: number | null;
	passed: boolean | null;
	exact_normalized_value_bp: number | null;
	exact_normalized_passed: boolean | null;
	comparable_to_jscpd: boolean | null;
	enforced: boolean | null;
	verdict: string | null;
	indeterminate_reason: string | null;
	metrics: NormalizedGateMetric[];
	/** True when the payload has no `/5` `metrics[]`/`verdict` (legacy `/4` gate shape). */
	legacy: boolean;
}

export interface NormalizedSkippedRow {
	key: string;
	label: string;
	count: number;
}

export interface NormalizedUnsupportedExtension {
	extension: string;
	files: number;
}

export interface NormalizedCoverage {
	files_walked: number | null;
	files_eligible: number | null;
	files_outside_scope: number | null;
	files_analyzed: number | null;
	skipped: NormalizedSkippedRow[];
	unsupported_extensions: NormalizedUnsupportedExtension[];
	complete: boolean | null;
	/** True when the payload uses legacy `/4` coverage keys (`files_in_scope`, `excluded_path`). */
	legacy: boolean;
	reported: boolean;
}

export interface NormalizedSampling {
	exhaustive: boolean | null;
	seeds_total: number | null;
	seeds_attempted: number | null;
	seeds_unattempted: number | null;
	reported: boolean;
	/** True when sampling was absent and seeds were reconstructed from legacy `units`. */
	legacy: boolean;
}

export interface NormalizedTruncationField {
	key: string;
	label: string;
	value: number;
}

export interface NormalizedTruncationDetail {
	reason: string;
	/** `discovery` or `delivery` for contract `/6`; null on `/5` and older payloads. */
	scope: string | null;
	fields: NormalizedTruncationField[];
}

export interface NormalizedDiscoveryEnumeration {
	complete: boolean | null;
	units_total: number | null;
	units_eligible: number | null;
	units_represented: number | null;
	units_unrepresentable: number | null;
}

export interface NormalizedDiscoveryRepresentation {
	complete: boolean | null;
	units_with_complete_shingles: number | null;
	shingles_total: number | null;
}

export interface NormalizedDiscoveryCandidates {
	complete: boolean | null;
	candidate_pairs: number | null;
}

export interface NormalizedDiscoveryVerification {
	complete: boolean | null;
	pairs_verified: number | null;
	pairs_remaining: number | null;
}

export interface NormalizedDiscoveryClustering {
	complete: boolean | null;
	clusters_derived: number | null;
}

export interface NormalizedDiscovery {
	complete: boolean | null;
	budget_exhausted: boolean | null;
	cursor: string | null;
	enumeration: NormalizedDiscoveryEnumeration;
	representation: NormalizedDiscoveryRepresentation;
	candidates: NormalizedDiscoveryCandidates;
	verification: NormalizedDiscoveryVerification;
	clustering: NormalizedDiscoveryClustering;
}

export interface NormalizedDelivery {
	clusters_retained: number | null;
	clusters_omitted: number | null;
	items_returned: number | null;
	items_omitted: number | null;
	complete: boolean | null;
}

export interface NormalizedDuplicationReport {
	engine: NormalizedEngine | null;
	mode: string | null;
	discovery: NormalizedDiscovery | null;
	delivery: NormalizedDelivery | null;
	files: number;
	loc: number;
	clusters: number;
	clusters_retained: number | null;
	clusters_omitted: number | null;
	items_returned: number | null;
	items_omitted: number | null;
	duplicated_lines: number;
	ratio_bp: number | null;
	removable_lines: number | null;
	removable_ratio_bp: number | null;
	exact_normalized_duplicated_lines: number | null;
	exact_normalized_ratio_bp: number | null;
	files_with_duplicates: number | null;
	complete: boolean | null;
	truncated: boolean;
	truncation_reasons: string[];
	truncation_details: NormalizedTruncationDetail[];
	by_kind: NormalizedKindRow[];
	by_kind_detail: NormalizedKindDetail[];
	gate: NormalizedGate | null;
	coverage: NormalizedCoverage;
	sampling: NormalizedSampling;
	options: { near_metric: string | null; min_similarity_bp_lowered: boolean | null };
	artifact: {
		format: string | null;
		complete: boolean | null;
		clusters: number | null;
		locations: number | null;
		sha256: string | null;
	} | null;
	same_file_clusters: number;
	overlap_clusters: number;
	actionable_clusters: number;
	cluster_flags_reported: boolean;
	/** True when the payload carries no `/5` markers (engine contract, sampling, coverage `/5` keys). */
	legacy: boolean;
	items: NormalizedCluster[];
}

function numOrNull(value: unknown): number | null {
	return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function boolOrNull(value: unknown): boolean | null {
	return typeof value === 'boolean' ? value : null;
}

function strOrNull(value: unknown): string | null {
	return typeof value === 'string' && value.length > 0 ? value : null;
}

function normaliseLocation(raw: unknown): NormalizedLocation {
	const record = asRecord(raw);
	const path = typeof record?.path === 'string' ? record.path : '—';
	const start =
		typeof record?.start_line === 'number' && Number.isFinite(record.start_line) ? record.start_line : null;
	const end =
		typeof record?.end_line === 'number' && Number.isFinite(record.end_line) ? record.end_line : null;
	const symbol = typeof record?.symbol === 'string' && record.symbol.length > 0 ? record.symbol : null;
	return { path, start_line: start, end_line: end, symbol, role: strOrNull(record?.role) };
}

function normaliseCluster(raw: unknown): NormalizedCluster {
	const record = asRecord(raw);
	return {
		cluster_id: strOrNull(record?.cluster_id),
		kind: typeof record?.kind === 'string' ? record.kind : 'unknown',
		language: typeof record?.language === 'string' ? record.language : '—',
		tokens: safeCount(record?.tokens),
		lines: safeCount(record?.lines),
		similarity: numOrNull(record?.similarity),
		similarity_metric: strOrNull(record?.similarity_metric),
		granularity: strOrNull(record?.granularity),
		locations_total: numOrNull(record?.locations_total),
		locations_omitted: numOrNull(record?.locations_omitted),
		min_pairwise_similarity_bp: numOrNull(record?.min_pairwise_similarity_bp),
		same_file: boolOrNull(record?.same_file),
		overlap_lines: numOrNull(record?.overlap_lines),
		actionable: boolOrNull(record?.actionable),
		locations: Array.isArray(record?.locations) ? record.locations.map(normaliseLocation) : [],
	};
}

const DUPLICATION_KINDS = ['exact', 'normalized', 'near'] as const;

function normaliseByKind(raw: unknown): NormalizedKindRow[] {
	const entries = new Map<string, Record<string, unknown>>();
	if (Array.isArray(raw)) {
		for (const entry of raw) {
			const record = asRecord(entry);
			const kind = strOrNull(record?.kind);
			if (record && kind) entries.set(kind, record);
		}
	}
	const kinds: string[] = [...DUPLICATION_KINDS];
	for (const kind of entries.keys()) {
		if (!kinds.includes(kind)) kinds.push(kind);
	}
	return kinds.map((kind) => {
		const record = entries.get(kind);
		if (!record) {
			return {
				kind,
				clusters: null,
				locations: null,
				files: null,
				duplicated_lines: null,
				removable_lines: null,
				ratio_bp: null,
				reported: false,
			};
		}
		return {
			kind,
			clusters: numOrNull(record.clusters),
			locations: numOrNull(record.locations),
			files: numOrNull(record.files),
			duplicated_lines: numOrNull(record.duplicated_lines),
			removable_lines: numOrNull(record.removable_lines),
			ratio_bp: numOrNull(record.ratio_bp),
			reported: true,
		};
	});
}

function normaliseByKindDetail(raw: unknown): NormalizedKindDetail[] {
	if (!Array.isArray(raw)) return [];
	const details: NormalizedKindDetail[] = [];
	for (const entry of raw) {
		const record = asRecord(entry);
		if (!record) continue;
		details.push({
			kind: strOrNull(record.kind) ?? 'unknown',
			granularity: strOrNull(record.granularity),
			role: strOrNull(record.role),
			clusters: numOrNull(record.clusters),
			locations: numOrNull(record.locations),
			files: numOrNull(record.files),
			duplicated_lines: numOrNull(record.duplicated_lines),
			removable_lines: numOrNull(record.removable_lines),
			ratio_bp: numOrNull(record.ratio_bp),
		});
	}
	return details;
}

function normaliseGate(raw: unknown): NormalizedGate | null {
	const record = asRecord(raw);
	if (!record) return null;
	const rawMetrics = Array.isArray(record.metrics) ? record.metrics : [];
	let metrics: NormalizedGateMetric[] = rawMetrics
		.map((entry) => asRecord(entry))
		.filter((entry): entry is Record<string, unknown> => !!entry)
		.map((entry) => {
			const passed = boolOrNull(entry.passed);
			const verdict = strOrNull(entry.verdict) ?? (passed === null ? null : passed ? 'pass' : 'fail');
			return {
				id: strOrNull(entry.id) ?? 'metric',
				kinds: stringList(entry.kinds),
				value_bp: numOrNull(entry.value_bp),
				passed,
				verdict,
				advisory: entry.advisory === true,
			};
		});
	const legacy = metrics.length === 0;
	if (legacy) {
		// Legacy `/4` gate: one all-kinds union metric plus the exact+normalized comparison fields.
		const passed = boolOrNull(record.passed);
		const exactValue = numOrNull(record.exact_normalized_value_bp);
		const exactPassed = boolOrNull(record.exact_normalized_passed);
		metrics = [];
		if (record.metric !== undefined || passed !== null || record.value_bp !== undefined) {
			metrics.push({
				id: strOrNull(record.metric) ?? 'duplicated-lines-union/v1',
				kinds: stringList(record.kinds),
				value_bp: numOrNull(record.value_bp),
				passed,
				verdict: passed === null ? null : passed ? 'pass' : 'fail',
				advisory: false,
			});
		}
		if (exactValue !== null || exactPassed !== null) {
			metrics.push({
				id: 'exact-normalized-duplicated-lines/v1',
				kinds: stringList(record.kinds).filter((kind) => kind !== 'near'),
				value_bp: exactValue,
				passed: exactPassed,
				verdict: exactPassed === null ? null : exactPassed ? 'pass' : 'fail',
				advisory: false,
			});
		}
	}
	const passed = boolOrNull(record.passed);
	const verdict =
		strOrNull(record.verdict) ??
		(metrics.length > 0 ? metrics[0]!.verdict : passed === null ? null : passed ? 'pass' : 'fail');
	return {
		metric: strOrNull(record.metric),
		basis: strOrNull(record.basis),
		kinds: stringList(record.kinds),
		threshold_bp: numOrNull(record.threshold_bp),
		threshold_origin: strOrNull(record.threshold_origin),
		value_bp: numOrNull(record.value_bp),
		passed,
		exact_normalized_value_bp: numOrNull(record.exact_normalized_value_bp),
		exact_normalized_passed: boolOrNull(record.exact_normalized_passed),
		comparable_to_jscpd: boolOrNull(record.comparable_to_jscpd),
		enforced: boolOrNull(record.enforced),
		verdict,
		indeterminate_reason: strOrNull(record.indeterminate_reason),
		metrics,
		legacy,
	};
}

const SKIPPED_LABELS: Record<string, string> = {
	excluded_scope: 'excluded (scope)',
	excluded_config: 'excluded (repo config)',
	excluded_default: 'excluded (default)',
	excluded_path: 'excluded (path)',
	unsupported_language: 'unsupported language',
	too_large: 'too large',
	unreadable: 'unreadable',
	cap: 'cap',
};

const SKIPPED_ORDER = [
	'excluded_scope',
	'excluded_config',
	'excluded_default',
	'excluded_path',
	'unsupported_language',
	'too_large',
	'unreadable',
	'cap',
];

function normaliseCoverage(raw: unknown): NormalizedCoverage {
	const record = asRecord(raw);
	if (!record) {
		return {
			files_walked: null,
			files_eligible: null,
			files_outside_scope: null,
			files_analyzed: null,
			skipped: [],
			unsupported_extensions: [],
			complete: null,
			legacy: false,
			reported: false,
		};
	}
	const skippedRaw = asRecord(record.files_skipped) ?? {};
	const legacy =
		record.files_eligible === undefined &&
		(record.files_in_scope !== undefined ||
			skippedRaw.outside_scope !== undefined ||
			skippedRaw.excluded_path !== undefined);
	const filesEligible = numOrNull(record.files_eligible) ?? numOrNull(record.files_in_scope);
	const filesOutsideScope = numOrNull(record.files_outside_scope) ?? numOrNull(skippedRaw.outside_scope);
	const skipped: NormalizedSkippedRow[] = [];
	for (const key of SKIPPED_ORDER) {
		const count = numOrNull(skippedRaw[key]);
		if (count !== null) skipped.push({ key, label: SKIPPED_LABELS[key] ?? key, count });
	}
	const extensions: NormalizedUnsupportedExtension[] = [];
	if (Array.isArray(record.unsupported_extensions)) {
		for (const entry of record.unsupported_extensions) {
			const ext = asRecord(entry);
			const extension = strOrNull(ext?.extension);
			if (!extension) continue;
			extensions.push({ extension, files: safeCount(ext?.files) });
		}
	}
	return {
		files_walked: numOrNull(record.files_walked),
		files_eligible: filesEligible,
		files_outside_scope: filesOutsideScope,
		files_analyzed: numOrNull(record.files_analyzed),
		skipped,
		unsupported_extensions: extensions,
		complete: boolOrNull(record.complete),
		legacy,
		reported: true,
	};
}

function normaliseSampling(raw: unknown, units: unknown): NormalizedSampling {
	const record = asRecord(raw);
	if (record) {
		return {
			exhaustive: boolOrNull(record.exhaustive),
			seeds_total: numOrNull(record.seeds_total),
			seeds_attempted: numOrNull(record.seeds_attempted),
			seeds_unattempted: numOrNull(record.seeds_unattempted),
			reported: true,
			legacy: false,
		};
	}
	const unitRecord = asRecord(units);
	if (unitRecord) {
		const total = numOrNull(unitRecord.seeds_total);
		const unattempted = numOrNull(unitRecord.seeds_unattempted);
		if (total !== null || unattempted !== null) {
			const attempted = total !== null && unattempted !== null ? Math.max(0, total - unattempted) : null;
			return {
				exhaustive: null,
				seeds_total: total,
				seeds_attempted: attempted,
				seeds_unattempted: unattempted,
				reported: true,
				legacy: true,
			};
		}
	}
	return {
		exhaustive: null,
		seeds_total: null,
		seeds_attempted: null,
		seeds_unattempted: null,
		reported: false,
		legacy: false,
	};
}

const TRUNCATION_FIELD_LABELS: Record<string, string> = {
	cap: 'cap',
	retained: 'retained',
	omitted: 'omitted',
	files: 'files',
	seeds: 'seeds',
	shingles_dropped: 'shingles dropped',
	affected: 'affected (legacy)',
};

const TRUNCATION_FIELD_ORDER = [
	'cap',
	'retained',
	'omitted',
	'files',
	'seeds',
	'shingles_dropped',
	'affected',
];

function normaliseTruncationDetails(raw: unknown): NormalizedTruncationDetail[] {
	if (!Array.isArray(raw)) return [];
	const details: NormalizedTruncationDetail[] = [];
	for (const entry of raw) {
		const record = asRecord(entry);
		if (!record) continue;
		const keys = new Set<string>();
		for (const key of TRUNCATION_FIELD_ORDER) {
			if (numOrNull(record[key]) !== null) keys.add(key);
		}
		for (const key of Object.keys(record)) {
			if (key !== 'reason' && numOrNull(record[key]) !== null) keys.add(key);
		}
		const ordered = [
			...TRUNCATION_FIELD_ORDER.filter((key) => keys.has(key)),
			...[...keys].filter((key) => !TRUNCATION_FIELD_ORDER.includes(key)).sort(),
		];
		details.push({
			reason: strOrNull(record.reason) ?? 'unknown',
			scope: strOrNull(record.scope)?.toLowerCase() ?? null,
			fields: ordered.map((key) => ({
				key,
				label: TRUNCATION_FIELD_LABELS[key] ?? key.replaceAll('_', ' '),
				value: numOrNull(record[key]) ?? 0,
			})),
		});
	}
	return details;
}

function normaliseDiscovery(raw: unknown): NormalizedDiscovery | null {
	const record = asRecord(raw);
	if (!record) return null;
	const enumeration = asRecord(record.enumeration) ?? {};
	const representation = asRecord(record.representation) ?? {};
	const candidates = asRecord(record.candidates) ?? {};
	const verification = asRecord(record.verification) ?? {};
	const clustering = asRecord(record.clustering) ?? {};
	return {
		complete: boolOrNull(record.complete),
		budget_exhausted: boolOrNull(record.budget_exhausted),
		cursor: strOrNull(record.cursor),
		enumeration: {
			complete: boolOrNull(enumeration.complete),
			units_total: numOrNull(enumeration.units_total),
			units_eligible: numOrNull(enumeration.units_eligible),
			units_represented: numOrNull(enumeration.units_represented),
			units_unrepresentable: numOrNull(enumeration.units_unrepresentable),
		},
		representation: {
			complete: boolOrNull(representation.complete),
			units_with_complete_shingles: numOrNull(representation.units_with_complete_shingles),
			shingles_total: numOrNull(representation.shingles_total),
		},
		candidates: {
			complete: boolOrNull(candidates.complete),
			candidate_pairs: numOrNull(candidates.candidate_pairs),
		},
		verification: {
			complete: boolOrNull(verification.complete),
			pairs_verified: numOrNull(verification.pairs_verified),
			pairs_remaining: numOrNull(verification.pairs_remaining),
		},
		clustering: {
			complete: boolOrNull(clustering.complete),
			clusters_derived: numOrNull(clustering.clusters_derived),
		},
	};
}

function normaliseDelivery(raw: unknown, report: Record<string, unknown> | null): NormalizedDelivery | null {
	const record = asRecord(raw);
	if (!record) return null;
	return {
		clusters_retained: numOrNull(record.clusters_retained) ?? numOrNull(report?.clusters_retained),
		clusters_omitted: numOrNull(record.clusters_omitted) ?? numOrNull(report?.clusters_omitted),
		items_returned: numOrNull(record.items_returned) ?? numOrNull(report?.items_returned),
		items_omitted: numOrNull(record.items_omitted) ?? numOrNull(report?.items_omitted),
		complete: boolOrNull(record.complete),
	};
}

/** Modern `/5`+ contracts: `/6` is additive, so legacy fallbacks must not trigger on it. */
function isModernDuplicationContract(contract: string | null): boolean {
	if (!contract) return false;
	const match = /^coding\.duplication\/(\d+)$/.exec(contract);
	if (match) return Number(match[1]) >= 5;
	return contract.endsWith('/5') || contract.endsWith('/6');
}

/** Defensive normalisation of the duplication report (missing fields become zero/empty/null). */
export function normalizeDuplicationReport(
	raw: DuplicationReport | null | undefined,
): NormalizedDuplicationReport {
	const record = asRecord(raw);
	const items = Array.isArray(record?.items)
		? (record.items as DuplicationCluster[]).map(normaliseCluster)
		: [];
	const clusters =
		typeof record?.clusters === 'number' && Number.isFinite(record.clusters)
			? safeCount(record.clusters)
			: items.length;
	const engineRecord = asRecord(record?.engine);
	const engine = engineRecord
		? {
				name: strOrNull(engineRecord.name),
				version: strOrNull(engineRecord.version),
				contract: strOrNull(engineRecord.contract),
			}
		: null;
	const coverage = normaliseCoverage(record?.coverage);
	const sampling = normaliseSampling(record?.sampling, record?.units);
	const discovery = normaliseDiscovery(record?.discovery);
	const delivery = normaliseDelivery(record?.delivery, record);
	const truncationDetails = normaliseTruncationDetails(record?.truncation_details);
	const rawReasons = stringList(record?.truncation_reasons);
	const detailReasons = [
		...new Set(truncationDetails.map((detail) => detail.reason).filter((reason) => reason !== 'unknown')),
	];
	const truncationReasons = rawReasons.length ? rawReasons : detailReasons;
	const optionsRecord = asRecord(record?.options);
	const artifactRecord = asRecord(record?.artifact);
	const sameFileClusters = items.filter((item) => item.same_file === true).length;
	const overlapClusters = items.filter((item) => (item.overlap_lines ?? 0) > 0).length;
	const actionableClusters = items.filter((item) => item.actionable === true).length;
	const clusterFlagsReported = items.some(
		(item) =>
			item.same_file !== null ||
			item.overlap_lines !== null ||
			item.actionable !== null ||
			item.min_pairwise_similarity_bp !== null,
	);
	const legacy =
		!isModernDuplicationContract(engine?.contract ?? null) &&
		!record?.sampling &&
		!record?.discovery &&
		!record?.delivery &&
		(!coverage.reported || coverage.legacy);
	return {
		engine,
		mode: strOrNull(record?.mode),
		discovery,
		delivery,
		files: safeCount(record?.files),
		loc: safeCount(record?.loc),
		clusters,
		clusters_retained: numOrNull(record?.clusters_retained) ?? delivery?.clusters_retained ?? null,
		clusters_omitted: numOrNull(record?.clusters_omitted) ?? delivery?.clusters_omitted ?? null,
		items_returned: numOrNull(record?.items_returned) ?? delivery?.items_returned ?? null,
		items_omitted: numOrNull(record?.items_omitted) ?? delivery?.items_omitted ?? null,
		duplicated_lines: safeCount(record?.duplicated_lines),
		ratio_bp: numOrNull(record?.ratio_bp),
		removable_lines: numOrNull(record?.removable_lines),
		removable_ratio_bp: numOrNull(record?.removable_ratio_bp),
		exact_normalized_duplicated_lines: numOrNull(record?.exact_normalized_duplicated_lines),
		exact_normalized_ratio_bp: numOrNull(record?.exact_normalized_ratio_bp),
		files_with_duplicates: numOrNull(record?.files_with_duplicates),
		complete: boolOrNull(record?.complete),
		truncated: record?.truncated === true,
		truncation_reasons: truncationReasons,
		truncation_details: truncationDetails,
		by_kind: normaliseByKind(record?.by_kind),
		by_kind_detail: normaliseByKindDetail(record?.by_kind_detail),
		gate: normaliseGate(record?.gate),
		coverage,
		sampling,
		options: {
			near_metric: strOrNull(optionsRecord?.near_metric),
			min_similarity_bp_lowered: boolOrNull(optionsRecord?.min_similarity_bp_lowered),
		},
		artifact: artifactRecord
			? {
					format: strOrNull(artifactRecord.format),
					complete: boolOrNull(artifactRecord.complete),
					clusters: numOrNull(artifactRecord.clusters),
					locations: numOrNull(artifactRecord.locations),
					sha256: strOrNull(artifactRecord.sha256),
				}
			: null,
		same_file_clusters: sameFileClusters,
		overlap_clusters: overlapClusters,
		actionable_clusters: actionableClusters,
		cluster_flags_reported: clusterFlagsReported,
		legacy,
		items,
	};
}

/** Basis points (0..10000) as a percentage: 10000 -> 100%, 7500 -> 75%, 3333 -> 33.3%. */
export function formatSimilarity(basisPoints: number | null | undefined): string {
	if (basisPoints == null || !Number.isFinite(basisPoints)) return '—';
	const clamped = Math.min(10_000, Math.max(0, basisPoints));
	const percent = clamped / 100;
	return Number.isInteger(percent) ? `${percent}%` : `${percent.toFixed(1)}%`;
}

/** A duplication location as `path:start_line–end_line` (path alone when lines are absent). */
export function locationLabel(location: NormalizedLocation | DuplicationLocation): string {
	const path = location.path || '—';
	const start = location.start_line;
	const end = location.end_line;
	if (typeof start === 'number' && typeof end === 'number') return `${path}:${start}–${end}`;
	if (typeof start === 'number') return `${path}:${start}`;
	return path;
}

export function clusterKindVariant(kind: string): 'ok' | 'accent' | 'warn' | 'muted' {
	if (kind === 'exact') return 'ok';
	if (kind === 'normalized') return 'accent';
	if (kind === 'near') return 'warn';
	return 'muted';
}

/** Friendly language names supported by one analyze family, from capabilities. */
export function supportedLanguages(caps: Capabilities | null | undefined, familyName: string): string[] {
	return languagesForFamily(caps, familyName).map((ecosystem) => languageLabel(ecosystem));
}

export function familyStatusLabel(status: string | null | undefined): string {
	if (status === 'ran') return 'ran';
	if (status === 'failed') return 'failed';
	if (status === 'unsupported') return 'unsupported';
	return status && status.length > 0 ? status : 'unknown';
}

/** One-line readable summary for an event timeline row (payloads stay expandable). */
export function eventSummary(event: Pick<JobEvent, 'kind' | 'payload'> | null | undefined): string {
	if (!event || event.payload === undefined || event.payload === null) return '';
	const payload = event.payload;
	if (typeof payload === 'string') return payload.slice(0, 120);
	const record = asRecord(payload);
	if (!record) return Array.isArray(payload) ? `${payload.length} entries` : '';
	if (typeof record.status === 'string') return `status ${record.status}`;
	const input = asRecord(record.input);
	if (input && typeof input.kind === 'string') return `job kind ${input.kind}`;
	if (typeof record.kind === 'string') return `job kind ${record.kind}`;
	if (record.polled === true) return 'heartbeat';
	if (record.requested === true) return 'cancel requested';
	if (typeof record.error === 'string') return record.error.slice(0, 120);
	const keys = Object.keys(record);
	if (keys.length === 0) return '';
	return keys.length > 3 ? `${keys.slice(0, 3).join(', ')}…` : keys.join(', ');
}

// ── Hunt results (`coding.hunt/1`: hunt and recheck) ─────────────────────────────────────────

export interface HuntFindingView {
	rule_id: string;
	severity: string;
	category: string;
	message: string;
	file: string;
	line: number | null;
	column: number | null;
	evidence: string;
	fingerprint: string;
}

export interface HuntUnchangedView {
	fingerprint: string;
	rule_id: string;
	severity: string;
	file: string;
	line: number | null;
}

export interface HuntRecheckView {
	baseline_job_id: string;
	baseline_findings: number;
	current_findings: number;
	new_findings: HuntFindingView[];
	fixed_findings: HuntFindingView[];
	unchanged: HuntUnchangedView[];
	counts: { new: number; fixed: number; unchanged: number };
}

export interface HuntResultView {
	schema: string | null;
	mode: string;
	profile: string | null;
	profiles_applied: string[];
	findings: HuntFindingView[];
	summary: {
		total: number;
		by_severity: Record<string, number>;
		by_rule: Record<string, number>;
	};
	files_scanned: number;
	files_skipped: number;
	truncated: boolean;
	digest: string | null;
	recheck: HuntRecheckView | null;
}

function normalizeHuntFinding(raw: unknown): HuntFindingView | null {
	const record = asRecord(raw);
	if (!record) return null;
	const file = safeString(record.file, safeString(record.path));
	return {
		rule_id: safeString(record.rule_id, safeString(record.id)),
		severity: safeString(record.severity, 'unknown'),
		category: safeString(record.category),
		message: safeString(record.message, safeString(record.title)),
		file,
		line: optionalCount(record.line),
		column: optionalCount(record.column),
		evidence: safeString(record.evidence),
		fingerprint: safeString(record.fingerprint),
	};
}

function normalizeHuntFindings(value: unknown): HuntFindingView[] {
	const out: HuntFindingView[] = [];
	for (const item of Array.isArray(value) ? value : []) {
		const finding = normalizeHuntFinding(item);
		if (finding) out.push(finding);
	}
	return out;
}

function normalizeRecheckRecord(record: Record<string, unknown>): HuntRecheckView {
	const newFindings = normalizeHuntFindings(Array.isArray(record.new) ? record.new : record.new_findings);
	const fixedFindings = normalizeHuntFindings(
		Array.isArray(record.fixed) ? record.fixed : record.fixed_findings,
	);
	const unchangedRaw = Array.isArray(record.unchanged) ? record.unchanged : [];
	const unchanged: HuntUnchangedView[] = [];
	for (const item of unchangedRaw) {
		const row = asRecord(item);
		if (!row) continue;
		unchanged.push({
			fingerprint: safeString(row.fingerprint),
			rule_id: safeString(row.rule_id),
			severity: safeString(row.severity, 'unknown'),
			file: safeString(row.file, safeString(row.path)),
			line: optionalCount(row.line),
		});
	}
	const countsRecord = asRecord(record.counts);
	const counts = {
		new: optionalCount(countsRecord?.new) ?? optionalCount(record.new_count) ?? newFindings.length,
		fixed: optionalCount(countsRecord?.fixed) ?? optionalCount(record.fixed_count) ?? fixedFindings.length,
		unchanged:
			optionalCount(countsRecord?.unchanged) ?? optionalCount(record.unchanged_count) ?? unchanged.length,
	};
	return {
		baseline_job_id: safeString(record.baseline_job_id),
		baseline_findings: optionalCount(record.baseline_findings) ?? 0,
		current_findings: optionalCount(record.current_findings) ?? 0,
		new_findings: newFindings,
		fixed_findings: fixedFindings,
		unchanged,
		counts,
	};
}

/** Normalize a `hunt`/`hunt_recheck` result; null when the shape is not a hunt result. */
export function resultHunt(result: unknown): HuntResultView | null {
	const record = asRecord(result);
	if (!record || !isHuntResultRecord(record)) return null;
	const findings = normalizeHuntFindings(record.findings);
	const summaryRecord = asRecord(record.summary);
	const bySeverity = numberMap(summaryRecord?.by_severity);
	const byRule = numberMap(summaryRecord?.by_rule);
	if (Object.keys(bySeverity).length === 0) {
		for (const finding of findings) {
			bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
		}
	}
	if (Object.keys(byRule).length === 0) {
		for (const finding of findings) {
			if (!finding.rule_id) continue;
			byRule[finding.rule_id] = (byRule[finding.rule_id] ?? 0) + 1;
		}
	}
	const total =
		optionalCount(summaryRecord?.total) ?? optionalCount(record.total_findings) ?? findings.length;
	const recheckRecord = asRecord(record.recheck);
	return {
		schema: optionalString(record.schema),
		mode: safeString(record.mode, recheckRecord ? 'recheck' : 'hunt'),
		profile: optionalString(record.profile),
		profiles_applied: stringList(record.profiles_applied),
		findings,
		summary: { total, by_severity: bySeverity, by_rule: byRule },
		files_scanned: safeCount(record.files_scanned),
		files_skipped: safeCount(record.files_skipped),
		truncated: record.truncated === true,
		digest: optionalString(record.digest),
		recheck: recheckRecord ? normalizeRecheckRecord(recheckRecord) : null,
	};
}

// ── Closure audit results (`coding.closure_audit/1`, `coding.closures.export/1`) ────────────

export interface ClosureFindingView {
	rule_id: string;
	severity: string;
	category: string;
	classification: string;
	message: string;
	closed_ref: string;
	path: string;
	line: number | null;
	evidence: string;
	fingerprint: string;
}

export interface ClosureUnchangedView {
	fingerprint: string;
	rule_id: string;
	severity: string;
	closed_ref: string;
	path: string;
	line: number | null;
}

export interface ClosureRecheckView {
	baseline_job_id: string;
	baseline_findings: number;
	current_findings: number;
	counts: { new: number; fixed: number; unchanged: number };
	new_findings: ClosureFindingView[];
	fixed_findings: ClosureFindingView[];
	unchanged: ClosureUnchangedView[];
}

export interface ClosureSnapshotSummaryView {
	issues: number;
	pulls: number;
	open_issues: number;
	truncated: boolean;
	truncated_sections: string[];
}

export interface ClosureAuditView {
	schema: string | null;
	mode: string;
	repo: string | null;
	as_of: string | null;
	source_commit: string | null;
	snapshot_digest: string | null;
	rule_set: string | null;
	findings: ClosureFindingView[];
	summary: {
		total: number;
		by_severity: Record<string, number>;
		by_rule: Record<string, number>;
		by_classification: Record<string, number>;
	};
	files_scanned: number;
	items_checked: number;
	truncated: boolean;
	source_truncated: boolean;
	digest: string | null;
	recheck: ClosureRecheckView | null;
	snapshot: ClosureSnapshotSummaryView | null;
}

function normalizeClosureFinding(raw: unknown): ClosureFindingView | null {
	const record = asRecord(raw);
	if (!record) return null;
	return {
		rule_id: safeString(record.rule_id),
		severity: safeString(record.severity, 'unknown'),
		category: safeString(record.category),
		classification: safeString(record.classification, 'confirmed'),
		message: safeString(record.message),
		closed_ref: safeString(record.closed_ref),
		path: safeString(record.path),
		line: optionalCount(record.line),
		evidence: safeString(record.evidence),
		fingerprint: safeString(record.fingerprint),
	};
}

function normalizeClosureFindings(value: unknown): ClosureFindingView[] {
	const out: ClosureFindingView[] = [];
	for (const item of Array.isArray(value) ? value : []) {
		const finding = normalizeClosureFinding(item);
		if (finding) out.push(finding);
	}
	return out;
}

function normalizeClosureRecheck(record: Record<string, unknown>): ClosureRecheckView {
	const newFindings = normalizeClosureFindings(record.new);
	const fixedFindings = normalizeClosureFindings(record.fixed);
	const unchanged: ClosureUnchangedView[] = [];
	for (const item of Array.isArray(record.unchanged) ? record.unchanged : []) {
		const row = asRecord(item);
		if (!row) continue;
		unchanged.push({
			fingerprint: safeString(row.fingerprint),
			rule_id: safeString(row.rule_id),
			severity: safeString(row.severity, 'unknown'),
			closed_ref: safeString(row.closed_ref),
			path: safeString(row.path),
			line: optionalCount(row.line),
		});
	}
	const countsRecord = asRecord(record.counts);
	return {
		baseline_job_id: safeString(record.baseline_job_id),
		baseline_findings: optionalCount(record.baseline_findings) ?? 0,
		current_findings: optionalCount(record.current_findings) ?? 0,
		counts: {
			new: optionalCount(countsRecord?.new) ?? newFindings.length,
			fixed: optionalCount(countsRecord?.fixed) ?? fixedFindings.length,
			unchanged: optionalCount(countsRecord?.unchanged) ?? unchanged.length,
		},
		new_findings: newFindings,
		fixed_findings: fixedFindings,
		unchanged,
	};
}

/** Normalize a closure audit or closure snapshot export result; null for any other shape. */
export function resultClosure(result: unknown): ClosureAuditView | null {
	const record = asRecord(result);
	if (!record || !isClosureResultRecord(record)) return null;
	const findings = normalizeClosureFindings(record.findings);
	const summaryRecord = asRecord(record.summary);
	const bySeverity = numberMap(summaryRecord?.by_severity);
	const byRule = numberMap(summaryRecord?.by_rule);
	const byClassification = numberMap(summaryRecord?.by_classification);
	if (Object.keys(bySeverity).length === 0) {
		for (const finding of findings) {
			bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
		}
	}
	if (Object.keys(byRule).length === 0) {
		for (const finding of findings) {
			if (!finding.rule_id) continue;
			byRule[finding.rule_id] = (byRule[finding.rule_id] ?? 0) + 1;
		}
	}
	if (Object.keys(byClassification).length === 0) {
		for (const finding of findings) {
			byClassification[finding.classification] = (byClassification[finding.classification] ?? 0) + 1;
		}
	}
	const snapshotRecord = asRecord(record.snapshot);
	const recheckRecord = asRecord(record.recheck);
	return {
		schema: optionalString(record.schema),
		mode: safeString(record.mode, snapshotRecord ? 'snapshot' : 'audit'),
		repo: optionalString(record.repo),
		as_of: optionalString(record.as_of),
		source_commit: optionalString(record.source_commit),
		snapshot_digest: optionalString(record.snapshot_digest),
		rule_set: optionalString(record.rule_set),
		findings,
		summary: {
			total: optionalCount(summaryRecord?.total) ?? findings.length,
			by_severity: bySeverity,
			by_rule: byRule,
			by_classification: byClassification,
		},
		files_scanned: safeCount(record.files_scanned),
		items_checked: safeCount(record.items_checked),
		truncated: record.truncated === true,
		source_truncated: record.source_truncated === true,
		digest: optionalString(record.digest),
		recheck: recheckRecord ? normalizeClosureRecheck(recheckRecord) : null,
		snapshot: snapshotRecord
			? {
					issues: Array.isArray(snapshotRecord.issues) ? snapshotRecord.issues.length : 0,
					pulls: Array.isArray(snapshotRecord.pulls) ? snapshotRecord.pulls.length : 0,
					open_issues: Array.isArray(snapshotRecord.open_issues) ? snapshotRecord.open_issues.length : 0,
					truncated: snapshotRecord.truncated === true,
					truncated_sections: stringList(snapshotRecord.truncated_sections),
				}
			: null,
	};
}

// ── Command results (`stdout`, `stderr`) ─────────────────────────────────────────────────────

export interface CommandResultView {
	stdout: string;
	stderr: string;
	stdout_truncated: boolean;
	stderr_truncated: boolean;
}

/** Normalize the bounded stdout/stderr of a `command` job result. */
export function resultCommand(result: unknown): CommandResultView | null {
	const record = asRecord(result);
	if (!record || !hasCommandOutput(record)) return null;
	return {
		stdout: safeString(record.stdout),
		stderr: safeString(record.stderr),
		stdout_truncated: record.stdout_truncated === true,
		stderr_truncated: record.stderr_truncated === true,
	};
}

// ── Worker code-intelligence results (`coding.graph/1` etc.) ─────────────────────────────────

export type IntelligenceKind = 'graph' | 'diagram' | 'architecture' | 'traceability' | 'impact';

const INTELLIGENCE_SCHEMA_KINDS: Record<string, IntelligenceKind> = {
	'coding.graph/1': 'graph',
	'coding.diagram/1': 'diagram',
	'coding.architecture/1': 'architecture',
	'coding.traceability/1': 'traceability',
	'coding.impact/1': 'impact',
};

/** The graph document: the worker `graph` job nests `GraphResponse.graph` under `graph`. */
function graphDocumentRecord(record: Record<string, unknown>): Record<string, unknown> | null {
	const nested = asRecord(record.graph);
	if (nested && Array.isArray(nested.nodes) && Array.isArray(nested.edges)) return nested;
	if (Array.isArray(record.nodes) && Array.isArray(record.edges)) return record;
	return null;
}

function intelligenceKind(record: Record<string, unknown>): IntelligenceKind | null {
	const schema = typeof record.schema === 'string' ? record.schema : '';
	const schemaKind = INTELLIGENCE_SCHEMA_KINDS[schema];
	if (schemaKind) {
		if (schemaKind === 'graph' && graphDocumentRecord(record)) return 'graph';
		if (schemaKind === 'diagram' && Array.isArray(record.diagrams)) return 'diagram';
		if (
			schemaKind === 'architecture' &&
			Array.isArray(record.components) &&
			Array.isArray(record.interfaces)
		) {
			return 'architecture';
		}
		if (schemaKind === 'traceability' && Array.isArray(record.scenarios)) return 'traceability';
		if (schemaKind === 'impact' && Array.isArray(record.changed_paths)) return 'impact';
	}
	if (graphDocumentRecord(record)) return 'graph';
	if (Array.isArray(record.diagrams)) return 'diagram';
	if (
		Array.isArray(record.components) &&
		Array.isArray(record.interfaces) &&
		Array.isArray(record.entrypoints)
	) {
		return 'architecture';
	}
	if (Array.isArray(record.scenarios) && Array.isArray(record.anchors) && asRecord(record.counts) !== null) {
		return 'traceability';
	}
	if (Array.isArray(record.changed_paths) && asRecord(record.affected) !== null) return 'impact';
	return null;
}

export interface GraphNodeView {
	id: string;
	kind: string;
	name: string;
	path: string | null;
	language: string | null;
	start_line: number | null;
	end_line: number | null;
}

export interface GraphEdgeView {
	from: string;
	to: string;
	kind: string;
	confidence: string | null;
	path: string | null;
	line: number | null;
}

export interface GraphCyclesView {
	method: string;
	modules: number;
	edges: number;
	cycles: string[][];
}

export interface GraphCouplingView {
	module: string;
	files: number;
	symbols: number;
	afferent: number;
	efferent: number;
	instability_permille: number;
}

export interface GraphRouteView {
	method: string;
	route: string;
	framework: string;
	handler: string | null;
	file: string;
	line: number | null;
}

export interface GraphDeadCandidateView {
	id: string;
	name: string;
	path: string;
	kind: string;
	line: number | null;
	reason: string;
}

export interface GraphDeadCodeView {
	method: string;
	candidates: GraphDeadCandidateView[];
	total: number;
	truncated: boolean;
}

export interface GraphBoundaryViolationView {
	rule: string;
	from_module: string;
	to_module: string;
	from_file: string;
	to_file: string;
}

export interface GraphBoundariesView {
	method: string;
	config_found: boolean;
	rules_checked: number;
	violations: GraphBoundaryViolationView[];
}

export interface GraphAnalysesView {
	schema: string | null;
	requested: string[];
	cycles: GraphCyclesView | null;
	coupling: GraphCouplingView[];
	routes: GraphRouteView[];
	dead_code: GraphDeadCodeView | null;
	boundaries: GraphBoundariesView | null;
	truncated: boolean;
	digest: string | null;
}

export interface GraphResultView {
	nodes: GraphNodeView[];
	edges: GraphEdgeView[];
	files_parsed: number;
	files_skipped: number;
	truncated: boolean;
	nodes_by_kind: Record<string, number>;
	edges_by_kind: Record<string, number>;
	analyses: GraphAnalysesView | null;
}

export interface DiagramNodeView {
	id: string;
	label: string;
	kind: string;
	details: string | null;
	path: string | null;
	line: number | null;
}

export interface DiagramEdgeView {
	from: string;
	to: string;
	kind: string;
	label: string | null;
}

export interface DiagramView {
	kind: string;
	method: string;
	nodes: DiagramNodeView[];
	edges: DiagramEdgeView[];
	truncated: boolean;
	formats: Record<string, string>;
	digest: string | null;
}

export interface DiagramResultView {
	diagrams: DiagramView[];
}

export interface ArchitectureComponentView {
	id: string;
	name: string;
	path: string;
	kind: string;
	languages: string[];
	files: number;
	symbols: number;
	dependencies: string[];
}

export interface ArchitectureInterfaceView {
	id: string;
	kind: string;
	method: string;
	route: string;
	framework: string;
	handler: string | null;
	component: string | null;
	file: string;
	line: number | null;
}

export interface ArchitectureDataEntityView {
	id: string;
	name: string;
	columns: { name: string; type_hint: string }[];
	file: string;
	line: number | null;
	source: string;
}

export interface ArchitectureDependencyView {
	id: string;
	name: string;
	ecosystem: string;
	manifest: string | null;
}

export interface ArchitectureNamedView {
	id: string;
	kind: string;
	name: string;
	file: string;
	line: number | null;
}

export interface ArchitectureResultView {
	components: ArchitectureComponentView[];
	interfaces: ArchitectureInterfaceView[];
	data: ArchitectureDataEntityView[];
	external_dependencies: ArchitectureDependencyView[];
	integrations: ArchitectureNamedView[];
	entrypoints: ArchitectureNamedView[];
	dependency_edges: { from: string; to: string }[];
	rules: unknown;
}

export interface TraceabilityScenarioView {
	id: string;
	name: string;
	feature: string;
	verify: string | null;
	path: string;
	line: number | null;
	tags: string[];
	steps: string[];
	tests: string[];
	symbols: string[];
	status: string;
}

export interface TraceabilityAnchorView {
	id: string;
	kind: string | null;
	status: string;
	matches: {
		node_id: string;
		kind: string;
		name: string;
		path: string | null;
		line: number | null;
	}[];
}

export interface TraceabilityResultView {
	scenarios: TraceabilityScenarioView[];
	anchors: TraceabilityAnchorView[];
	gaps: { kind: string; id: string; detail: string }[];
	unmapped: { components: string[]; routes: string[] };
	counts: {
		scenarios: number;
		scenarios_without_test: number;
		anchors_matched: number;
		anchors_missing: number;
		anchors_ambiguous: number;
		gaps: number;
		unmapped_components: number;
		unmapped_routes: number;
	};
}

export interface ImpactResultView {
	changed_paths: string[];
	affected: {
		files: string[];
		symbols: string[];
		components: string[];
		routes: string[];
		tests: string[];
		scenarios: string[];
	};
	counts: {
		changed_paths: number;
		files: number;
		symbols: number;
		components: number;
		routes: number;
		tests: number;
		scenarios: number;
	};
	truncated: boolean;
}

export interface IntelligenceResultView {
	kind: IntelligenceKind;
	schema: string | null;
	digest: string | null;
	workspaces: { id: string; revision: number | null }[];
	graph: GraphResultView | null;
	diagram: DiagramResultView | null;
	architecture: ArchitectureResultView | null;
	traceability: TraceabilityResultView | null;
	impact: ImpactResultView | null;
}

function normalizeWorkspaces(value: unknown): { id: string; revision: number | null }[] {
	return recordList(value).map((item) => ({
		id: safeString(item.id),
		revision: optionalCount(item.revision),
	}));
}

function normalizeGraphAnalyses(raw: unknown): GraphAnalysesView | null {
	const record = asRecord(raw);
	if (!record) return null;
	const cyclesRecord = asRecord(record.cycles);
	const deadRecord = asRecord(record.dead_code);
	const boundariesRecord = asRecord(record.boundaries);
	return {
		schema: optionalString(record.schema),
		requested: stringList(record.requested),
		cycles: cyclesRecord
			? {
					method: safeString(cyclesRecord.method),
					modules: safeCount(cyclesRecord.modules),
					edges: safeCount(cyclesRecord.edges),
					cycles: (Array.isArray(cyclesRecord.cycles) ? cyclesRecord.cycles : []).map((cycle) =>
						stringList(cycle),
					),
				}
			: null,
		coupling: recordList(record.coupling).map((item) => ({
			module: safeString(item.module),
			files: safeCount(item.files),
			symbols: safeCount(item.symbols),
			afferent: safeCount(item.afferent),
			efferent: safeCount(item.efferent),
			instability_permille: safeCount(item.instability_permille),
		})),
		routes: recordList(record.routes).map((item) => ({
			method: safeString(item.method),
			route: safeString(item.route),
			framework: safeString(item.framework),
			handler: optionalString(item.handler),
			file: safeString(item.file),
			line: optionalCount(item.line),
		})),
		dead_code: deadRecord
			? {
					method: safeString(deadRecord.method),
					candidates: recordList(deadRecord.candidates).map((item) => ({
						id: safeString(item.id),
						name: safeString(item.name),
						path: safeString(item.path),
						kind: safeString(item.kind),
						line: optionalCount(item.line),
						reason: safeString(item.reason),
					})),
					total: safeCount(deadRecord.total),
					truncated: deadRecord.truncated === true,
				}
			: null,
		boundaries: boundariesRecord
			? {
					method: safeString(boundariesRecord.method),
					config_found: boundariesRecord.config_found === true,
					rules_checked: safeCount(boundariesRecord.rules_checked),
					violations: recordList(boundariesRecord.violations).map((item) => ({
						rule: safeString(item.rule),
						from_module: safeString(item.from_module),
						to_module: safeString(item.to_module),
						from_file: safeString(item.from_file),
						to_file: safeString(item.to_file),
					})),
				}
			: null,
		truncated: record.truncated === true,
		digest: optionalString(record.digest),
	};
}

function normalizeGraph(record: Record<string, unknown>): GraphResultView {
	const document = graphDocumentRecord(record) ?? record;
	const nodes: GraphNodeView[] = recordList(document.nodes).map((item) => ({
		id: safeString(item.id),
		kind: safeString(item.kind, 'unknown'),
		name: safeString(item.name),
		path: optionalString(item.path),
		language: optionalString(item.language),
		start_line: optionalCount(item.start_line),
		end_line: optionalCount(item.end_line),
	}));
	const edges: GraphEdgeView[] = recordList(document.edges).map((item) => ({
		from: safeString(item.from),
		to: safeString(item.to),
		kind: safeString(item.kind, 'unknown'),
		confidence: optionalString(item.confidence),
		path: optionalString(item.path),
		line: optionalCount(item.line),
	}));
	const nodesByKind: Record<string, number> = {};
	for (const node of nodes) nodesByKind[node.kind] = (nodesByKind[node.kind] ?? 0) + 1;
	const edgesByKind: Record<string, number> = {};
	for (const edge of edges) edgesByKind[edge.kind] = (edgesByKind[edge.kind] ?? 0) + 1;
	return {
		nodes,
		edges,
		files_parsed: safeCount(document.files_parsed),
		files_skipped: safeCount(document.files_skipped),
		truncated: document.truncated === true,
		nodes_by_kind: nodesByKind,
		edges_by_kind: edgesByKind,
		analyses: normalizeGraphAnalyses(record.analyses),
	};
}

function normalizeDiagrams(record: Record<string, unknown>): DiagramResultView {
	const diagrams: DiagramView[] = recordList(record.diagrams).map((item) => {
		const formats: Record<string, string> = {};
		const formatsRecord = asRecord(item.formats);
		if (formatsRecord) {
			for (const [format, text] of Object.entries(formatsRecord)) {
				if (typeof text === 'string') formats[format] = text;
			}
		}
		return {
			kind: safeString(item.kind, 'diagram'),
			method: safeString(item.method),
			nodes: recordList(item.nodes).map((node) => ({
				id: safeString(node.id),
				label: safeString(node.label, safeString(node.name)),
				kind: safeString(node.kind),
				details: optionalString(node.details),
				path: optionalString(node.path),
				line: optionalCount(node.line),
			})),
			edges: recordList(item.edges).map((edge) => ({
				from: safeString(edge.from),
				to: safeString(edge.to),
				kind: safeString(edge.kind),
				label: optionalString(edge.label),
			})),
			truncated: item.truncated === true,
			formats,
			digest: optionalString(item.digest),
		};
	});
	return { diagrams };
}

function normalizeArchitecture(record: Record<string, unknown>): ArchitectureResultView {
	return {
		components: recordList(record.components).map((item) => ({
			id: safeString(item.id),
			name: safeString(item.name),
			path: safeString(item.path),
			kind: safeString(item.kind),
			languages: stringList(item.languages),
			files: safeCount(item.files),
			symbols: safeCount(item.symbols),
			dependencies: stringList(item.dependencies),
		})),
		interfaces: recordList(record.interfaces).map((item) => ({
			id: safeString(item.id),
			kind: safeString(item.kind),
			method: safeString(item.method),
			route: safeString(item.route),
			framework: safeString(item.framework),
			handler: optionalString(item.handler),
			component: optionalString(item.component),
			file: safeString(item.file),
			line: optionalCount(item.line),
		})),
		data: recordList(record.data).map((item) => ({
			id: safeString(item.id),
			name: safeString(item.name),
			columns: recordList(item.columns).map((column) => ({
				name: safeString(column.name),
				type_hint: safeString(column.type_hint),
			})),
			file: safeString(item.file),
			line: optionalCount(item.line),
			source: safeString(item.source),
		})),
		external_dependencies: recordList(record.external_dependencies).map((item) => ({
			id: safeString(item.id),
			name: safeString(item.name),
			ecosystem: safeString(item.ecosystem),
			manifest: optionalString(item.manifest),
		})),
		integrations: recordList(record.integrations).map((item) => ({
			id: safeString(item.id),
			kind: safeString(item.kind),
			name: safeString(item.name),
			file: safeString(item.file),
			line: optionalCount(item.line),
		})),
		entrypoints: recordList(record.entrypoints).map((item) => ({
			id: safeString(item.id),
			kind: safeString(item.kind),
			name: safeString(item.name),
			file: safeString(item.file),
			line: optionalCount(item.line),
		})),
		dependency_edges: recordList(record.dependency_edges).map((item) => ({
			from: safeString(item.from),
			to: safeString(item.to),
		})),
		rules: record.rules ?? null,
	};
}

function normalizeTraceability(record: Record<string, unknown>): TraceabilityResultView {
	const counts = asRecord(record.counts);
	const unmapped = asRecord(record.unmapped);
	return {
		scenarios: recordList(record.scenarios).map((item) => ({
			id: safeString(item.id),
			name: safeString(item.name),
			feature: safeString(item.feature),
			verify: optionalString(item.verify),
			path: safeString(item.path),
			line: optionalCount(item.line),
			tags: stringList(item.tags),
			steps: stringList(item.steps),
			tests: stringList(item.tests),
			symbols: stringList(item.symbols),
			status: safeString(item.status),
		})),
		anchors: recordList(record.anchors).map((item) => ({
			id: safeString(item.id),
			kind: optionalString(item.kind),
			status: safeString(item.status),
			matches: recordList(item.matches).map((match) => ({
				node_id: safeString(match.node_id),
				kind: safeString(match.kind),
				name: safeString(match.name),
				path: optionalString(match.path),
				line: optionalCount(match.line),
			})),
		})),
		gaps: recordList(record.gaps).map((item) => ({
			kind: safeString(item.kind),
			id: safeString(item.id),
			detail: safeString(item.detail),
		})),
		unmapped: {
			components: stringList(unmapped?.components),
			routes: stringList(unmapped?.routes),
		},
		counts: {
			scenarios: safeCount(counts?.scenarios),
			scenarios_without_test: safeCount(counts?.scenarios_without_test),
			anchors_matched: safeCount(counts?.anchors_matched),
			anchors_missing: safeCount(counts?.anchors_missing),
			anchors_ambiguous: safeCount(counts?.anchors_ambiguous),
			gaps: safeCount(counts?.gaps),
			unmapped_components: safeCount(counts?.unmapped_components),
			unmapped_routes: safeCount(counts?.unmapped_routes),
		},
	};
}

function normalizeImpact(record: Record<string, unknown>): ImpactResultView {
	const affected = asRecord(record.affected);
	const counts = asRecord(record.counts);
	return {
		changed_paths: stringList(record.changed_paths),
		affected: {
			files: stringList(affected?.files),
			symbols: stringList(affected?.symbols),
			components: stringList(affected?.components),
			routes: stringList(affected?.routes),
			tests: stringList(affected?.tests),
			scenarios: stringList(affected?.scenarios),
		},
		counts: {
			changed_paths: safeCount(counts?.changed_paths),
			files: safeCount(counts?.files),
			symbols: safeCount(counts?.symbols),
			components: safeCount(counts?.components),
			routes: safeCount(counts?.routes),
			tests: safeCount(counts?.tests),
			scenarios: safeCount(counts?.scenarios),
		},
		truncated: record.truncated === true,
	};
}

/** Normalize a worker code-intelligence job result; null when the shape is not one. */
export function resultIntelligence(result: unknown): IntelligenceResultView | null {
	const record = asRecord(result);
	if (!record) return null;
	const kind = intelligenceKind(record);
	if (!kind) return null;
	const graphDoc = kind === 'graph' ? graphDocumentRecord(record) : null;
	return {
		kind,
		schema: optionalString(graphDoc?.schema) ?? optionalString(record.schema),
		digest: optionalString(graphDoc?.digest) ?? optionalString(record.digest),
		workspaces: normalizeWorkspaces(record.workspaces),
		graph: kind === 'graph' ? normalizeGraph(record) : null,
		diagram: kind === 'diagram' ? normalizeDiagrams(record) : null,
		architecture: kind === 'architecture' ? normalizeArchitecture(record) : null,
		traceability: kind === 'traceability' ? normalizeTraceability(record) : null,
		impact: kind === 'impact' ? normalizeImpact(record) : null,
	};
}

// ── Changed files (`files`, `files_artifact`) ────────────────────────────────────────────────

export interface ChangedFileView {
	path: string;
	sha256: string;
	size: number;
	encoding: string;
	has_inline_data: boolean;
}

export interface FilesArtifactView {
	count: number;
	total_bytes: number;
}

export interface FilesResultView {
	files: ChangedFileView[];
	artifact: FilesArtifactView | null;
}

/** Normalize changed files/manifest carried by a mutating or command job result. */
export function resultFiles(result: unknown): FilesResultView | null {
	const record = asRecord(result);
	if (!record || !hasFiles(record)) return null;
	const files: ChangedFileView[] = [];
	for (const item of Array.isArray(record.files) ? record.files : []) {
		const row = asRecord(item);
		if (!row) continue;
		files.push({
			path: safeString(row.path),
			sha256: safeString(row.sha256),
			size: safeCount(row.size),
			encoding: safeString(row.encoding, 'gzip+base64'),
			has_inline_data: typeof row.data === 'string' && row.data.length > 0,
		});
	}
	const artifactRecord = asRecord(record.files_artifact);
	const artifact = artifactRecord
		? {
				count: safeCount(artifactRecord.count),
				total_bytes: safeCount(artifactRecord.total_bytes),
			}
		: null;
	return { files, artifact };
}

// ── Test results, coverage and test-list discovery ──────────────────────────────────────────

export interface TestFailureView {
	name: string;
	path: string | null;
	message: string;
}

export interface TestReportView {
	source: string | null;
	check: string;
	total: number;
	passed: number;
	failed: number;
	skipped: number;
	failures: TestFailureView[];
	truncated: boolean;
}

export interface CoverageMetricView {
	covered: number;
	total: number;
	percent: number | null;
}

export interface CoverageFileView {
	path: string;
	lines: CoverageMetricView | null;
	functions: CoverageMetricView | null;
	branches: CoverageMetricView | null;
}

export interface CoverageView {
	computed: boolean;
	error: string | null;
	files: CoverageFileView[];
	totals: {
		lines: CoverageMetricView | null;
		functions: CoverageMetricView | null;
		branches: CoverageMetricView | null;
	};
	files_clipped: boolean;
}

export interface TestListReportView {
	source: string | null;
	check: string;
	names: string[];
	count: number;
	truncated: boolean;
	reason: string | null;
}

export interface TestsResultView {
	tests: TestReportView[];
	coverage: CoverageView | null;
	list_tests: TestListReportView | null;
}

function normalizeCoverageMetric(value: unknown): CoverageMetricView | null {
	const record = asRecord(value);
	if (!record) return null;
	const percent =
		typeof record.percent === 'number' && Number.isFinite(record.percent) ? record.percent : null;
	return {
		covered: safeCount(record.covered),
		total: safeCount(record.total),
		percent,
	};
}

function normalizeCoverage(raw: unknown): CoverageView | null {
	const record = asRecord(raw);
	if (!record) return null;
	const totals = asRecord(record.totals);
	return {
		computed: record.computed === true,
		error: optionalString(record.error),
		files: recordList(record.files).map((item) => ({
			path: safeString(item.path),
			lines: normalizeCoverageMetric(item.lines),
			functions: normalizeCoverageMetric(item.functions),
			branches: normalizeCoverageMetric(item.branches),
		})),
		totals: {
			lines: normalizeCoverageMetric(totals?.lines),
			functions: normalizeCoverageMetric(totals?.functions),
			branches: normalizeCoverageMetric(totals?.branches),
		},
		files_clipped: record.files_clipped === true,
	};
}

function normalizeTestsResult(result: unknown): TestsResultView | null {
	const record = asRecord(result);
	if (!record || !hasTests(record)) return null;
	const tests: TestReportView[] = recordList(record.tests).map((item) => ({
		source: optionalString(item.source),
		check: safeString(item.check),
		total: safeCount(item.total),
		passed: safeCount(item.passed),
		failed: safeCount(item.failed),
		skipped: safeCount(item.skipped),
		failures: recordList(item.failures).map((failure) => ({
			name: safeString(failure.name),
			path: optionalString(failure.path),
			message: safeString(failure.message),
		})),
		truncated: item.truncated === true,
	}));
	const listRecord = asRecord(record.list_tests);
	const listTests = listRecord
		? {
				source: optionalString(listRecord.source),
				check: safeString(listRecord.check),
				names: stringList(listRecord.names),
				count: optionalCount(listRecord.count) ?? stringList(listRecord.names).length,
				truncated: listRecord.truncated === true,
				reason: optionalString(listRecord.reason),
			}
		: null;
	return {
		tests,
		coverage: normalizeCoverage(record.coverage),
		list_tests: listTests,
	};
}

/** Normalize test reports, coverage and list-tests payloads; null when none are present. */
export function resultTests(result: unknown): TestsResultView | null {
	return normalizeTestsResult(result);
}

// ── SBOM and crate-map reports ───────────────────────────────────────────────────────────────

export interface SbomComponentView {
	name: string;
	version: string | null;
	purl: string | null;
	kind: string | null;
	licenses: string[];
}

export interface SbomReportView {
	source: string | null;
	format: string;
	spec_version: string | null;
	tool: string;
	components: SbomComponentView[];
	count: number;
	truncated: boolean;
}

/** Normalize the `sboms[]` reports of an `sbom` job result. */
export function resultSboms(result: unknown): SbomReportView[] {
	const record = asRecord(result);
	if (!record) return [];
	return recordList(record.sboms).map((item) => ({
		source: optionalString(item.source),
		format: safeString(item.format, 'unknown'),
		spec_version: optionalString(item.spec_version),
		tool: safeString(item.tool),
		components: recordList(item.components).map((component) => ({
			name: safeString(component.name),
			version: optionalString(component.version),
			purl: optionalString(component.purl),
			kind: optionalString(component.kind),
			licenses: stringList(component.licenses),
		})),
		count: optionalCount(item.count) ?? recordList(item.components).length,
		truncated: item.truncated === true,
	}));
}

export interface CrateMappingView {
	pypi: string;
	version: string | null;
	dev: boolean;
	crates: string[];
	tools: string[];
	note: string | null;
}

export interface CrateMapReportView {
	source: string | null;
	map_version: string;
	mapped: CrateMappingView[];
	unmapped: string[];
	count: number;
	truncated: boolean;
}

/** Normalize the `crate_maps[]` reports of a `crate_map` job result. */
export function resultCrateMaps(result: unknown): CrateMapReportView[] {
	const record = asRecord(result);
	if (!record) return [];
	return recordList(record.crate_maps).map((item) => ({
		source: optionalString(item.source),
		map_version: safeString(item.map_version, 'unknown'),
		mapped: recordList(item.mapped).map((mapping) => ({
			pypi: safeString(mapping.pypi),
			version: optionalString(mapping.version),
			dev: mapping.dev === true,
			crates: stringList(mapping.crates),
			tools: stringList(mapping.tools),
			note: optionalString(mapping.note),
		})),
		unmapped: stringList(item.unmapped),
		count: optionalCount(item.count) ?? recordList(item.mapped).length + stringList(item.unmapped).length,
		truncated: item.truncated === true,
	}));
}

// ── Parity reports (`parity`, `parity_schema`, `parity_behaviour`) ───────────────────────────

export interface ParityDifferenceView {
	source: string;
	pointer: string;
	expected: string | null;
	actual: string | null;
}

export interface ParityOpenApiView {
	mode: string;
	target: string;
	sources: string[];
	counts: { routes: number; equal: number; differ: number; missing: number; extra: number };
	routes: {
		method: string;
		path: string;
		status: string;
		against: string[];
		error: string | null;
		differences: ParityDifferenceView[];
	}[];
	extra: { method: string; path: string }[];
	errors: string[];
	truncated: boolean;
}

export interface ParitySchemaView {
	computed: boolean;
	reason: string | null;
	target: string;
	sources: string[];
	equal: boolean;
	vacuous: boolean;
	vacuous_sources: string[];
	counts: { objects: number; equal: number; differ: number; missing: number; extra: number };
	objects: {
		kind: string;
		name: string;
		status: string;
		against: string[];
		differences: ParityDifferenceView[];
	}[];
	errors: string[];
	truncated: boolean;
}

export interface ParityBehaviourSideView {
	source: string;
	kind: string;
	exit_code: number | null;
	status_code: number | null;
	error: string | null;
	stdout_truncated: boolean;
	stderr_truncated: boolean;
}

export interface ParityBehaviourView {
	computed: boolean;
	reason: string | null;
	target: string;
	sources: string[];
	equal: boolean;
	counts: { cases: number; equal: number; differ: number; error: number };
	cases: {
		name: string;
		status: string;
		sides: ParityBehaviourSideView[];
		differences: ParityDifferenceView[];
	}[];
	errors: string[];
	truncated: boolean;
}

export interface ParityResultsView {
	openapi: ParityOpenApiView | null;
	schema: ParitySchemaView | null;
	behaviour: ParityBehaviourView | null;
}

function formatParityValue(value: unknown): string | null {
	if (value === undefined) return null;
	if (typeof value === 'string') return value;
	if (typeof value === 'number' || typeof value === 'boolean') return String(value);
	if (value === null) return 'null';
	try {
		return JSON.stringify(value);
	} catch {
		return String(value);
	}
}

function normalizeParityDifferences(value: unknown): ParityDifferenceView[] {
	return recordList(value).map((item) => ({
		source: safeString(item.source),
		pointer: safeString(item.pointer),
		expected: formatParityValue(item.expected),
		actual: formatParityValue(item.actual),
	}));
}

function normalizeParityOpenApi(raw: unknown): ParityOpenApiView | null {
	const record = asRecord(raw);
	if (!record) return null;
	const counts = asRecord(record.counts);
	return {
		mode: safeString(record.mode),
		target: safeString(record.target),
		sources: stringList(record.sources),
		counts: {
			routes: safeCount(counts?.routes),
			equal: safeCount(counts?.equal),
			differ: safeCount(counts?.differ),
			missing: safeCount(counts?.missing),
			extra: safeCount(counts?.extra),
		},
		routes: recordList(record.routes).map((route) => ({
			method: safeString(route.method),
			path: safeString(route.path),
			status: safeString(route.status),
			against: stringList(route.against),
			error: optionalString(route.error),
			differences: normalizeParityDifferences(route.differences),
		})),
		extra: recordList(record.extra).map((route) => ({
			method: safeString(route.method),
			path: safeString(route.path),
		})),
		errors: stringList(record.errors),
		truncated: record.truncated === true,
	};
}

function normalizeParitySchema(raw: unknown): ParitySchemaView | null {
	const record = asRecord(raw);
	if (!record) return null;
	const counts = asRecord(record.counts);
	return {
		computed: record.computed === true,
		reason: optionalString(record.reason),
		target: safeString(record.target),
		sources: stringList(record.sources),
		equal: record.equal === true,
		vacuous: record.vacuous === true,
		vacuous_sources: stringList(record.vacuous_sources),
		counts: {
			objects: safeCount(counts?.objects),
			equal: safeCount(counts?.equal),
			differ: safeCount(counts?.differ),
			missing: safeCount(counts?.missing),
			extra: safeCount(counts?.extra),
		},
		objects: recordList(record.objects).map((item) => ({
			kind: safeString(item.kind),
			name: safeString(item.name),
			status: safeString(item.status),
			against: stringList(item.against),
			differences: normalizeParityDifferences(item.differences),
		})),
		errors: stringList(record.errors),
		truncated: record.truncated === true,
	};
}

function normalizeParityBehaviour(raw: unknown): ParityBehaviourView | null {
	const record = asRecord(raw);
	if (!record) return null;
	const counts = asRecord(record.counts);
	return {
		computed: record.computed === true,
		reason: optionalString(record.reason),
		target: safeString(record.target),
		sources: stringList(record.sources),
		equal: record.equal === true,
		counts: {
			cases: safeCount(counts?.cases),
			equal: safeCount(counts?.equal),
			differ: safeCount(counts?.differ),
			error: safeCount(counts?.error),
		},
		cases: recordList(record.cases).map((item) => ({
			name: safeString(item.name),
			status: safeString(item.status),
			sides: recordList(item.sides).map((side) => ({
				source: safeString(side.source),
				kind: safeString(side.kind),
				exit_code:
					typeof side.exit_code === 'number' && Number.isFinite(side.exit_code) ? side.exit_code : null,
				status_code: optionalCount(side.status_code),
				error: optionalString(side.error),
				stdout_truncated: side.stdout_truncated === true,
				stderr_truncated: side.stderr_truncated === true,
			})),
			differences: normalizeParityDifferences(item.differences),
		})),
		errors: stringList(record.errors),
		truncated: record.truncated === true,
	};
}

/** Normalize the parity_* reports carried on a parity job result. */
export function resultParity(result: unknown): ParityResultsView | null {
	const record = asRecord(result);
	if (!record || !hasParity(record)) return null;
	const openapi = normalizeParityOpenApi(record.parity);
	const schema = normalizeParitySchema(record.parity_schema);
	const behaviour = normalizeParityBehaviour(record.parity_behaviour);
	if (!openapi && !schema && !behaviour) return null;
	return { openapi, schema, behaviour };
}
