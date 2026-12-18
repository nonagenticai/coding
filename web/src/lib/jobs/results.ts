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

export type ResultViewKind = 'analysis' | 'checks' | 'generic';

function asRecord(value: unknown): Record<string, unknown> | null {
	return value && typeof value === 'object' && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

function safeCount(value: unknown): number {
	return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

/** Which structured view fits a job result object. */
export function resultKind(result: unknown): ResultViewKind {
	const record = asRecord(result);
	if (!record) return 'generic';
	if (Array.isArray(record.analysis) && record.analysis.length > 0) return 'analysis';
	if (Array.isArray(record.checks) && record.checks.length > 0) return 'checks';
	return 'generic';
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
	fields: NormalizedTruncationField[];
}

export interface NormalizedDuplicationReport {
	engine: NormalizedEngine | null;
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

function stringList(value: unknown): string[] {
	return Array.isArray(value)
		? value.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0)
		: [];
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
			fields: ordered.map((key) => ({
				key,
				label: TRUNCATION_FIELD_LABELS[key] ?? key.replaceAll('_', ' '),
				value: numOrNull(record[key]) ?? 0,
			})),
		});
	}
	return details;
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
	const truncationDetails = normaliseTruncationDetails(record?.truncation_details);
	const rawReasons = stringList(record?.truncation_reasons);
	const truncationReasons = rawReasons.length
		? rawReasons
		: truncationDetails.map((detail) => detail.reason).filter((reason) => reason !== 'unknown');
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
		(!engine || !engine.contract || !engine.contract.endsWith('/5')) &&
		!record?.sampling &&
		(!coverage.reported || coverage.legacy);
	return {
		engine,
		files: safeCount(record?.files),
		loc: safeCount(record?.loc),
		clusters,
		clusters_retained: numOrNull(record?.clusters_retained),
		clusters_omitted: numOrNull(record?.clusters_omitted),
		items_returned: numOrNull(record?.items_returned),
		items_omitted: numOrNull(record?.items_omitted),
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
