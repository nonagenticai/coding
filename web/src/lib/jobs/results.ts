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
}

export interface NormalizedCluster {
	kind: string;
	language: string;
	tokens: number;
	lines: number;
	similarity: number | null;
	locations: NormalizedLocation[];
}

export interface NormalizedDuplicationReport {
	files: number;
	loc: number;
	clusters: number;
	duplicated_lines: number;
	truncated: boolean;
	items: NormalizedCluster[];
}

function normaliseLocation(raw: unknown): NormalizedLocation {
	const record = asRecord(raw);
	const path = typeof record?.path === 'string' ? record.path : '—';
	const start =
		typeof record?.start_line === 'number' && Number.isFinite(record.start_line) ? record.start_line : null;
	const end =
		typeof record?.end_line === 'number' && Number.isFinite(record.end_line) ? record.end_line : null;
	const symbol = typeof record?.symbol === 'string' && record.symbol.length > 0 ? record.symbol : null;
	return { path, start_line: start, end_line: end, symbol };
}

function normaliseCluster(raw: unknown): NormalizedCluster {
	const record = asRecord(raw);
	return {
		kind: typeof record?.kind === 'string' ? record.kind : 'unknown',
		language: typeof record?.language === 'string' ? record.language : '—',
		tokens: safeCount(record?.tokens),
		lines: safeCount(record?.lines),
		similarity:
			typeof record?.similarity === 'number' && Number.isFinite(record.similarity) ? record.similarity : null,
		locations: Array.isArray(record?.locations) ? record.locations.map(normaliseLocation) : [],
	};
}

/** Defensive normalisation of the duplication report (missing fields become zero/empty). */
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
	return {
		files: safeCount(record?.files),
		loc: safeCount(record?.loc),
		clusters,
		duplicated_lines: safeCount(record?.duplicated_lines),
		truncated: record?.truncated === true,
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
