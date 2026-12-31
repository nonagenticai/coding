// Canonical consolidated clean-code summary (`coding.clean_code/1`).
//
// The document is produced once by the Rust worker into the analyze job result's `clean_code`
// field (`src/runner/clean_code.rs`). This module does not re-derive it from `analysis[]`: it
// validates the document against the shared JSON Schema (`clean-code.v1.schema.json`, kept in
// sync with `clean_code::schema()` by a Rust test) and normalizes it for the console view.

import cleanCodeSchema from './clean-code.v1.schema.json';
import { asNullableNumber, asNullableString, asNumber, asString, fileLine, isRecord, records } from './model';

export const CLEAN_CODE_SCHEMA = 'coding.clean_code/1';

export const CLEAN_CODE_ASPECTS = [
	'duplication',
	'design',
	'documentation',
	'data_architecture',
	'tests',
] as const;

export type CleanCodeAspectName = (typeof CLEAN_CODE_ASPECTS)[number];
export type CleanCodeAspectStatus = 'complete' | 'degraded' | 'not_run';

export const CLEAN_CODE_ASPECT_LABELS: Record<CleanCodeAspectName, string> = {
	duplication: 'Duplication',
	design: 'Design',
	documentation: 'Documentation',
	data_architecture: 'Data architecture',
	tests: 'Tests',
};

export interface CleanCodeFinding {
	rule: string;
	severity: string;
	message: string;
	path: string;
	start_line: number | null;
	end_line: number | null;
	file_line: string;
	evidence: string | null;
	heuristic: boolean;
	hint: string | null;
	source: string | null;
}

export interface CleanCodeSeverityCounts {
	total: number;
	error: number;
	warning: number;
	low: number;
	info: number;
	by_severity: Record<string, number>;
}

export interface CleanCodeCheck {
	name: string;
	status: string;
	reason: string | null;
}

export interface CleanCodeGateMetric {
	id: string;
	verdict: string;
	value_bp: number | null;
	threshold_bp: number | null;
	advisory: boolean;
}

export interface CleanCodeGate {
	verdict: string;
	enforced: boolean;
	reason: string | null;
	metrics: CleanCodeGateMetric[];
}

export interface CleanCodeArtifactPointer {
	kind: string;
	format: string;
	encoding: string;
	sha256: string;
	compressed_bytes: number;
	uncompressed_bytes: number;
	source: string | null;
	complete: boolean;
	clusters: number | null;
	locations: number | null;
	findings: number | null;
}

export interface CleanCodeAspect {
	aspect: CleanCodeAspectName;
	label: string;
	status: CleanCodeAspectStatus;
	reason: string | null;
	findings_total: number;
	findings_truncated: boolean;
	severity_counts: Record<string, number>;
	counts: CleanCodeSeverityCounts;
	findings: CleanCodeFinding[];
	metrics: Record<string, number>;
	gate: CleanCodeGate | null;
	checks: CleanCodeCheck[];
	artifacts: CleanCodeArtifactPointer[];
	/** First complete-list artifact pointer, when the aspect carries one. */
	artifact: CleanCodeArtifactPointer | null;
}

export interface CleanCodeSummary {
	contract: typeof CLEAN_CODE_SCHEMA;
	complete: boolean;
	aspects: CleanCodeAspect[];
	aspects_present: CleanCodeAspectName[];
}

export interface CleanCodeMetricRow {
	key: string;
	label: string;
	value: string;
}

export interface CleanCodeJobInfo {
	id: string;
	status: string;
	error: string | null;
	error_code: string | null;
	queued_at: string | null;
	finished_at: string | null;
}

export interface CleanCodeRow {
	repo: string;
	workspace_id: string;
	job: CleanCodeJobInfo | null;
	error: string | null;
	summary: CleanCodeSummary | null;
}

export interface CleanCodeScanInfo {
	truncated: boolean;
	pages: number;
	scanned: number;
	max_pages: number;
}

export interface CleanCodeInsightsData {
	rows: CleanCodeRow[];
	scan?: CleanCodeScanInfo;
}

// ── Shared JSON Schema validation (the subset the contract schema uses) ─────────────────────────

type JsonSchema = {
	$ref?: string;
	type?: string;
	const?: unknown;
	enum?: unknown[];
	required?: string[];
	properties?: Record<string, JsonSchema>;
	additionalProperties?: boolean | JsonSchema;
	items?: JsonSchema;
	minItems?: number;
	maxItems?: number;
	minimum?: number;
	maximum?: number;
	$defs?: Record<string, JsonSchema>;
};

const SCHEMA = cleanCodeSchema as unknown as JsonSchema;

function resolveSchema(schema: JsonSchema): JsonSchema {
	if (!schema.$ref) return schema;
	const match = /^#\/\$defs\/(.+)$/.exec(schema.$ref);
	const target = match ? SCHEMA.$defs?.[match[1] ?? ''] : undefined;
	return target ? resolveSchema(target) : schema;
}

function actualType(value: unknown): string {
	if (value === null) return 'null';
	if (Array.isArray(value)) return 'array';
	return typeof value;
}

function typeMatches(expected: string, value: unknown): boolean {
	const actual = actualType(value);
	if (expected === 'integer') return actual === 'number' && Number.isInteger(value);
	if (expected === 'number') return actual === 'number' && Number.isFinite(value);
	return actual === expected;
}

function validateNode(schema: JsonSchema, value: unknown, path: string, errors: string[]): void {
	const resolved = resolveSchema(schema);
	if (resolved.type && !typeMatches(resolved.type, value)) {
		errors.push(`${path}: expected ${resolved.type}, got ${actualType(value)}`);
		return;
	}
	if ('const' in resolved && value !== resolved.const) {
		errors.push(`${path}: must equal ${String(resolved.const)}`);
		return;
	}
	if (resolved.enum && !resolved.enum.some((allowed) => allowed === value)) {
		errors.push(`${path}: must be one of ${resolved.enum.map(String).join(', ')}`);
		return;
	}
	if (typeof value === 'number') {
		if (resolved.minimum !== undefined && value < resolved.minimum) {
			errors.push(`${path}: below minimum ${resolved.minimum}`);
		}
		if (resolved.maximum !== undefined && value > resolved.maximum) {
			errors.push(`${path}: above maximum ${resolved.maximum}`);
		}
	}
	if (Array.isArray(value)) {
		if (resolved.minItems !== undefined && value.length < resolved.minItems) {
			errors.push(`${path}: fewer than ${resolved.minItems} items`);
		}
		if (resolved.maxItems !== undefined && value.length > resolved.maxItems) {
			errors.push(`${path}: more than ${resolved.maxItems} items`);
		}
		if (resolved.items) {
			value.forEach((item, index) =>
				validateNode(resolved.items as JsonSchema, item, `${path}[${index}]`, errors),
			);
		}
	}
	if (isRecord(value)) {
		for (const key of resolved.required ?? []) {
			if (!(key in value)) errors.push(`${path}: missing required property ${key}`);
		}
		const properties = resolved.properties ?? {};
		for (const [key, child] of Object.entries(value)) {
			const childSchema = properties[key];
			if (childSchema) {
				validateNode(childSchema, child, `${path}.${key}`, errors);
			} else if (resolved.additionalProperties === false) {
				errors.push(`${path}: unexpected property ${key}`);
			} else if (isRecord(resolved.additionalProperties)) {
				validateNode(resolved.additionalProperties as JsonSchema, child, `${path}.${key}`, errors);
			}
		}
	}
}

/** Validate a value against the shared `coding.clean_code/1` JSON Schema. Returns error strings. */
export function cleanCodeContractErrors(value: unknown): string[] {
	const errors: string[] = [];
	validateNode(SCHEMA, value, 'clean_code', errors);
	return errors;
}

// ── View normalization (over an already contract-valid canonical document) ─────────────────────

type MetricSpec = { key: string; label: string; bp?: boolean };

const HEADLINE_METRICS: Record<CleanCodeAspectName, MetricSpec[]> = {
	duplication: [
		{ key: 'clusters', label: 'clusters' },
		{ key: 'duplicated_lines', label: 'duplicated lines' },
		{ key: 'ratio_bp', label: 'duplication ratio', bp: true },
		{ key: 'removable_lines', label: 'removable lines' },
		{ key: 'files', label: 'files' },
		{ key: 'loc', label: 'lines of code' },
	],
	design: [
		{ key: 'functions_analyzed', label: 'functions' },
		{ key: 'functions_over_length', label: 'over length' },
		{ key: 'functions_over_parameters', label: 'over parameters' },
		{ key: 'functions_over_nesting', label: 'over nesting' },
		{ key: 'boolean_flag_parameters', label: 'boolean flags' },
		{ key: 'wildcard_imports', label: 'wildcard imports' },
		{ key: 'typing_hygiene_issues', label: 'typing hygiene' },
		{ key: 'missing_annotations', label: 'missing annotations' },
		{ key: 'suppressions_total', label: 'suppressions' },
		{ key: 'cycles', label: 'cycles' },
		{ key: 'dead_code_candidates', label: 'dead code' },
		{ key: 'architecture_violations', label: 'architecture violations' },
		{ key: 'high_fan_out_modules', label: 'high fan-out modules' },
		{ key: 'files_analyzed', label: 'files' },
	],
	documentation: [
		{ key: 'documented_symbols', label: 'documented symbols' },
		{ key: 'total_symbols', label: 'total symbols' },
		{ key: 'doc_coverage_bp', label: 'doc coverage', bp: true },
		{ key: 'doc_coverage_percent', label: 'doc coverage %' },
		{ key: 'files_analyzed', label: 'files' },
	],
	tests: [
		{ key: 'coverage_lines_bp', label: 'line coverage', bp: true },
		{ key: 'coverage_functions_bp', label: 'function coverage', bp: true },
		{ key: 'coverage_branches_bp', label: 'branch coverage', bp: true },
		{ key: 'skipped_tests', label: 'skipped tests' },
		{ key: 'tests_found', label: 'tests found' },
		{ key: 'assertion_free_tests', label: 'assertion-free tests' },
		{ key: 'empty_tests', label: 'empty tests' },
		{ key: 'tautological_tests', label: 'always-true tests' },
		{ key: 'self_referential_tests', label: 'tests of their own source' },
		{ key: 'unawaited_tests', label: 'un-awaited assertions' },
		{ key: 'silent_return_tests', label: 'silent returns' },
		{ key: 'scenarios_found', label: 'scenarios found' },
		{ key: 'scenarios_without_check', label: 'scenarios without a check' },
		{ key: 'steps_without_check', label: 'Then steps without a check' },
		{ key: 'absence_only_scenarios', label: 'absence-only scenarios' },
		{ key: 'unbound_steps', label: 'unbound steps' },
		{ key: 'unverified_scenarios', label: 'unverified scenarios' },
		{ key: 'flaky_tests', label: 'flaky tests' },
		{ key: 'patch_covered_lines', label: 'patch covered lines' },
		{ key: 'patch_total_lines', label: 'patch total lines' },
		{ key: 'files_analyzed', label: 'files' },
	],
	data_architecture: [
		{ key: 'migrations', label: 'migrations' },
		{ key: 'tables', label: 'tables' },
		{ key: 'models', label: 'models' },
		{ key: 'foreign_keys', label: 'foreign keys' },
		{ key: 'migrations_replayed', label: 'migrations replayed' },
		{ key: 'immutability_compared', label: 'immutability compared' },
		{ key: 'files_analyzed', label: 'files' },
	],
};

/** Basis points (0..10000) as a percentage: 8250 -> 82.5%. */
export function formatBasisPoints(bp: number | null | undefined): string {
	if (bp == null || !Number.isFinite(bp)) return '—';
	const percent = Math.min(10_000, Math.max(0, bp)) / 100;
	return Number.isInteger(percent) ? `${percent}%` : `${percent.toFixed(1)}%`;
}

/** Display rows for an aspect's headline metrics; absent metrics are omitted. */
export function aspectMetricRows(aspect: CleanCodeAspect): CleanCodeMetricRow[] {
	const rows: CleanCodeMetricRow[] = [];
	for (const spec of HEADLINE_METRICS[aspect.aspect]) {
		const value = aspect.metrics[spec.key];
		if (typeof value !== 'number' || !Number.isFinite(value)) continue;
		rows.push({
			key: spec.key,
			label: spec.label,
			value: spec.bp ? formatBasisPoints(value) : value.toLocaleString('en-GB'),
		});
	}
	return rows;
}

function normalizeSeverityCounts(raw: Record<string, unknown>): CleanCodeSeverityCounts {
	const bySeverity: Record<string, number> = {};
	let total = 0;
	for (const [severity, count] of Object.entries(raw)) {
		const value = asNullableNumber(count) ?? 0;
		bySeverity[severity] = value;
		total += value;
	}
	return {
		total,
		error: bySeverity.error ?? 0,
		warning: bySeverity.warning ?? 0,
		low: bySeverity.low ?? 0,
		info: bySeverity.info ?? 0,
		by_severity: bySeverity,
	};
}

function normalizeFinding(raw: Record<string, unknown>): CleanCodeFinding {
	const path = asString(raw.path);
	const startLine = asNullableNumber(raw.start_line);
	const endLine = asNullableNumber(raw.end_line);
	return {
		rule: asString(raw.rule),
		severity: asString(raw.severity, 'unknown'),
		message: asString(raw.message),
		path,
		start_line: startLine,
		end_line: endLine,
		file_line: asNullableString(raw.file_line) ?? fileLine(path, startLine),
		evidence: asNullableString(raw.evidence),
		heuristic: raw.heuristic === true,
		hint: asNullableString(raw.hint),
		source: asNullableString(raw.source),
	};
}

function normalizeGate(raw: unknown): CleanCodeGate | null {
	if (!isRecord(raw)) return null;
	const metrics: CleanCodeGateMetric[] = records(raw.metrics).map((entry) => ({
		id: asString(entry.id, 'metric'),
		verdict: asString(entry.verdict, 'unknown'),
		value_bp: asNullableNumber(entry.value_bp),
		threshold_bp: asNullableNumber(entry.threshold_bp),
		advisory: entry.advisory === true,
	}));
	return {
		verdict: asString(raw.verdict, 'not_reported'),
		enforced: raw.enforced === true,
		reason: asNullableString(raw.reason),
		metrics,
	};
}

function normalizeArtifact(raw: Record<string, unknown>): CleanCodeArtifactPointer {
	return {
		kind: asString(raw.kind),
		format: asString(raw.format),
		encoding: asString(raw.encoding),
		sha256: asString(raw.sha256),
		compressed_bytes: asNumber(raw.compressed_bytes),
		uncompressed_bytes: asNumber(raw.uncompressed_bytes),
		source: asNullableString(raw.source),
		complete: raw.complete === true,
		clusters: asNullableNumber(raw.clusters),
		locations: asNullableNumber(raw.locations),
		findings: asNullableNumber(raw.findings),
	};
}

function normalizeChecks(raw: unknown): CleanCodeCheck[] {
	return records(raw).map((check) => ({
		name: asString(check.name, 'check'),
		status: asString(check.status, 'not_computed'),
		reason: asNullableString(check.reason),
	}));
}

function normalizeMetrics(raw: unknown): Record<string, number> {
	const metrics: Record<string, number> = {};
	if (!isRecord(raw)) return metrics;
	for (const [key, value] of Object.entries(raw)) {
		if (typeof value === 'number' && Number.isFinite(value)) metrics[key] = value;
	}
	return metrics;
}

function normalizeAspect(raw: Record<string, unknown>): CleanCodeAspect {
	const aspect = asString(raw.aspect) as CleanCodeAspectName;
	const severityCounts = isRecord(raw.severity_counts) ? raw.severity_counts : {};
	const artifacts = records(raw.artifacts).map(normalizeArtifact);
	return {
		aspect,
		label: CLEAN_CODE_ASPECT_LABELS[aspect] ?? aspect,
		status: asString(raw.status, 'degraded') as CleanCodeAspectStatus,
		reason: asNullableString(raw.reason),
		findings_total: asNullableNumber(raw.findings_total) ?? 0,
		findings_truncated: raw.findings_truncated === true,
		severity_counts: normalizeSeverityCounts(severityCounts).by_severity,
		counts: normalizeSeverityCounts(severityCounts),
		findings: records(raw.findings).map(normalizeFinding),
		metrics: normalizeMetrics(raw.metrics),
		gate: normalizeGate(raw.gate),
		checks: normalizeChecks(raw.checks),
		artifacts,
		artifact: artifacts[0] ?? null,
	};
}

/**
 * Parse and validate the canonical `coding.clean_code/1` document from an analyze job result's
 * `clean_code` field. Returns null when the document violates the shared contract.
 */
export function parseCleanCodeSummary(value: unknown): CleanCodeSummary | null {
	if (cleanCodeContractErrors(value).length > 0 || !isRecord(value)) return null;
	const aspects = records(value.aspects).map(normalizeAspect);
	return {
		contract: CLEAN_CODE_SCHEMA,
		complete: value.complete === true,
		aspects,
		aspects_present: aspects.filter((aspect) => aspect.status !== 'not_run').map((aspect) => aspect.aspect),
	};
}

export function cleanCodeStatusTone(status: CleanCodeAspectStatus): 'ok' | 'warn' | 'muted' {
	if (status === 'complete') return 'ok';
	if (status === 'degraded') return 'warn';
	return 'muted';
}
