// Parsing and normalization for the `coding.contracts/1` report carried by `contract` jobs.
// The report may arrive on a dedicated `contracts` result field, in a check's `output_tail`, or
// directly as the job result. Every path is defensive: an unreadable report is reported as
// absent, never treated as a pass.

import {
	asBool,
	asNullableNumber,
	asNullableString,
	asNumber,
	asString,
	fileLine,
	isRecord,
	records,
	textList,
} from './model';

export const CONTRACT_SCHEMA = 'coding.contracts/1';

export interface ContractLocation {
	file: string;
	line: number | null;
	symbol: string | null;
	route: string | null;
	model: string | null;
}

export interface ContractViolation {
	severity: string;
	kind: string;
	root_cause: string;
	message: string;
	method: string | null;
	normalized_path: string | null;
	client: ContractLocation | null;
	server: ContractLocation | null;
	closest_route: string | null;
	suggestion: string;
	evidence: string;
}

export interface ContractParseError {
	file: string;
	line: number | null;
	kind: string;
	message: string;
}

export interface ContractSummary {
	files_scanned: number;
	files_skipped: number;
	client_files: number;
	client_calls: number;
	route_files: number;
	service_routes: number;
	schema_models: number;
	opaque_calls: number;
	violations: number;
	warnings: number;
	parse_errors: number;
	declared_routes: number;
	consumed: number;
	allowlisted: number;
	dead: number;
	supergraph_only: number;
	orphan_consumers: number;
	flows: number;
	edges: number;
	gql_documents: number;
	schema_types: number;
	truncated: boolean;
}

export interface ContractConsumerRef {
	axis: string;
	caller: string;
	file: string;
	line: number;
}

export interface ContractRouteOutcome {
	service: string;
	method: string;
	path: string;
	normalized: string;
	name: string;
	tags: string[];
	consumers: ContractConsumerRef[];
	consumer_axes: string[];
	attributing_axes: string[];
	supergraph_only: boolean;
	allowlist_reason: string | null;
	classification: string;
}

export interface ContractAllowlist {
	file: string | null;
	entries: number;
	issues: string[];
	valid: boolean;
}

export interface ContractServiceRatchet {
	service: string;
	baseline: number;
	current: number;
	delta: number;
}

export interface ContractRatchet {
	file: string | null;
	present: boolean;
	baseline_total_dead: number | null;
	current_total_dead: number;
	total_delta: number | null;
	improved: boolean;
	per_service: ContractServiceRatchet[];
	failures: string[];
	passed: boolean;
}

export interface ContractOrphan {
	axis: string;
	target_service: string | null;
	method: string;
	path: string;
	normalized: string;
	caller: string;
	file: string;
	line: number;
}

export interface ContractFlowOutcome {
	name: string;
	producer: string;
	consumer: string;
	edges: number;
	findings: number;
}

export interface ContractReport {
	schema: string;
	mode: string;
	status: string;
	complete: boolean;
	summary: ContractSummary;
	violations: ContractViolation[];
	warnings: ContractViolation[];
	parse_errors: ContractParseError[];
	notes: string[];
	routes: ContractRouteOutcome[];
	allowlist: ContractAllowlist | null;
	ratchet: ContractRatchet | null;
	orphans: ContractOrphan[];
	flows: ContractFlowOutcome[];
}

export interface ContractJobView {
	id: string;
	status: string;
	queued_at: string | null;
	finished_at: string | null;
	error: string | null;
	error_code: string | null;
	summary: string | null;
	reports: ContractReport[];
}

export type ContractOutcome = 'passed' | 'failed' | 'incomplete';

function normalizeLocation(raw: unknown): ContractLocation | null {
	if (!isRecord(raw)) return null;
	const file = asString(raw.file);
	if (!file) return null;
	return {
		file,
		line: asNullableNumber(raw.line),
		symbol: asNullableString(raw.symbol),
		route: asNullableString(raw.route),
		model: asNullableString(raw.model),
	};
}

function normalizeViolation(raw: unknown): ContractViolation | null {
	if (!isRecord(raw)) return null;
	const kind = asString(raw.kind);
	const message = asString(raw.message);
	if (!kind && !message) return null;
	const severity = asString(raw.severity, 'FAIL') || 'FAIL';
	return {
		severity,
		kind,
		root_cause: asString(raw.root_cause),
		message,
		method: asNullableString(raw.method),
		normalized_path: asNullableString(raw.normalized_path),
		client: normalizeLocation(raw.client),
		server: normalizeLocation(raw.server),
		closest_route: asNullableString(raw.closest_route),
		suggestion: asString(raw.suggestion),
		evidence: asString(raw.evidence),
	};
}

function normalizeParseError(raw: unknown): ContractParseError | null {
	if (!isRecord(raw)) return null;
	const file = asString(raw.file);
	const message = asString(raw.message);
	if (!file && !message) return null;
	return {
		file,
		line: asNullableNumber(raw.line),
		kind: asString(raw.kind, 'unknown') || 'unknown',
		message,
	};
}

function normalizeSummary(raw: unknown): ContractSummary {
	const record = isRecord(raw) ? raw : {};
	return {
		files_scanned: asNumber(record.files_scanned),
		files_skipped: asNumber(record.files_skipped),
		client_files: asNumber(record.client_files),
		client_calls: asNumber(record.client_calls),
		route_files: asNumber(record.route_files),
		service_routes: asNumber(record.service_routes),
		schema_models: asNumber(record.schema_models),
		opaque_calls: asNumber(record.opaque_calls),
		violations: asNumber(record.violations),
		warnings: asNumber(record.warnings),
		parse_errors: asNumber(record.parse_errors),
		declared_routes: asNumber(record.declared_routes),
		consumed: asNumber(record.consumed),
		allowlisted: asNumber(record.allowlisted),
		dead: asNumber(record.dead),
		supergraph_only: asNumber(record.supergraph_only),
		orphan_consumers: asNumber(record.orphan_consumers),
		flows: asNumber(record.flows),
		edges: asNumber(record.edges),
		gql_documents: asNumber(record.gql_documents),
		schema_types: asNumber(record.schema_types),
		truncated: asBool(record.truncated),
	};
}

function normalizeConsumer(raw: unknown): ContractConsumerRef | null {
	if (!isRecord(raw)) return null;
	return {
		axis: asString(raw.axis),
		caller: asString(raw.caller),
		file: asString(raw.file),
		line: asNumber(raw.line),
	};
}

function normalizeRouteOutcome(raw: unknown): ContractRouteOutcome | null {
	if (!isRecord(raw)) return null;
	const method = asString(raw.method);
	const path = asString(raw.path);
	if (!method && !path) return null;
	return {
		service: asString(raw.service),
		method,
		path,
		normalized: asString(raw.normalized, path) || path,
		name: asString(raw.name),
		tags: textList(raw.tags),
		consumers: records(raw.consumers)
			.map(normalizeConsumer)
			.filter((item): item is ContractConsumerRef => item !== null),
		consumer_axes: textList(raw.consumer_axes),
		attributing_axes: textList(raw.attributing_axes),
		supergraph_only: asBool(raw.supergraph_only),
		allowlist_reason: asNullableString(raw.allowlist_reason),
		classification: asString(raw.classification),
	};
}

function normalizeAllowlist(raw: unknown): ContractAllowlist | null {
	if (!isRecord(raw)) return null;
	return {
		file: asNullableString(raw.file),
		entries: asNumber(raw.entries),
		issues: textList(raw.issues),
		valid: asBool(raw.valid),
	};
}

function normalizeRatchet(raw: unknown): ContractRatchet | null {
	if (!isRecord(raw)) return null;
	return {
		file: asNullableString(raw.file),
		present: asBool(raw.present),
		baseline_total_dead: asNullableNumber(raw.baseline_total_dead),
		current_total_dead: asNumber(raw.current_total_dead),
		total_delta: asNullableNumber(raw.total_delta),
		improved: asBool(raw.improved),
		per_service: records(raw.per_service)
			.map((entry) => ({
				service: asString(entry.service),
				baseline: asNumber(entry.baseline),
				current: asNumber(entry.current),
				delta: asNumber(entry.delta),
			}))
			.filter((entry) => entry.service.length > 0),
		failures: textList(raw.failures),
		passed: asBool(raw.passed),
	};
}

function normalizeOrphan(raw: unknown): ContractOrphan | null {
	if (!isRecord(raw)) return null;
	const method = asString(raw.method);
	const path = asString(raw.path);
	if (!method && !path) return null;
	return {
		axis: asString(raw.axis),
		target_service: asNullableString(raw.target_service),
		method,
		path,
		normalized: asString(raw.normalized, path) || path,
		caller: asString(raw.caller),
		file: asString(raw.file),
		line: asNumber(raw.line),
	};
}

function normalizeFlowOutcome(raw: unknown): ContractFlowOutcome | null {
	if (!isRecord(raw)) return null;
	const name = asString(raw.name);
	if (!name) return null;
	return {
		name,
		producer: asString(raw.producer),
		consumer: asString(raw.consumer),
		edges: asNumber(raw.edges),
		findings: asNumber(raw.findings),
	};
}

function looksLikeReport(raw: unknown): raw is Record<string, unknown> {
	if (!isRecord(raw)) return false;
	if (raw.schema === CONTRACT_SCHEMA) return true;
	if (typeof raw.schema === 'string' && raw.schema.length > 0) return false;
	return (
		typeof raw.mode === 'string' &&
		typeof raw.status === 'string' &&
		['passed', 'failed', 'incomplete'].includes(raw.status)
	);
}

/** Normalize one `coding.contracts/1` report; returns null when the value is not one. */
export function normalizeContractReport(raw: unknown): ContractReport | null {
	if (!looksLikeReport(raw)) return null;
	const violations = records(raw.violations)
		.map(normalizeViolation)
		.filter((item): item is ContractViolation => item !== null);
	const warnings = records(raw.warnings)
		.map(normalizeViolation)
		.filter((item): item is ContractViolation => item !== null);
	const parseErrors = records(raw.parse_errors)
		.map(normalizeParseError)
		.filter((item): item is ContractParseError => item !== null);
	return {
		schema: CONTRACT_SCHEMA,
		mode: asString(raw.mode, 'unknown') || 'unknown',
		status: asString(raw.status, 'incomplete') || 'incomplete',
		complete: asBool(raw.complete),
		summary: normalizeSummary(raw.summary),
		violations,
		warnings,
		parse_errors: parseErrors,
		notes: textList(raw.notes),
		routes: records(raw.routes)
			.map(normalizeRouteOutcome)
			.filter((item): item is ContractRouteOutcome => item !== null),
		allowlist: normalizeAllowlist(raw.allowlist),
		ratchet: normalizeRatchet(raw.ratchet),
		orphans: records(raw.orphans)
			.map(normalizeOrphan)
			.filter((item): item is ContractOrphan => item !== null),
		flows: records(raw.flows)
			.map(normalizeFlowOutcome)
			.filter((item): item is ContractFlowOutcome => item !== null),
	};
}

/** The report's effective outcome: parse errors and violations can never read as a pass. */
export function contractOutcome(report: ContractReport): ContractOutcome {
	if (report.status === 'failed' || report.violations.length > 0 || report.parse_errors.length > 0) {
		return 'failed';
	}
	if (report.allowlist && !report.allowlist.valid) return 'failed';
	if (report.ratchet && !report.ratchet.passed) return 'failed';
	if (report.status !== 'passed' || !report.complete || report.summary.truncated) return 'incomplete';
	return 'passed';
}

function reportsFromField(value: unknown, depth = 0): ContractReport[] {
	if (value === null || value === undefined || depth > 4) return [];
	if (Array.isArray(value)) return value.flatMap((item) => reportsFromField(item, depth + 1));
	if (!isRecord(value)) return [];
	const direct = normalizeContractReport(value);
	if (direct) return [direct];
	for (const key of ['report', 'reports', 'contracts', 'contract_reports']) {
		if (key in value) {
			const nested = reportsFromField(value[key], depth + 1);
			if (nested.length > 0) return nested;
		}
	}
	const out: ContractReport[] = [];
	for (const child of Object.values(value)) {
		out.push(...reportsFromField(child, depth + 1));
	}
	return out;
}

function reportFromText(text: string): ContractReport | null {
	const trimmed = text.trim();
	if (!trimmed) return null;
	const candidates: string[] = [trimmed];
	const first = trimmed.indexOf('{');
	const last = trimmed.lastIndexOf('}');
	if (first >= 0 && last > first) candidates.push(trimmed.slice(first, last + 1));
	const lines = trimmed.split(/\r?\n/).filter((line) => line.trim().length > 0);
	const lastLine = lines.at(-1)?.trim();
	if (lastLine && lastLine !== trimmed) candidates.push(lastLine);
	for (const candidate of candidates) {
		let parsed: unknown;
		try {
			parsed = JSON.parse(candidate);
		} catch {
			continue;
		}
		const direct = normalizeContractReport(parsed);
		if (direct) return direct;
		if (isRecord(parsed)) {
			const nested = reportsFromField(parsed, 1);
			if (nested.length > 0) return nested[0] ?? null;
		}
	}
	return null;
}

/**
 * Extract every `coding.contracts/1` report from a job result. A dedicated `contracts` field wins;
 * otherwise the report carried in a check's `output_tail` is parsed; otherwise the result itself
 * is tried as a report. Returns an empty list when no report is present.
 */
export function extractContractReports(result: unknown): ContractReport[] {
	if (!isRecord(result)) return [];
	for (const key of ['contracts', 'contract_reports', 'contractReports']) {
		const reports = reportsFromField(result[key]);
		if (reports.length > 0) return reports;
	}
	const fromChecks: ContractReport[] = [];
	for (const check of records(result.checks)) {
		const tail = check.output_tail;
		if (typeof tail !== 'string' || tail.trim().length === 0) continue;
		const report = reportFromText(tail);
		if (report) fromChecks.push(report);
	}
	if (fromChecks.length > 0) return fromChecks;
	const direct = normalizeContractReport(result);
	return direct ? [direct] : [];
}

function jobSortKey(job: Record<string, unknown>): string {
	const timings = isRecord(job.timings) ? job.timings : {};
	return asString(timings.finished_at) || asString(timings.queued_at) || asString(job.id);
}

/** Contract job list page size and the hard page cap when walking the oldest-first cursor. */
export const CONTRACT_JOB_PAGE_LIMIT = 200;
export const MAX_CONTRACT_JOB_PAGES = 50;

function isContractJob(job: Record<string, unknown>): boolean {
	return typeof job.kind !== 'string' || job.kind === 'contract';
}

function jobWorkspaceId(job: Record<string, unknown>): string {
	return typeof job.workspace_id === 'string' ? job.workspace_id.trim() : '';
}

function newestFirst(left: Record<string, unknown>, right: Record<string, unknown>): number {
	return (
		jobSortKey(right).localeCompare(jobSortKey(left)) || asString(right.id).localeCompare(asString(left.id))
	);
}

function contractJobView(job: Record<string, unknown>): ContractJobView {
	const timings = isRecord(job.timings) ? job.timings : {};
	const error = isRecord(job.error) ? job.error : null;
	const errorMessage = error ? asString(error.message) : '';
	const result = job.result;
	return {
		id: asString(job.id),
		status: asString(job.status, 'unknown') || 'unknown',
		queued_at: asNullableString(timings.queued_at),
		finished_at: asNullableString(timings.finished_at),
		error: errorMessage || (error ? 'The contract job failed.' : null),
		error_code: error ? asNullableString(error.code) : null,
		summary:
			isRecord(result) && typeof result.summary === 'string' && result.summary.trim().length > 0
				? result.summary
				: null,
		reports: extractContractReports(result),
	};
}

/** The most recent contract jobs for one workspace, newest first (at most `limit`). */
export function selectContractJobs(jobsRaw: unknown, workspaceId: string, limit = 3): ContractJobView[] {
	const jobs = (Array.isArray(jobsRaw) ? jobsRaw : []).filter(isRecord);
	const matching = jobs.filter((job) => isContractJob(job) && jobWorkspaceId(job) === workspaceId.trim());
	matching.sort(newestFirst);
	return matching.slice(0, Math.max(0, limit)).map(contractJobView);
}

/**
 * Contract jobs with no `workspace_id` (submitted from upload, git or multi-source inputs). They
 * never belong to a repository workspace, so they are surfaced separately instead of dropped.
 */
export function selectUnattachedContractJobs(jobsRaw: unknown, limit = 3): ContractJobView[] {
	const jobs = (Array.isArray(jobsRaw) ? jobsRaw : []).filter(isRecord);
	const unattached = jobs.filter((job) => isContractJob(job) && jobWorkspaceId(job) === '');
	unattached.sort(newestFirst);
	return unattached.slice(0, Math.max(0, limit)).map(contractJobView);
}

/** Count every unattached contract job in a loaded slice (not capped by the display limit). */
export function countUnattachedContractJobs(jobsRaw: unknown): number {
	return (Array.isArray(jobsRaw) ? jobsRaw : [])
		.filter(isRecord)
		.filter((job) => isContractJob(job) && jobWorkspaceId(job) === '').length;
}

/** A compact human label for a contract report location (file:line plus symbol/route/model). */
export function contractLocationLabel(location: ContractLocation | null): string {
	if (!location) return '';
	const base = fileLine(location.file, location.line);
	const parts: string[] = [];
	if (location.symbol) parts.push(`symbol ${location.symbol}`);
	if (location.route) parts.push(`route ${location.route}`);
	if (location.model) parts.push(`model ${location.model}`);
	return parts.length > 0 ? `${base} · ${parts.join(' · ')}` : base;
}

/** The HTTP method and normalized route of a violation, when present. */
export function contractRouteLabel(violation: ContractViolation): string {
	const method = violation.method ?? '';
	const path = violation.normalized_path ?? '';
	if (method && path) return `${method} ${path}`;
	return method || path || '—';
}
