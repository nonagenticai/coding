// Structured view of the `coding.contracts/1` report carried by a `contract` job result.
//
// Where the report can live (all handled leniently, in priority order):
//   1. A dedicated typed field on the result — `result.contracts` (or `result.contract` /
//      `result.contract_report`), either the Report object, an array of reports, or
//      `{source, report}` wrappers. This is the field the result-contract owner is adding.
//   2. Today's runner behaviour (src/runner/contracts.rs): each `contract.<mode>` check carries
//      the bounded report JSON in its `output_tail` string.
//   3. The result object itself when it is the report.
// Anything that cannot be parsed falls back to the generic JobResult/JSON view in the page.

export const CONTRACT_SCHEMA = 'coding.contracts/1';

type Rec = Record<string, unknown>;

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
	rootCause: string;
	message: string;
	method: string | null;
	normalizedPath: string | null;
	client: ContractLocation | null;
	server: ContractLocation | null;
	closestRoute: string | null;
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
	filesScanned: number;
	filesSkipped: number;
	clientFiles: number;
	clientCalls: number;
	routeFiles: number;
	serviceRoutes: number;
	schemaModels: number;
	opaqueCalls: number;
	violations: number;
	warnings: number;
	parseErrors: number;
	declaredRoutes: number;
	consumed: number;
	allowlisted: number;
	dead: number;
	supergraphOnly: number;
	orphanConsumers: number;
	flows: number;
	edges: number;
	gqlDocuments: number;
	schemaTypes: number;
	truncated: boolean;
}

export interface ContractRoute {
	service: string;
	method: string;
	path: string;
	normalized: string;
	name: string;
	classification: string;
	supergraphOnly: boolean;
	allowlistReason: string | null;
	consumerCount: number;
}

export interface ContractOrphan {
	axis: string;
	targetService: string | null;
	method: string;
	path: string;
	normalized: string;
	caller: string;
	file: string;
	line: number | null;
}

export interface ContractFlow {
	name: string;
	producer: string;
	consumer: string;
	edges: number;
	findings: number;
}

export interface ContractAllowlist {
	file: string | null;
	entries: number;
	issues: string[];
	valid: boolean;
}

export interface ContractRatchetService {
	service: string;
	baseline: number;
	current: number;
	delta: number;
}

export interface ContractRatchet {
	file: string | null;
	present: boolean;
	baselineTotalDead: number | null;
	currentTotalDead: number;
	totalDelta: number | null;
	improved: boolean;
	passed: boolean;
	failures: string[];
	perService: ContractRatchetService[];
}

export interface ContractReportView {
	source: string | null;
	schema: string;
	mode: string;
	status: string;
	complete: boolean;
	summary: ContractSummary;
	violations: ContractViolation[];
	warnings: ContractViolation[];
	parseErrors: ContractParseError[];
	notes: string[];
	routes: ContractRoute[];
	orphans: ContractOrphan[];
	flows: ContractFlow[];
	allowlist: ContractAllowlist | null;
	ratchet: ContractRatchet | null;
}

function asRecord(value: unknown): Rec | null {
	return value && typeof value === 'object' && !Array.isArray(value) ? (value as Rec) : null;
}

function nonEmptyString(value: unknown): string | null {
	if (typeof value !== 'string') return null;
	const trimmed = value.trim();
	return trimmed.length > 0 ? trimmed : null;
}

function text(value: unknown): string {
	return typeof value === 'string' ? value : '';
}

function count(value: unknown): number {
	return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

function optionalInt(value: unknown): number | null {
	return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function stringList(value: unknown): string[] {
	return Array.isArray(value)
		? value.filter((item): item is string => typeof item === 'string' && item.length > 0)
		: [];
}

function parseJsonObject(raw: unknown): Rec | null {
	if (typeof raw === 'string') {
		const trimmed = raw.trim();
		if (!trimmed.startsWith('{')) return null;
		try {
			const parsed = JSON.parse(trimmed) as unknown;
			return asRecord(parsed);
		} catch {
			const start = trimmed.indexOf('{');
			const end = trimmed.lastIndexOf('}');
			if (start < 0 || end <= start) return null;
			try {
				return asRecord(JSON.parse(trimmed.slice(start, end + 1)) as unknown);
			} catch {
				return null;
			}
		}
	}
	return asRecord(raw);
}

function looksLikeContractReport(record: Rec | null): record is Rec {
	if (!record) return false;
	if (record.schema === CONTRACT_SCHEMA) return true;
	return (
		typeof record.mode === 'string' &&
		record.mode.length > 0 &&
		asRecord(record.summary) !== null &&
		(Array.isArray(record.violations) ||
			Array.isArray(record.warnings) ||
			Array.isArray(record.parse_errors) ||
			Array.isArray(record.routes))
	);
}

function normalizeLocation(raw: unknown): ContractLocation | null {
	const record = asRecord(raw);
	if (!record) return null;
	const file = text(record.file);
	if (!file) return null;
	return {
		file,
		line: optionalInt(record.line),
		symbol: nonEmptyString(record.symbol),
		route: nonEmptyString(record.route),
		model: nonEmptyString(record.model),
	};
}

function normalizeViolation(raw: unknown, fallbackSeverity: string): ContractViolation | null {
	const record = asRecord(raw);
	if (!record) return null;
	const message = text(record.message);
	if (!message && !text(record.kind)) return null;
	return {
		severity: nonEmptyString(record.severity) ?? fallbackSeverity,
		kind: text(record.kind),
		rootCause: text(record.root_cause),
		message,
		method: nonEmptyString(record.method),
		normalizedPath: nonEmptyString(record.normalized_path),
		client: normalizeLocation(record.client),
		server: normalizeLocation(record.server),
		closestRoute: nonEmptyString(record.closest_route),
		suggestion: text(record.suggestion),
		evidence: text(record.evidence),
	};
}

function normalizeParseError(raw: unknown): ContractParseError | null {
	const record = asRecord(raw);
	if (!record) return null;
	return {
		file: text(record.file),
		line: optionalInt(record.line),
		kind: text(record.kind),
		message: text(record.message),
	};
}

function normalizeRoute(raw: unknown): ContractRoute | null {
	const record = asRecord(raw);
	if (!record) return null;
	const method = text(record.method);
	const path = text(record.path);
	if (!method && !path) return null;
	return {
		service: text(record.service),
		method,
		path,
		normalized: text(record.normalized),
		name: text(record.name),
		classification: text(record.classification),
		supergraphOnly: record.supergraph_only === true,
		allowlistReason: nonEmptyString(record.allowlist_reason),
		consumerCount: Array.isArray(record.consumers) ? record.consumers.length : 0,
	};
}

function normalizeOrphan(raw: unknown): ContractOrphan | null {
	const record = asRecord(raw);
	if (!record) return null;
	const method = text(record.method);
	const path = text(record.path);
	if (!method && !path) return null;
	return {
		axis: text(record.axis),
		targetService: nonEmptyString(record.target_service),
		method,
		path,
		normalized: text(record.normalized),
		caller: text(record.caller),
		file: text(record.file),
		line: optionalInt(record.line),
	};
}

function normalizeFlow(raw: unknown): ContractFlow | null {
	const record = asRecord(raw);
	if (!record) return null;
	const name = text(record.name);
	if (!name) return null;
	return {
		name,
		producer: text(record.producer),
		consumer: text(record.consumer),
		edges: count(record.edges),
		findings: count(record.findings),
	};
}

function normalizeAllowlist(raw: unknown): ContractAllowlist | null {
	const record = asRecord(raw);
	if (!record) return null;
	return {
		file: nonEmptyString(record.file),
		entries: count(record.entries),
		issues: stringList(record.issues),
		valid: record.valid === true,
	};
}

function normalizeRatchet(raw: unknown): ContractRatchet | null {
	const record = asRecord(raw);
	if (!record) return null;
	const perService: ContractRatchetService[] = [];
	if (Array.isArray(record.per_service)) {
		for (const item of record.per_service) {
			const entry = asRecord(item);
			if (!entry) continue;
			perService.push({
				service: text(entry.service),
				baseline: count(entry.baseline),
				current: count(entry.current),
				delta: optionalInt(entry.delta) ?? 0,
			});
		}
	}
	return {
		file: nonEmptyString(record.file),
		present: record.present === true,
		baselineTotalDead: optionalInt(record.baseline_total_dead),
		currentTotalDead: count(record.current_total_dead),
		totalDelta: optionalInt(record.total_delta),
		improved: record.improved === true,
		passed: record.passed === true,
		failures: stringList(record.failures),
		perService,
	};
}

function normalizeSummary(
	raw: unknown,
	violations: number,
	warnings: number,
	parseErrors: number,
): ContractSummary {
	const record = asRecord(raw) ?? {};
	return {
		filesScanned: count(record.files_scanned),
		filesSkipped: count(record.files_skipped),
		clientFiles: count(record.client_files),
		clientCalls: count(record.client_calls),
		routeFiles: count(record.route_files),
		serviceRoutes: count(record.service_routes),
		schemaModels: count(record.schema_models),
		opaqueCalls: count(record.opaque_calls),
		violations: record.violations !== undefined ? count(record.violations) : violations,
		warnings: record.warnings !== undefined ? count(record.warnings) : warnings,
		parseErrors: record.parse_errors !== undefined ? count(record.parse_errors) : parseErrors,
		declaredRoutes: count(record.declared_routes),
		consumed: count(record.consumed),
		allowlisted: count(record.allowlisted),
		dead: count(record.dead),
		supergraphOnly: count(record.supergraph_only),
		orphanConsumers: count(record.orphan_consumers),
		flows: count(record.flows),
		edges: count(record.edges),
		gqlDocuments: count(record.gql_documents),
		schemaTypes: count(record.schema_types),
		truncated: record.truncated === true,
	};
}

/** Normalise one raw `coding.contracts/1` report object; null when it is not a contract report. */
export function normalizeContractReport(
	raw: unknown,
	source: string | null = null,
): ContractReportView | null {
	const parsed = parseJsonObject(raw);
	if (!looksLikeContractReport(parsed)) return null;
	const violations = Array.isArray(parsed.violations)
		? parsed.violations
				.map((item) => normalizeViolation(item, 'FAIL'))
				.filter((item): item is ContractViolation => item !== null)
		: [];
	const warnings = Array.isArray(parsed.warnings)
		? parsed.warnings
				.map((item) => normalizeViolation(item, 'WARN'))
				.filter((item): item is ContractViolation => item !== null)
		: [];
	const parseErrors = Array.isArray(parsed.parse_errors)
		? parsed.parse_errors.map(normalizeParseError).filter((item): item is ContractParseError => item !== null)
		: [];
	return {
		source: source ?? nonEmptyString(parsed.source),
		schema: nonEmptyString(parsed.schema) ?? CONTRACT_SCHEMA,
		mode: text(parsed.mode),
		status: nonEmptyString(parsed.status) ?? 'unknown',
		complete: parsed.complete === true,
		summary: normalizeSummary(parsed.summary, violations.length, warnings.length, parseErrors.length),
		violations,
		warnings,
		parseErrors,
		notes: stringList(parsed.notes),
		routes: Array.isArray(parsed.routes)
			? parsed.routes.map(normalizeRoute).filter((item): item is ContractRoute => item !== null)
			: [],
		orphans: Array.isArray(parsed.orphans)
			? parsed.orphans.map(normalizeOrphan).filter((item): item is ContractOrphan => item !== null)
			: [],
		flows: Array.isArray(parsed.flows)
			? parsed.flows.map(normalizeFlow).filter((item): item is ContractFlow => item !== null)
			: [],
		allowlist: normalizeAllowlist(parsed.allowlist),
		ratchet: normalizeRatchet(parsed.ratchet),
	};
}

function typedFieldKey(record: Rec): string | null {
	for (const key of ['contracts', 'contract', 'contract_report', 'contractReport']) {
		if (record[key] !== undefined && record[key] !== null) return key;
	}
	return null;
}

function collectTypedReports(value: unknown, out: ContractReportView[]): void {
	if (Array.isArray(value)) {
		for (const item of value) collectTypedReports(item, out);
		return;
	}
	if (typeof value === 'string') {
		const report = normalizeContractReport(value, null);
		if (report) out.push(report);
		return;
	}
	const record = asRecord(value);
	if (!record) return;
	// Wrapper shape: {source: 'name', report: {...}} or {name: 'name', report: '...'}.
	const nested = record.report;
	if (nested !== undefined) {
		const source =
			nonEmptyString(record.source) ?? nonEmptyString(record.name) ?? nonEmptyString(record.label);
		if (Array.isArray(nested)) {
			for (const item of nested) {
				const report = normalizeContractReport(item, source);
				if (report) out.push(report);
			}
		} else {
			const report = normalizeContractReport(nested, source);
			if (report) out.push(report);
		}
		return;
	}
	const report = normalizeContractReport(record, nonEmptyString(record.source));
	if (report) out.push(report);
}

/**
 * Extract every contract report carried by a job result, in display order: the dedicated typed
 * result field first, then `contract.*` check `output_tail` JSON (the current runner transport),
 * then the result object itself when it is the report. Empty array when none is parseable.
 */
export function extractContractReports(result: unknown): ContractReportView[] {
	const root = asRecord(result);
	if (!root) return [];
	const typedKey = typedFieldKey(root);
	if (typedKey) {
		const typed: ContractReportView[] = [];
		collectTypedReports(root[typedKey], typed);
		if (typed.length > 0) return dedupe(typed);
	}
	const fromChecks: ContractReportView[] = [];
	if (Array.isArray(root.checks)) {
		for (const rawCheck of root.checks) {
			const check = asRecord(rawCheck);
			if (!check) continue;
			const name = text(check.name);
			const outputTail = check.output_tail;
			if (!outputTail) continue;
			// Only contract checks carry the report in output_tail; the schema check inside
			// normalizeContractReport keeps an unrelated JSON output from being mistaken for one.
			const report = normalizeContractReport(outputTail, nonEmptyString(check.source));
			if (report && (name.startsWith('contract.') || report.schema === CONTRACT_SCHEMA)) {
				fromChecks.push(report);
			}
		}
	}
	if (fromChecks.length > 0) {
		// Present checks in source order rather than check order.
		return dedupe(fromChecks);
	}
	const self = normalizeContractReport(root, null);
	return self ? [self] : [];
}

function dedupe(reports: ContractReportView[]): ContractReportView[] {
	const out: ContractReportView[] = [];
	const seen = new Set<string>();
	for (const report of reports) {
		const key = `${report.source ?? ''}\u0000${report.mode}\u0000${report.schema}`;
		if (seen.has(key)) continue;
		seen.add(key);
		out.push(report);
	}
	return out;
}

export function contractStatusVariant(status: string): 'ok' | 'err' | 'warn' | 'muted' {
	switch (status) {
		case 'passed':
			return 'ok';
		case 'failed':
			return 'err';
		case 'incomplete':
			return 'warn';
		default:
			return 'muted';
	}
}

export function contractModeLabel(mode: string): string {
	switch (mode) {
		case 'check':
			return 'API contract check';
		case 'dead_surface':
			return 'Dead surface scan';
		case 'flow':
			return 'Data-flow contract check';
		case 'graphql':
			return 'GraphQL contract check';
		default:
			return mode || 'contract';
	}
}

export function contractLocationText(location: ContractLocation | null): string {
	if (!location) return '';
	const line = location.line !== null ? `:${location.line}` : '';
	const extras: string[] = [];
	if (location.symbol) extras.push(location.symbol);
	if (location.route) extras.push(location.route);
	if (location.model) extras.push(location.model);
	return `${location.file}${line}${extras.length > 0 ? ` (${extras.join(' · ')})` : ''}`;
}
