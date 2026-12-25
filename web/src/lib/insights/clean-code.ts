// Consolidated clean-code summary (`coding.clean_code/1`) derived from an analyze job result's
// `analysis[]`. Pure shaping over the five clean-code aspects — no store, no fixture data.
// An aspect absent from the run is `not_run` (never clean), an aspect that did not complete is
// `degraded`, and an artifact-mode aspect carries its bounded inline counts plus an artifact
// pointer.

import { asNullableNumber, asNullableString, asString, fileLine, isRecord, records } from './model';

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
	line: number | null;
	end_line: number | null;
	file_line: string;
	evidence: string | null;
	heuristic: boolean;
	hint: string | null;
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
	metric: string;
	value_bp: number | null;
	threshold_bp: number | null;
	passed: boolean | null;
	verdict: string | null;
	advisory: boolean;
}

export interface CleanCodeGate {
	verdict: string;
	passed: boolean | null;
	enforced: boolean;
	reason: string | null;
	metrics: CleanCodeGateMetric[];
}

export interface CleanCodeArtifactPointer {
	format: string | null;
	encoding: string | null;
	sha256: string | null;
	clusters: number | null;
	locations: number | null;
	complete: boolean | null;
	pointer: string | null;
}

export interface CleanCodeCoverage {
	complete: boolean | null;
	files_walked: number | null;
	files_eligible: number | null;
	files_outside_scope: number | null;
	files_analyzed: number | null;
}

export interface CleanCodeAspect {
	aspect: CleanCodeAspectName;
	label: string;
	status: CleanCodeAspectStatus;
	complete: boolean | null;
	reason: string | null;
	report_mode: 'inline' | 'artifact';
	artifact: CleanCodeArtifactPointer | null;
	counts: CleanCodeSeverityCounts;
	/** Severity counts keyed by severity name (mirrors the Rust `severity_counts` map). */
	severity_counts: Record<string, number>;
	findings_total: number;
	findings_truncated: boolean;
	findings: CleanCodeFinding[];
	metrics: Record<string, number>;
	gate: CleanCodeGate | null;
	checks: CleanCodeCheck[];
	coverage: CleanCodeCoverage | null;
}

export interface CleanCodeSummary {
	schema: typeof CLEAN_CODE_SCHEMA;
	contract: typeof CLEAN_CODE_SCHEMA;
	complete: boolean;
	aspects_present: CleanCodeAspectName[];
	aspects: CleanCodeAspect[];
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
		{ key: 'assertion_free_tests', label: 'assertion-free tests' },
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

function emptyCounts(): CleanCodeSeverityCounts {
	return { total: 0, error: 0, warning: 0, low: 0, info: 0, by_severity: {} };
}

function normalizeSeverity(value: string): string {
	const lower = value.trim().toLowerCase();
	if (['critical', 'high', 'error', 'fail', 'failed'].includes(lower)) return 'error';
	if (['medium', 'warn', 'warning'].includes(lower)) return 'warning';
	if (lower === 'low') return 'low';
	if (lower === 'info' || lower === 'information') return 'info';
	return lower || 'unknown';
}

function countSeverities(findings: CleanCodeFinding[]): CleanCodeSeverityCounts {
	const counts = emptyCounts();
	for (const finding of findings) {
		const severity = normalizeSeverity(finding.severity);
		counts.by_severity[severity] = (counts.by_severity[severity] ?? 0) + 1;
		counts.total += 1;
	}
	counts.error = counts.by_severity.error ?? 0;
	counts.warning = counts.by_severity.warning ?? 0;
	counts.low = counts.by_severity.low ?? 0;
	counts.info = counts.by_severity.info ?? 0;
	return counts;
}

function normalizeFinding(raw: Record<string, unknown>): CleanCodeFinding {
	const path = asString(raw.path, asString(raw.file));
	const line = asNullableNumber(raw.line) ?? asNullableNumber(raw.start_line);
	const endLine = asNullableNumber(raw.end_line);
	return {
		rule: asString(raw.rule, asString(raw.rule_id, asString(raw.id, 'finding'))),
		severity: asString(raw.severity, 'unknown'),
		message: asString(raw.message, asString(raw.title)),
		path,
		line,
		end_line: endLine,
		file_line: fileLine(path, line),
		evidence: asNullableString(raw.evidence),
		heuristic: raw.heuristic === true,
		hint: asNullableString(raw.hint),
	};
}

function duplicationFindings(payload: Record<string, unknown>): CleanCodeFinding[] {
	return records(payload.items).map((item) => {
		const locations = records(item.locations);
		const first = locations[0];
		const path = first ? asString(first.path) : '';
		const line = first ? asNullableNumber(first.start_line) : null;
		const endLine = first ? asNullableNumber(first.end_line) : null;
		const kind = asString(item.kind, 'duplication');
		const granularity = asNullableString(item.granularity);
		const lines = asNullableNumber(item.lines);
		const similarity = asNullableNumber(item.similarity);
		const parts = [`${kind}${granularity ? ` ${granularity}` : ''} duplication cluster`];
		if (lines !== null) parts.push(`${lines} lines`);
		if (similarity !== null) parts.push(`similarity ${formatBasisPoints(similarity)}`);
		const evidence =
			locations.length > 0
				? locations.map((loc) => fileLine(asString(loc.path), asNullableNumber(loc.start_line))).join('; ')
				: null;
		return {
			rule: 'duplication_cluster',
			// Duplication clusters carry no severity of their own; treat each inline cluster as a
			// warning finding so severity counts remain populated without hiding it.
			severity: 'warning',
			message: parts.join(' · '),
			path,
			line,
			end_line: endLine,
			file_line: fileLine(path, line),
			evidence,
			heuristic: false,
			hint: 'see the full cluster list in the job artifact or the listed locations',
		};
	});
}

function normalizeReportFindings(
	aspect: CleanCodeAspectName,
	payload: Record<string, unknown>,
	report: Record<string, unknown>,
): { findings: CleanCodeFinding[]; total: number; truncated: boolean } {
	const payloadFindings = Array.isArray(payload.findings) ? records(payload.findings) : [];
	const genericFindings = isRecord(report.findings) ? report.findings : null;
	const genericItems = genericFindings ? records(genericFindings.items) : [];
	const raw = payloadFindings.length > 0 ? payloadFindings : genericItems;
	let findings = raw.map(normalizeFinding);
	if (findings.length === 0 && aspect === 'duplication') {
		findings = duplicationFindings(payload);
	}
	const total =
		asNullableNumber(payload.findings_total) ??
		(aspect === 'duplication' ? asNullableNumber(payload.clusters) : null) ??
		(genericFindings ? asNullableNumber(genericFindings.count) : null) ??
		findings.length;
	const truncated =
		payload.findings_truncated === true ||
		(aspect === 'duplication' && payload.truncated === true) ||
		genericFindings?.truncated === true;
	return { findings, total, truncated };
}

function normalizeGate(raw: unknown): CleanCodeGate | null {
	if (!isRecord(raw)) return null;
	const metrics: CleanCodeGateMetric[] = records(raw.metrics).map((entry) => ({
		metric: asString(entry.metric, asString(entry.id, 'metric')),
		value_bp: asNullableNumber(entry.value_bp),
		threshold_bp: asNullableNumber(entry.threshold_bp),
		passed: typeof entry.passed === 'boolean' ? entry.passed : null,
		verdict: asNullableString(entry.verdict),
		advisory: entry.advisory === true,
	}));
	let verdict = asNullableString(raw.verdict);
	let passed = typeof raw.passed === 'boolean' ? raw.passed : null;
	if (!verdict) {
		const first = metrics[0];
		if (first?.verdict) verdict = first.verdict;
		else if (passed !== null) verdict = passed ? 'pass' : 'fail';
	}
	if (passed === null && metrics.length > 0 && typeof metrics[0]?.passed === 'boolean') {
		passed = metrics[0].passed;
	}
	return {
		verdict: verdict ?? 'not_reported',
		passed,
		enforced: raw.enforced === true,
		reason: asNullableString(raw.reason) ?? asNullableString(raw.indeterminate_reason),
		metrics,
	};
}

function normalizeCoverage(raw: unknown): CleanCodeCoverage | null {
	if (!isRecord(raw)) return null;
	const partition = isRecord(raw.partition) ? raw.partition : raw;
	return {
		complete: typeof raw.complete === 'boolean' ? raw.complete : null,
		files_walked: asNullableNumber(partition.files_walked),
		files_eligible: asNullableNumber(partition.files_eligible),
		files_outside_scope: asNullableNumber(partition.files_outside_scope),
		files_analyzed: asNullableNumber(partition.files_analyzed),
	};
}

function normalizeArtifact(
	payload: Record<string, unknown>,
	report: Record<string, unknown>,
): CleanCodeArtifactPointer | null {
	const raw = isRecord(payload.artifact)
		? payload.artifact
		: isRecord(report.artifact)
			? report.artifact
			: null;
	const pointer = asNullableString(payload.artifact_pointer) ?? asNullableString(report.artifact_pointer);
	if (!raw && !pointer) return null;
	const record = raw ?? {};
	return {
		format: asNullableString(record.format),
		encoding: asNullableString(record.encoding),
		sha256: asNullableString(record.sha256),
		clusters: asNullableNumber(record.clusters),
		locations: asNullableNumber(record.locations),
		complete: typeof record.complete === 'boolean' ? record.complete : null,
		pointer,
	};
}

function normalizeChecks(
	payload: Record<string, unknown>,
	report: Record<string, unknown>,
	jobChecks: Record<string, unknown>[],
	aspect: CleanCodeAspectName,
): CleanCodeCheck[] {
	const out: CleanCodeCheck[] = [];
	const seen = new Map<string, number>();
	const push = (check: CleanCodeCheck) => {
		const existing = seen.get(check.name);
		if (existing === undefined) {
			seen.set(check.name, out.length);
			out.push(check);
		}
	};
	for (const check of jobChecks) {
		if (asString(check.name) !== `analysis:${aspect}`) continue;
		push({
			name: asString(check.name, `analysis:${aspect}`),
			status: asString(check.status, 'unknown'),
			reason: asNullableString(check.reason),
		});
	}
	const reportChecks = Array.isArray(payload.checks)
		? records(payload.checks)
		: Array.isArray(report.checks)
			? records(report.checks)
			: [];
	for (const check of reportChecks) {
		push({
			name: asString(check.name, asString(check.id, 'check')),
			status: asString(check.status, 'not_computed'),
			reason: asNullableString(check.reason),
		});
	}
	return out;
}

function payloadFor(aspect: CleanCodeAspectName, report: Record<string, unknown>): Record<string, unknown> {
	const nested =
		aspect === 'duplication'
			? report.duplication
			: aspect === 'design'
				? report.design
				: aspect === 'documentation'
					? report.documentation
					: aspect === 'tests'
						? report.tests
						: report.data_architecture;
	if (isRecord(nested)) return nested;
	return report;
}

function collectMetrics(
	aspect: CleanCodeAspectName,
	payloads: Record<string, unknown>[],
): Record<string, number> {
	const out: Record<string, number> = {};
	for (const payload of payloads) {
		const metrics = isRecord(payload.metrics) ? payload.metrics : null;
		for (const spec of HEADLINE_METRICS[aspect]) {
			const candidate = asNullableNumber(payload[spec.key]) ?? asNullableNumber(metrics?.[spec.key]);
			if (candidate === null) continue;
			// Basis-point ratios are not summable across sources; keep the first reported value.
			if (spec.bp) {
				if (out[spec.key] === undefined) out[spec.key] = candidate;
			} else {
				out[spec.key] = (out[spec.key] ?? 0) + candidate;
			}
		}
	}
	return out;
}

function buildAspect(
	aspect: CleanCodeAspectName,
	reports: Record<string, unknown>[],
	jobChecks: Record<string, unknown>[],
): CleanCodeAspect {
	const label = CLEAN_CODE_ASPECT_LABELS[aspect];
	if (reports.length === 0) {
		return {
			aspect,
			label,
			status: 'not_run',
			complete: null,
			reason: null,
			report_mode: 'inline',
			artifact: null,
			counts: emptyCounts(),
			severity_counts: {},
			findings_total: 0,
			findings_truncated: false,
			findings: [],
			metrics: {},
			gate: null,
			checks: [],
			coverage: null,
		};
	}

	const payloads = reports.map((report) => payloadFor(aspect, report));
	const findings: CleanCodeFinding[] = [];
	let findingsTotal = 0;
	let findingsTruncated = false;
	const checks: CleanCodeCheck[] = [];
	const gateCandidates: CleanCodeGate[] = [];
	const artifacts: CleanCodeArtifactPointer[] = [];
	const reasons: string[] = [];
	let reportMode: 'inline' | 'artifact' = 'inline';
	const statuses: string[] = [];
	const completeFlags: boolean[] = [];
	let coverage: CleanCodeCoverage | null = null;

	for (let index = 0; index < reports.length; index += 1) {
		const report = reports[index];
		const payload = payloads[index];
		if (!report || !payload) continue;
		const status = asString(report.status, 'ran');
		statuses.push(status);
		const reason = asNullableString(report.reason) ?? asNullableString(payload.reason);
		if (reason && !reasons.includes(reason)) reasons.push(reason);

		const modeRaw = asString(payload.report, asString(report.report, '')).toLowerCase();
		if (modeRaw === 'artifact') reportMode = 'artifact';
		const artifact = normalizeArtifact(payload, report);
		if (artifact) artifacts.push(artifact);

		const reportFindings = normalizeReportFindings(aspect, payload, report);
		findings.push(...reportFindings.findings);
		findingsTotal += reportFindings.total;
		findingsTruncated = findingsTruncated || reportFindings.truncated;

		const gate = normalizeGate(payload.gate) ?? normalizeGate(report.gate);
		if (gate) gateCandidates.push(gate);

		checks.push(...normalizeChecks(payload, report, index === 0 ? jobChecks : [], aspect));

		const cov = normalizeCoverage(payload.coverage);
		if (cov) {
			if (!coverage) coverage = cov;
			else {
				coverage = {
					complete:
						coverage.complete === true && cov.complete === true
							? true
							: coverage.complete === false || cov.complete === false
								? false
								: null,
					files_walked: (coverage.files_walked ?? 0) + (cov.files_walked ?? 0),
					files_eligible: (coverage.files_eligible ?? 0) + (cov.files_eligible ?? 0),
					files_outside_scope: (coverage.files_outside_scope ?? 0) + (cov.files_outside_scope ?? 0),
					files_analyzed: (coverage.files_analyzed ?? 0) + (cov.files_analyzed ?? 0),
				};
			}
		}

		const explicitComplete =
			typeof payload.complete === 'boolean'
				? payload.complete
				: typeof cov?.complete === 'boolean'
					? cov.complete
					: null;
		if (explicitComplete !== null) completeFlags.push(explicitComplete);
	}

	const complete: boolean | null =
		completeFlags.length === 0
			? null
			: completeFlags.some((flag) => flag === false)
				? false
				: completeFlags.length === reports.length
					? true
					: null;

	const degraded = complete !== true || statuses.some((status) => status !== 'ran') || reasons.length > 0;

	// Merge checks by name, keeping the least-clean status when sources repeat a check.
	const mergedChecks: CleanCodeCheck[] = [];
	const indexByName = new Map<string, number>();
	const rank: Record<string, number> = { computed: 0, passed: 0, unverified: 1, not_computed: 2, failed: 2 };
	for (const check of checks) {
		const existingIndex = indexByName.get(check.name);
		if (existingIndex === undefined) {
			indexByName.set(check.name, mergedChecks.length);
			mergedChecks.push(check);
		} else {
			const existing = mergedChecks[existingIndex];
			if (!existing) continue;
			const existingRank = rank[existing.status] ?? 1;
			const nextRank = rank[check.status] ?? 1;
			if (nextRank > existingRank) mergedChecks[existingIndex] = check;
		}
	}

	const gate = gateCandidates.find((candidate) => candidate.verdict === 'fail') ?? gateCandidates[0] ?? null;
	const counts = countSeverities(findings);

	return {
		aspect,
		label,
		status: degraded ? 'degraded' : 'complete',
		complete,
		reason: reasons.length > 0 ? reasons.join('; ') : complete === null ? 'completeness not reported' : null,
		report_mode: reportMode,
		artifact: artifacts[0] ?? null,
		counts,
		severity_counts: counts.by_severity,
		findings_total: findingsTotal,
		findings_truncated: findingsTruncated,
		findings,
		metrics: collectMetrics(aspect, payloads),
		gate,
		checks: mergedChecks,
		coverage,
	};
}

/** Derive the five-aspect `coding.clean_code/1` summary from an analyze job result. */
export function deriveCleanCodeSummary(result: unknown): CleanCodeSummary {
	const record = isRecord(result) ? result : {};
	const analysis = records(record.analysis);
	const jobChecks = records(record.checks);
	const aspects = CLEAN_CODE_ASPECTS.map((aspect) => {
		const reports: Record<string, unknown>[] = [];
		for (const item of analysis) {
			for (const family of records(item.families)) {
				if (asString(family.family) === aspect) reports.push(family);
			}
		}
		return buildAspect(aspect, reports, jobChecks);
	});
	return {
		schema: CLEAN_CODE_SCHEMA,
		contract: CLEAN_CODE_SCHEMA,
		complete: aspects.every((aspect) => aspect.status === 'complete'),
		aspects_present: aspects.filter((aspect) => aspect.status !== 'not_run').map((aspect) => aspect.aspect),
		aspects,
	};
}

export function cleanCodeStatusTone(status: CleanCodeAspectStatus): 'ok' | 'warn' | 'muted' {
	if (status === 'complete') return 'ok';
	if (status === 'degraded') return 'warn';
	return 'muted';
}
