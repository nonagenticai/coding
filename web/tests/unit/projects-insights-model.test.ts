import { describe, expect, it } from 'vitest';
import {
	contractOutcome,
	countUnattachedContractJobs,
	extractContractReports,
	normalizeContractReport,
	selectContractJobs,
	selectUnattachedContractJobs,
} from '../../src/lib/insights/contracts';
import {
	dependencyDegradedReasons,
	dependencyReportDegraded,
	fileLine,
	formatPercent,
	securityDegradedReasons,
	securityReportDegraded,
	severityTone,
	statusTone,
} from '../../src/lib/insights/model';

const reportJson = {
	schema: 'coding.contracts/1',
	mode: 'check',
	status: 'failed',
	complete: false,
	summary: {
		files_scanned: 4,
		files_skipped: 0,
		client_files: 1,
		client_calls: 2,
		route_files: 1,
		service_routes: 1,
		schema_models: 1,
		opaque_calls: 0,
		violations: 1,
		warnings: 1,
		parse_errors: 1,
		truncated: false,
	},
	violations: [
		{
			severity: 'FAIL',
			kind: 'route_path',
			root_cause: 'missing_route',
			message: 'GET /api/old is called but not declared',
			method: 'GET',
			normalized_path: '/api/old',
			client: { file: 'web/src/api.ts', line: 12, symbol: 'fetchOld' },
			server: { file: 'src/routes.py', line: 44, route: 'GET /api/new', model: 'Item' },
			closest_route: 'GET /api/new',
			suggestion: 'use /api/new',
			evidence: 'client call line 12',
		},
	],
	warnings: [
		{
			severity: 'WARN',
			kind: 'opaque_path',
			message: 'dynamic path prefix',
			client: { file: 'web/src/dyn.ts', line: 3 },
			suggestion: 'document the prefix',
		},
	],
	parse_errors: [{ file: 'src/client.ts', line: 7, kind: 'typescript', message: 'unexpected token' }],
	notes: ['scan completed'],
};

describe('contract report normalization and outcome', () => {
	it('normalizes a coding.contracts/1 report with both locations and parse errors', () => {
		const report = normalizeContractReport(reportJson);
		expect(report).not.toBeNull();
		expect(report?.schema).toBe('coding.contracts/1');
		expect(report?.mode).toBe('check');
		expect(report?.violations).toHaveLength(1);
		expect(report?.violations[0]?.client).toEqual({
			file: 'web/src/api.ts',
			line: 12,
			symbol: 'fetchOld',
			route: null,
			model: null,
		});
		expect(report?.violations[0]?.server).toEqual({
			file: 'src/routes.py',
			line: 44,
			symbol: null,
			route: 'GET /api/new',
			model: 'Item',
		});
		expect(report?.warnings[0]?.message).toBe('dynamic path prefix');
		expect(report?.parse_errors[0]).toEqual({
			file: 'src/client.ts',
			line: 7,
			kind: 'typescript',
			message: 'unexpected token',
		});
	});

	it('rejects a non-contract schema and tolerates malformed values', () => {
		expect(normalizeContractReport({ ...reportJson, schema: 'coding.other/1' })).toBeNull();
		expect(normalizeContractReport('not a report')).toBeNull();
		const sparse = normalizeContractReport({ schema: 'coding.contracts/1' });
		expect(sparse?.summary.files_scanned).toBe(0);
		expect(sparse?.violations).toEqual([]);
		expect(sparse?.parse_errors).toEqual([]);
	});

	it('never reads parse errors, violations, truncation or a failed gate as passed', () => {
		const clean = normalizeContractReport({
			schema: 'coding.contracts/1',
			mode: 'check',
			status: 'passed',
			complete: true,
			summary: { truncated: false },
			violations: [],
			warnings: [],
			parse_errors: [],
		});
		expect(clean).not.toBeNull();
		expect(contractOutcome(clean!)).toBe('passed');

		const withParseError = normalizeContractReport({
			...reportJson,
			status: 'passed',
			complete: true,
			violations: [],
		});
		expect(contractOutcome(withParseError!)).toBe('failed');

		const withViolation = normalizeContractReport({
			...reportJson,
			status: 'passed',
			complete: true,
			parse_errors: [],
		});
		expect(contractOutcome(withViolation!)).toBe('failed');

		const incomplete = normalizeContractReport({
			...reportJson,
			status: 'passed',
			complete: false,
			violations: [],
			warnings: [],
			parse_errors: [],
		});
		expect(contractOutcome(incomplete!)).toBe('incomplete');

		const truncated = normalizeContractReport({
			...reportJson,
			status: 'passed',
			complete: true,
			violations: [],
			warnings: [],
			parse_errors: [],
			summary: { ...reportJson.summary, violations: 0, warnings: 0, parse_errors: 0, truncated: true },
		});
		expect(contractOutcome(truncated!)).toBe('incomplete');

		const ratchetFailed = normalizeContractReport({
			...reportJson,
			status: 'passed',
			complete: true,
			violations: [],
			warnings: [],
			parse_errors: [],
			ratchet: { present: true, passed: false, failures: ['dead count rose'] },
		});
		expect(contractOutcome(ratchetFailed!)).toBe('failed');

		const allowlistInvalid = normalizeContractReport({
			...reportJson,
			status: 'passed',
			complete: true,
			violations: [],
			warnings: [],
			parse_errors: [],
			allowlist: { valid: false, issues: ['missing reason'] },
		});
		expect(contractOutcome(allowlistInvalid!)).toBe('failed');
	});
});

describe('contract report extraction from job results', () => {
	it('prefers a dedicated contracts field over check output', () => {
		const result = {
			status: 'succeeded',
			contracts: reportJson,
			checks: [
				{
					name: 'contract.flow',
					output_tail: JSON.stringify({
						...reportJson,
						mode: 'flow',
						status: 'passed',
						complete: true,
					}),
				},
			],
		};
		const reports = extractContractReports(result);
		expect(reports).toHaveLength(1);
		expect(reports[0]?.mode).toBe('check');
	});

	it('accepts a contracts array and an object keyed by source', () => {
		const arrayResult = { contracts: [reportJson, { ...reportJson, mode: 'graphql' }] };
		expect(extractContractReports(arrayResult).map((report) => report.mode)).toEqual(['check', 'graphql']);
		const keyedResult = { contracts: { api: { report: reportJson } } };
		expect(extractContractReports(keyedResult)).toHaveLength(1);
	});

	it('falls back to parsing the coding.contracts/1 report in check output_tail', () => {
		const result = {
			status: 'failed',
			checks: [{ name: 'contract.check', output_tail: JSON.stringify(reportJson) }],
		};
		const reports = extractContractReports(result);
		expect(reports).toHaveLength(1);
		expect(reports[0]?.violations[0]?.message).toBe('GET /api/old is called but not declared');
		expect(reports[0]?.parse_errors[0]?.file).toBe('src/client.ts');
	});

	it('parses a report embedded in surrounding text or the result itself', () => {
		const wrapped = {
			checks: [{ name: 'contract.flow', output_tail: `noise\n${JSON.stringify(reportJson)}\n` }],
		};
		expect(extractContractReports(wrapped)).toHaveLength(1);
		expect(extractContractReports(reportJson)).toHaveLength(1);
	});

	it('returns nothing for an unreadable or absent report instead of inventing one', () => {
		expect(extractContractReports({ status: 'failed', checks: [{ output_tail: 'not json' }] })).toEqual([]);
		expect(extractContractReports({ status: 'succeeded', checks: [] })).toEqual([]);
		expect(extractContractReports(null)).toEqual([]);
	});
});

describe('contract job selection', () => {
	const jobs = [
		{
			id: 'older',
			kind: 'contract',
			workspace_id: 'ws-1',
			status: 'succeeded',
			result: { contracts: reportJson },
			timings: { queued_at: '2026-12-17T10:00:00Z', finished_at: '2026-12-17T10:01:00Z' },
		},
		{
			id: 'newer',
			kind: 'contract',
			workspace_id: 'ws-1',
			status: 'failed',
			error: { code: 'runner_failed', message: 'runner crashed' },
			timings: { queued_at: '2026-12-17T11:00:00Z', finished_at: '2026-12-17T11:01:00Z' },
		},
		{
			id: 'other-workspace',
			kind: 'contract',
			workspace_id: 'ws-2',
			status: 'succeeded',
			result: { contracts: reportJson },
		},
		{
			id: 'not-contract',
			kind: 'scan',
			workspace_id: 'ws-1',
			status: 'succeeded',
		},
	];

	it('keeps the latest contract jobs for one workspace, newest first', () => {
		const views = selectContractJobs(jobs, 'ws-1');
		expect(views.map((job) => job.id)).toEqual(['newer', 'older']);
		expect(views[0]?.error).toBe('runner crashed');
		expect(views[0]?.error_code).toBe('runner_failed');
		expect(views[0]?.reports).toEqual([]);
		expect(views[1]?.reports).toHaveLength(1);
		expect(views[1]?.reports[0]?.mode).toBe('check');
	});

	it('honours the result limit', () => {
		expect(selectContractJobs(jobs, 'ws-1', 1).map((job) => job.id)).toEqual(['newer']);
	});

	it('selects workspace-less contract jobs separately and counts them all', () => {
		const mixed = [
			...jobs,
			{
				id: 'upload-old',
				kind: 'contract',
				status: 'succeeded',
				timings: { finished_at: '2026-12-17T09:00:00Z' },
			},
			{
				id: 'upload-new',
				kind: 'contract',
				workspace_id: '',
				status: 'failed',
				timings: { finished_at: '2026-12-17T12:00:00Z' },
			},
			{ id: 'upload-non-contract', kind: 'scan', status: 'succeeded' },
		];
		expect(selectContractJobs(mixed, 'ws-1').map((job) => job.id)).toEqual(['newer', 'older']);
		expect(selectUnattachedContractJobs(mixed).map((job) => job.id)).toEqual(['upload-new', 'upload-old']);
		expect(selectUnattachedContractJobs(mixed, 1).map((job) => job.id)).toEqual(['upload-new']);
		expect(countUnattachedContractJobs(mixed)).toBe(2);
	});
});

describe('degraded-state derivations and tones', () => {
	it('treats degraded flags, missing coverage and reasons as not clean', () => {
		expect(securityReportDegraded({ status: 'success', scan_degraded: false, coverage_complete: true })).toBe(
			false,
		);
		expect(securityReportDegraded({ status: 'degraded', degraded_reasons: ['file cap reached'] })).toBe(true);
		expect(securityReportDegraded({ status: 'success', coverage_complete: false })).toBe(true);
		expect(securityDegradedReasons({ status: 'success', coverage_complete: false })).toEqual([
			'scan coverage is incomplete',
		]);
		expect(
			securityDegradedReasons({
				status: 'degraded',
				degraded_reasons: ['file cap reached'],
				result: { degraded_reasons: ['file cap reached', 'scanner missing'] },
			}),
		).toEqual(['file cap reached', 'scanner missing']);

		expect(dependencyReportDegraded({ status: 'complete', degraded: false })).toBe(false);
		expect(dependencyReportDegraded({ status: 'degraded', degraded: true })).toBe(true);
		expect(dependencyDegradedReasons({ degraded_reasons: ['inventory partial'] })).toEqual([
			'inventory partial',
		]);
	});

	it('maps status and severity values to chip tones', () => {
		expect(statusTone('passed')).toBe('ok');
		expect(statusTone('not_computed')).toBe('warn');
		expect(statusTone('degraded')).toBe('warn');
		expect(statusTone('failed')).toBe('err');
		expect(statusTone('queued')).toBe('accent');
		expect(severityTone('FAIL')).toBe('err');
		expect(severityTone('high')).toBe('err');
		expect(severityTone('medium')).toBe('warn');
		expect(severityTone('low')).toBe('work');
	});

	it('formats percents and file lines defensively', () => {
		expect(formatPercent(null)).toBe('—');
		expect(formatPercent(92.345)).toBe('92.3%');
		expect(fileLine('src/a.ts', 12)).toBe('src/a.ts:12');
		expect(fileLine('src/a.ts', null)).toBe('src/a.ts');
		expect(fileLine('', 1)).toBe('—');
	});
});
