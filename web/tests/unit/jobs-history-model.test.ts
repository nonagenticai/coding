// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	extractJobContext,
	jobContextSummary,
	jobKindChoices,
	jobListRequestBody,
	jobStatusChoices,
	parseJobHistoryFilters,
	projectActionsHref,
} from '../../src/lib/jobs/history-model';
import { artifactDownloadHref, artifactFileName, jobArtifacts } from '../../src/lib/jobs/history-artifacts';
import {
	CONTRACT_SCHEMA,
	contractLocationText,
	contractModeLabel,
	contractStatusVariant,
	extractContractReports,
	normalizeContractReport,
} from '../../src/lib/jobs/history-contract';

describe('job history context', () => {
	it('reads nested context first and falls back to flat fields and workspace_id', () => {
		const nested = extractJobContext({
			id: 'j1',
			kind: 'test',
			workspace_id: 'ws-top',
			context: {
				project_id: 'p-1',
				project_name: 'Console',
				repo: 'nonagenticai/coding',
				action_id: 'job.test',
				action: 'Run tests',
				workspace_id: 'ws-nested',
			},
		});
		expect(nested).toEqual({
			projectId: 'p-1',
			projectName: 'Console',
			repo: 'nonagenticai/coding',
			actionId: 'job.test',
			action: 'Run tests',
			workspaceId: 'ws-nested',
		});

		const flat = extractJobContext({
			id: 'j2',
			projectId: 'p-2',
			repo: 'nonagenticai/other',
			actionId: 'analyze.duplication',
		});
		expect(flat).toEqual({
			projectId: 'p-2',
			projectName: null,
			repo: 'nonagenticai/other',
			actionId: 'analyze.duplication',
			action: null,
			workspaceId: null,
		});

		expect(extractJobContext({ id: 'j3', workspace_id: 'ws-9' })).toEqual({
			projectId: null,
			projectName: null,
			repo: null,
			actionId: null,
			action: null,
			workspaceId: 'ws-9',
		});
		expect(extractJobContext({ id: 'j4', kind: 'lint' })).toBeNull();
		expect(extractJobContext(null)).toBeNull();
		expect(extractJobContext({ metadata: { project_id: 'p-m', action_id: 'job.scan' } })).toMatchObject({
			projectId: 'p-m',
			actionId: 'job.scan',
		});
	});

	it('reads the real backend Job.context shape with optional omitted fields', () => {
		// JobContext serialises snake_case fields and omits absent ones (src/domain.rs).
		const withContext = extractJobContext({
			id: 'job-real-1',
			kind: 'test',
			status: 'succeeded',
			cancel_requested: false,
			workspace_id: 'ws-top',
			context: {
				project_id: 'p-1',
				project_name: 'Console',
				repo: 'nonagenticai/coding',
				action_id: 'job.test',
				workspace_id: 'ws-1',
			},
			timings: { queued_at: '2026-12-18T00:00:00Z' },
		});
		expect(withContext).toEqual({
			projectId: 'p-1',
			projectName: 'Console',
			repo: 'nonagenticai/coding',
			actionId: 'job.test',
			action: null,
			workspaceId: 'ws-1',
		});
		expect(jobContextSummary(withContext)).toBe(
			'project Console · repo nonagenticai/coding · action job.test · workspace ws-1',
		);
		// Context that omits workspace_id falls back to the existing top-level Job field.
		expect(
			extractJobContext({
				id: 'job-real-2',
				workspace_id: 'ws-top',
				context: { project_id: 'p-1', action_id: 'job.lint' },
			}),
		).toEqual({
			projectId: 'p-1',
			projectName: null,
			repo: null,
			actionId: 'job.lint',
			action: null,
			workspaceId: 'ws-top',
		});
		// An empty context object is not context.
		expect(extractJobContext({ id: 'job-real-3', context: {} })).toBeNull();
	});

	it('parses project_id/action_id history filters into the list request body', () => {
		const filters = parseJobHistoryFilters(
			new URLSearchParams('kind=contract&status=failed&project_id=p-1&action_id=contract.scan'),
		);
		expect(filters).toEqual({
			kind: 'contract',
			status: 'failed',
			project_id: 'p-1',
			action_id: 'contract.scan',
		});
		expect(jobListRequestBody(filters, 'cursor-1', 50)).toEqual({
			limit: 50,
			after: 'cursor-1',
			kind: 'contract',
			status: 'failed',
			project_id: 'p-1',
			action_id: 'contract.scan',
		});
		const empty = parseJobHistoryFilters(new URLSearchParams(''));
		expect(empty).toEqual({ kind: '', status: '', project_id: '', action_id: '' });
		expect(jobListRequestBody(empty, '')).toEqual({ limit: 50 });
	});

	it('summarises context for table rows and links to project Actions', () => {
		const summary = jobContextSummary(
			extractJobContext({
				context: {
					project_id: 'p-1',
					project_name: 'Console',
					repo: 'nonagenticai/coding',
					action_id: 'job.test',
					workspace_id: 'ws-1',
				},
			}),
		);
		expect(summary).toBe('project Console · repo nonagenticai/coding · action job.test · workspace ws-1');
		expect(jobContextSummary(null)).toBe('');
		expect(projectActionsHref('p 1/x')).toBe('/projects/p%201%2Fx/actions');
	});

	it('builds kind and status filter choices from capabilities, jobs and the current value', () => {
		const jobs = [
			{ kind: 'lint', status: 'running' },
			{ kind: 'test', status: 'custom_state' },
			{ kind: 'lint', status: 'failed' },
		];
		expect(jobKindChoices(['test', 'build'], jobs, 'analyze')).toEqual(['test', 'build', 'lint', 'analyze']);
		const statuses = jobStatusChoices(jobs, 'obsolete');
		expect(statuses).toContain('queued');
		expect(statuses).toContain('timed_out');
		expect(statuses).toContain('custom_state');
		expect(statuses).toContain('obsolete');
		expect(new Set(statuses).size).toBe(statuses.length);
	});
});

describe('job artifacts', () => {
	const sha = 'a'.repeat(64);
	const result = {
		status: 'succeeded',
		analysis: [
			{
				ecosystem: 'rust',
				families: [
					{ family: 'structure', status: 'ran' },
					{
						family: 'duplication',
						status: 'ran',
						duplication: {
							files: 12,
							clusters: 4,
							items: [],
							artifact: {
								format: 'coding.duplication/4',
								encoding: 'gzip+json',
								sha256: sha,
								compressed_bytes: 120,
								uncompressed_bytes: 480,
								clusters: 4,
								locations: 9,
								complete: true,
							},
						},
					},
				],
			},
			{
				source: 'api',
				ecosystem: 'python',
				families: [
					{
						family: 'duplication',
						status: 'ran',
						duplication: {
							artifact: {
								format: 'coding.duplication/4',
								encoding: 'gzip+json',
								sha256: 'b'.repeat(64),
								compressed_bytes: 60,
								uncompressed_bytes: 240,
								clusters: 1,
								locations: 2,
								complete: false,
							},
						},
					},
				],
			},
		],
	};

	it('extracts artifact descriptors from duplication result manifests, deduplicated', () => {
		const artifacts = jobArtifacts(result);
		expect(artifacts).toHaveLength(2);
		expect(artifacts[0]).toMatchObject({
			key: 'duplication_report\u0000',
			kind: 'duplication_report',
			source: null,
			name: 'duplication_report',
			format: 'coding.duplication/4',
			encoding: 'gzip+json',
			sha256: sha,
			compressedBytes: 120,
			uncompressedBytes: 480,
			complete: true,
			detail: '4 clusters · 9 locations',
		});
		expect(artifacts[1]).toMatchObject({
			key: 'duplication_report\u0000api',
			source: 'api',
			name: 'duplication_report · api',
			compressedBytes: 60,
			uncompressedBytes: 240,
			complete: false,
			detail: '1 cluster · 2 locations',
		});
		// Duplicate analysis entries collapse to one descriptor per kind+source.
		const duplicated = jobArtifacts({
			analysis: [...result.analysis, ...result.analysis],
		});
		expect(duplicated).toHaveLength(2);
	});

	it('returns no artifacts for results without a manifest', () => {
		expect(jobArtifacts(null)).toEqual([]);
		expect(jobArtifacts({ status: 'succeeded', checks: [] })).toEqual([]);
		expect(
			jobArtifacts({
				analysis: [{ families: [{ family: 'duplication', duplication: { items: [] } }] }],
			}),
		).toEqual([]);
		// Missing optional manifest fields still yield a usable descriptor.
		const [minimal] = jobArtifacts({
			analysis: [{ families: [{ family: 'duplication', duplication: { artifact: {} } }] }],
		});
		expect(minimal).toMatchObject({
			kind: 'duplication_report',
			format: null,
			sha256: null,
			compressedBytes: null,
			uncompressedBytes: null,
			complete: null,
		});
	});

	it('builds safe download hrefs and filenames', () => {
		expect(
			artifactDownloadHref('job-1', {
				kind: 'duplication_report',
				source: 'api service',
			}),
		).toBe('/jobs/job-1/artifact?kind=duplication_report&source=api+service');
		expect(artifactDownloadHref('job-1', { kind: 'duplication_report', source: null })).toBe(
			'/jobs/job-1/artifact?kind=duplication_report',
		);
		expect(
			artifactFileName('job-1', {
				kind: 'duplication_report',
				source: 'api/service',
			}),
		).toBe('job-1-duplication_report-api_service.json');
		expect(artifactFileName('job-1', { kind: 'duplication_report', source: null })).toBe(
			'job-1-duplication_report.json',
		);
	});
});

function sampleReport(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		schema: CONTRACT_SCHEMA,
		mode: 'check',
		status: 'failed',
		complete: false,
		summary: {
			files_scanned: 42,
			files_skipped: 3,
			client_files: 8,
			client_calls: 91,
			route_files: 6,
			service_routes: 57,
			schema_models: 11,
			opaque_calls: 2,
			violations: 1,
			warnings: 1,
			parse_errors: 1,
			truncated: false,
		},
		violations: [
			{
				severity: 'FAIL',
				kind: 'route_path',
				root_cause: 'path_drift',
				message: 'Client calls GET /api/v1/items but no route exists',
				method: 'GET',
				normalized_path: '/api/v1/items',
				client: { file: 'web/src/lib/api.ts', line: 12, symbol: 'listItems' },
				server: { file: 'app/routes.py', line: 40, route: 'GET /api/items' },
				closest_route: 'GET /api/items',
				suggestion: 'Call /api/items',
				evidence: 'fetch("/api/v1/items")',
			},
		],
		warnings: [
			{
				severity: 'WARN',
				kind: 'opaque_path',
				message: 'Dynamic path could not be resolved',
				client: { file: 'web/src/lib/api.ts', line: 30 },
			},
		],
		parse_errors: [{ file: 'app/routes.py', line: 77, kind: 'python', message: 'unexpected token' }],
		notes: ['discovered 57 routes'],
		routes: [
			{
				service: 'api',
				method: 'GET',
				path: '/api/items',
				normalized: '/api/items/{id}',
				name: 'items.list',
				tags: ['items'],
				consumers: [{ axis: 'frontend', caller: 'listItems', file: 'web/src/lib/api.ts', line: 12 }],
				consumer_axes: ['frontend'],
				attributing_axes: ['frontend'],
				supergraph_only: false,
				classification: 'consumed',
			},
			{
				service: 'api',
				method: 'POST',
				path: '/api/dead',
				normalized: '/api/dead',
				name: 'dead.create',
				consumers: [],
				supergraph_only: true,
				allowlist_reason: 'reserved for v2',
				classification: 'dead',
			},
		],
		orphans: [
			{
				axis: 'frontend',
				target_service: 'api',
				method: 'DELETE',
				path: '/api/ghost',
				normalized: '/api/ghost',
				caller: 'removeGhost',
				file: 'web/src/lib/ghost.ts',
				line: 9,
			},
		],
		flows: [{ name: 'order flow', producer: 'checkout', consumer: 'billing', edges: 4, findings: 1 }],
		allowlist: { file: 'contracts/allow.json', entries: 2, issues: ['missing reason'], valid: false },
		ratchet: {
			file: 'contracts/ratchet.json',
			present: true,
			baseline_total_dead: 2,
			current_total_dead: 3,
			total_delta: 1,
			improved: false,
			passed: false,
			failures: ['dead routes rose by 1'],
			per_service: [{ service: 'api', baseline: 2, current: 3, delta: 1 }],
		},
		...overrides,
	};
}

describe('contract report extraction', () => {
	it('prefers the dedicated typed result field, as object, array or wrapper', () => {
		const report = sampleReport();
		const direct = extractContractReports({ status: 'failed', contracts: report });
		expect(direct).toHaveLength(1);
		expect(direct[0]).toMatchObject({
			source: null,
			schema: CONTRACT_SCHEMA,
			mode: 'check',
			status: 'failed',
			complete: false,
		});
		expect(direct[0]!.violations[0]).toMatchObject({
			severity: 'FAIL',
			kind: 'route_path',
			rootCause: 'path_drift',
			method: 'GET',
			normalizedPath: '/api/v1/items',
			closestRoute: 'GET /api/items',
			suggestion: 'Call /api/items',
			evidence: 'fetch("/api/v1/items")',
		});
		expect(direct[0]!.summary).toMatchObject({
			filesScanned: 42,
			clientCalls: 91,
			violations: 1,
			warnings: 1,
			parseErrors: 1,
			truncated: false,
		});
		expect(direct[0]!.routes).toHaveLength(2);
		expect(direct[0]!.routes[0]).toMatchObject({ consumerCount: 1, classification: 'consumed' });
		expect(direct[0]!.routes[1]).toMatchObject({
			supergraphOnly: true,
			allowlistReason: 'reserved for v2',
		});
		expect(direct[0]!.orphans[0]).toMatchObject({ method: 'DELETE', caller: 'removeGhost' });
		expect(direct[0]!.flows[0]).toMatchObject({ name: 'order flow', edges: 4 });
		expect(direct[0]!.allowlist).toMatchObject({ entries: 2, valid: false });
		expect(direct[0]!.ratchet).toMatchObject({
			present: true,
			baselineTotalDead: 2,
			currentTotalDead: 3,
			totalDelta: 1,
			passed: false,
		});
		expect(direct[0]!.ratchet?.perService[0]).toMatchObject({ service: 'api', delta: 1 });

		const fromArray = extractContractReports({
			contracts: [
				{ source: 'api', report: report },
				{ source: 'web', report: sampleReport({ mode: 'flow' }) },
			],
		});
		expect(fromArray.map((entry) => `${entry.source}:${entry.mode}`)).toEqual(['api:check', 'web:flow']);

		const jsonString = extractContractReports({ contract: JSON.stringify(report) });
		expect(jsonString).toHaveLength(1);
		expect(jsonString[0]!.status).toBe('failed');

		// A typed field wins over the check output_tail transport (no duplicate reports).
		const withBoth = extractContractReports({
			contracts: report,
			checks: [
				{
					name: 'contract.check',
					status: 'failed',
					output_tail: JSON.stringify(report),
				},
			],
		});
		expect(withBoth).toHaveLength(1);
	});

	it('falls back to contract check output_tail JSON (current runner transport)', () => {
		const report = sampleReport({ mode: 'dead_surface' });
		const reports = extractContractReports({
			status: 'failed',
			summary: 'contract dead_surface: failed',
			checks: [
				{
					name: 'contract.dead_surface',
					source: 'api',
					status: 'failed',
					output_tail: JSON.stringify(report),
				},
				{
					name: 'scan:secret',
					status: 'passed',
					output_tail: JSON.stringify({ schema: 'something/else', ok: true }),
				},
			],
		});
		expect(reports).toHaveLength(1);
		expect(reports[0]).toMatchObject({ source: 'api', mode: 'dead_surface', status: 'failed' });
	});

	it('returns no reports for unrelated or malformed results', () => {
		expect(extractContractReports(null)).toEqual([]);
		expect(extractContractReports({ status: 'succeeded', checks: [] })).toEqual([]);
		expect(extractContractReports({ contracts: 'not json' })).toEqual([]);
		expect(
			extractContractReports({
				checks: [{ name: 'contract.check', output_tail: '{"not":"a report"}' }],
			}),
		).toEqual([]);
		expect(normalizeContractReport({ mode: 'check', summary: {} })).toBeNull();
	});

	it('formats status variants, mode labels and locations', () => {
		expect(contractStatusVariant('passed')).toBe('ok');
		expect(contractStatusVariant('failed')).toBe('err');
		expect(contractStatusVariant('incomplete')).toBe('warn');
		expect(contractStatusVariant('weird')).toBe('muted');
		expect(contractModeLabel('check')).toBe('API contract check');
		expect(contractModeLabel('dead_surface')).toBe('Dead surface scan');
		expect(contractModeLabel('flow')).toBe('Data-flow contract check');
		expect(contractModeLabel('graphql')).toBe('GraphQL contract check');
		expect(contractModeLabel('other')).toBe('other');
		expect(contractLocationText({ file: 'a.ts', line: 4, symbol: 'f', route: null, model: null })).toBe(
			'a.ts:4 (f)',
		);
		expect(contractLocationText(null)).toBe('');
	});
});
