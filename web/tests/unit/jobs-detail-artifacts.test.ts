import { existsSync, readFileSync } from 'node:fs';
import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it } from 'vitest';
import JobDetailPage from '../../src/routes/jobs/[id]/+page.svelte';
import type { Capabilities, Job } from '../../src/lib/api/types';

afterEach(cleanup);

const CAPS: Capabilities = {
	service: 'coding',
	profiles: [{ name: 'rust' }],
	job_kinds: [{ name: 'analyze' }, { name: 'contract' }],
	analyze_families: [{ name: 'duplication' }],
};

function detailData(job: Job, caps: Capabilities | null = CAPS) {
	return {
		job,
		events: [{ seq: 1, kind: 'queued', at: '2026-12-17T10:00:00Z', payload: { input: { kind: job.kind } } }],
		next: 1,
		eventsError: null,
		capabilities: caps,
	};
}

const SHA = 'a'.repeat(64);

const DUP_RESULT = {
	status: 'succeeded',
	summary: 'analysis completed',
	analysis: [
		{
			ecosystem: 'rust',
			families: [
				{
					family: 'duplication',
					status: 'ran',
					duration_ms: 42,
					duplication: {
						files: 12,
						loc: 1840,
						clusters: 4,
						duplicated_lines: 96,
						truncated: false,
						items: [],
						artifact: {
							format: 'coding.duplication/4',
							encoding: 'gzip+json',
							sha256: SHA,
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
	],
	checks: [{ name: 'analysis:duplication', status: 'passed', duration_ms: 42 }],
};

const CONTRACT_CHECK_REPORT = {
	schema: 'coding.contracts/1',
	mode: 'check',
	status: 'failed',
	complete: false,
	summary: {
		files_scanned: 42,
		files_skipped: 3,
		client_calls: 91,
		service_routes: 57,
		violations: 1,
		warnings: 1,
		parse_errors: 1,
		truncated: false,
	},
	violations: [
		{
			severity: 'FAIL',
			kind: 'route_path',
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
	warnings: [{ severity: 'WARN', kind: 'opaque_path', message: 'Dynamic path could not be resolved' }],
	parse_errors: [{ file: 'app/routes.py', line: 77, kind: 'python', message: 'unexpected token' }],
	routes: [
		{
			service: 'api',
			method: 'POST',
			path: '/api/dead',
			normalized: '/api/dead',
			classification: 'dead',
			consumers: [],
			supergraph_only: false,
		},
	],
	notes: ['discovered 57 routes'],
};

describe('job detail artifacts', () => {
	it('lists stored report artifacts from the result manifest with download links', () => {
		render(JobDetailPage, {
			data: detailData({
				id: 'job-9',
				kind: 'analyze',
				status: 'succeeded',
				timings: {
					queued_at: '2026-12-17T10:00:00Z',
					started_at: '2026-12-17T10:00:01Z',
					finished_at: '2026-12-17T10:00:03Z',
					duration_ms: 2000,
				},
				result: DUP_RESULT,
			}),
			form: null,
		});
		const item = screen.getByTestId('artifact-item');
		expect(item.textContent).toContain('duplication_report');
		expect(item.textContent).toContain('coding.duplication/4');
		expect(item.textContent).toContain('complete');
		expect(item.textContent).toContain('4 clusters · 9 locations');
		expect(item.textContent).toContain('480 bytes uncompressed');
		expect(item.textContent).toContain(SHA.slice(0, 16));
		const link = screen.getByTestId('artifact-download');
		expect(link.getAttribute('href')).toBe('/jobs/job-9/artifact?kind=duplication_report');
		expect(link.getAttribute('download')).toBe('job-9-duplication_report.json');
		expect(screen.queryByTestId('artifacts-empty')).toBeNull();
	});

	it('shows explicit empty and pending artifact states', () => {
		const empty = render(JobDetailPage, {
			data: detailData({
				id: 'job-1',
				kind: 'test',
				status: 'succeeded',
				timings: { queued_at: '2026-12-17T10:00:00Z', duration_ms: 2000 },
				result: { passed: 4, failed: 0 },
			}),
			form: null,
		});
		expect(screen.getByTestId('artifacts-empty').textContent).toContain(
			'declares no stored report artifacts',
		);
		empty.unmount();

		render(JobDetailPage, {
			data: detailData({
				id: 'job-2',
				kind: 'analyze',
				status: 'running',
				timings: { queued_at: '2026-12-17T10:00:00Z' },
			}),
			form: null,
		});
		expect(screen.getByTestId('artifacts-empty').textContent).toContain('No artifacts yet');
	});

	it('renders project, repository and action context when the job carries it', () => {
		const job = {
			id: 'job-ctx',
			kind: 'lint',
			status: 'succeeded',
			timings: { queued_at: '2026-12-17T10:00:00Z', duration_ms: 1000 },
			context: {
				project_id: 'p-1',
				project_name: 'Console',
				repo: 'nonagenticai/coding',
				action_id: 'job.lint',
				workspace_id: 'ws-1',
			},
		} as Job & { context: Record<string, unknown> };
		render(JobDetailPage, { data: detailData(job), form: null });
		const project = screen.getByTestId('job-context-project');
		expect(project.textContent).toContain('Console');
		expect(project.getAttribute('href')).toBe('/projects/p-1/actions');
		expect(screen.getByTestId('job-context-repo').textContent).toContain('nonagenticai/coding');
		expect(screen.getByTestId('job-context-action').textContent).toContain('job.lint');
		expect(document.body.textContent).toContain('ws-1');
	});
});

describe('job detail contract report', () => {
	it('renders a structured contract report from the typed contracts field', () => {
		render(JobDetailPage, {
			data: detailData({
				id: 'job-contract',
				kind: 'contract',
				status: 'failed',
				timings: { queued_at: '2026-12-17T10:00:00Z', duration_ms: 500 },
				result: {
					status: 'failed',
					summary: 'contract check: failed',
					contracts: CONTRACT_CHECK_REPORT,
					checks: [{ name: 'contract.check', status: 'failed', duration_ms: 100 }],
				},
			}),
			form: null,
		});
		expect(screen.getByTestId('contract-report-section')).toBeTruthy();
		const body = document.body.textContent ?? '';
		expect(body).toContain('API contract check');
		expect(body).toContain('coding.contracts/1');
		expect(body).toContain('Client calls GET /api/v1/items but no route exists');
		expect(body).toContain('route_path');
		expect(body).toContain('GET /api/v1/items');
		expect(body).toContain('web/src/lib/api.ts:12');
		expect(body).toContain('Closest route: GET /api/items');
		expect(body).toContain('Call /api/items');
		expect(body).toContain('unexpected token');
		expect(body).toContain('Dynamic path could not be resolved');
		expect(screen.getByTestId('contract-routes').textContent).toContain('/api/dead');
		expect(body).toContain('discovered 57 routes');
		// The generic JobResult (checks + raw JSON) is kept as fallback.
		expect(screen.getByTestId('job-result')).toBeTruthy();
		expect(screen.getByTestId('raw-json').textContent).toContain('coding.contracts/1');
	});

	it('renders the report from check output_tail JSON when no typed field is present', () => {
		render(JobDetailPage, {
			data: detailData({
				id: 'job-contract-2',
				kind: 'contract',
				status: 'failed',
				timings: { queued_at: '2026-12-17T10:00:00Z', duration_ms: 500 },
				result: {
					status: 'failed',
					summary: 'contract check: failed',
					checks: [
						{
							name: 'contract.check',
							status: 'failed',
							output_tail: JSON.stringify(CONTRACT_CHECK_REPORT),
						},
					],
				},
			}),
			form: null,
		});
		expect(screen.getByTestId('contract-report')).toBeTruthy();
		expect(document.body.textContent).toContain('Client calls GET /api/v1/items but no route exists');
	});
});

describe('artifact download route source contract', () => {
	const stripComments = (src: string) =>
		src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

	it('exists, requires a session and calls POST /api/jobs/artifacts server-side', () => {
		const path = 'src/routes/jobs/[id]/artifact/+server.ts';
		expect(existsSync(path)).toBe(true);
		const source = stripComments(readFileSync(path, 'utf8'));
		expect(source).toMatch(/requireSession/);
		expect(source).toMatch(/from '\$lib\/server\/session'/);
		expect(source).toContain('/api/jobs/artifacts');
		expect(source).toMatch(/method:\s*'POST'/);
		expect(source).toMatch(/content-disposition/i);
		expect(source).toMatch(/artifactFileName/);
		expect(source).toMatch(/KNOWN_ARTIFACT_KINDS/);
		expect(source).toMatch(/resolveSession/);
		expect(source).toMatch(/force:\s*true/);
		// Never forwards the session bearer to the browser response.
		expect(source).not.toMatch(/authorization.*headers\.set/);
	});

	it('keeps the jobs pages free of direct fetch() calls', () => {
		for (const path of [
			'src/routes/jobs/+page.svelte',
			'src/routes/jobs/[id]/+page.svelte',
			'src/lib/jobs/history-contract.svelte',
			'src/lib/jobs/history-contract.ts',
			'src/lib/jobs/history-model.ts',
			'src/lib/jobs/history-artifacts.ts',
		]) {
			expect(existsSync(path), path).toBe(true);
			expect(stripComments(readFileSync(path, 'utf8')), path).not.toMatch(/\bfetch\s*\(/);
		}
	});
});
