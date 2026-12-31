import { readFileSync } from 'node:fs';
import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { pageUpstream, requireSession } = vi.hoisted(() => ({
	pageUpstream: vi.fn(),
	requireSession: vi.fn(),
}));

vi.mock('$lib/server/proxy', () => ({
	pageUpstream: (...args: unknown[]) => pageUpstream(...args),
}));
vi.mock('$lib/server/session', () => ({
	requireSession: (...args: unknown[]) => requireSession(...args),
}));
vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
	invalidateAll: vi.fn(async () => {}),
}));

import InsightsPage from '../../src/routes/projects/[id]/insights/+page.svelte';
import { actions } from '../../src/routes/projects/[id]/insights/+page.server';
import { loadCleanCodeInsights } from '../../src/lib/insights/loader.server';
import {
	CLEAN_CODE_ASPECTS,
	CLEAN_CODE_SCHEMA,
	cleanCodeContractErrors,
	parseCleanCodeSummary,
} from '../../src/lib/insights/clean-code';
import type { SnippetCheckActionData } from '../../src/lib/insights/snippet-check';
import type { ProjectMeta } from '../../src/lib/api/types';

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});
beforeEach(() => {
	pageUpstream.mockReset();
	requireSession.mockReset();
	requireSession.mockImplementation(async () => ({ user: { sub: 'u1' } }));
});

const read = (path: string) => readFileSync(path, 'utf8');

const project: ProjectMeta = {
	id: 'p-1',
	name: 'Clean Code Project',
	created_at: '2026-12-24T10:00:00Z',
	updated_at: '2026-12-24T10:00:00Z',
	repos: [
		{
			workspace_id: 'ws-1',
			name: 'api',
			position: 0,
			revision: 3,
			files: 12,
			bytes: 4096,
			base_kind: 'upload',
		},
	],
};

const SNIPPET_PATH = 'app/domain/service.py';
const SNIPPET_CODE =
	'from .booking import reserve_booking\n\ndef handle(client_id, slot_id):\n    return reserve_bookingg(client_id, slot_id)\n';

/**
 * Real-shaped `coding.clean_code/1` document as the Rust worker writes it into `result.clean_code`
 * (`src/runner/clean_code.rs`): five aspects in fixed order, true severity totals, bounded inline
 * findings with `file_line`, gate and check statuses, and complete-list artifact pointers.
 */
function makeCanonicalSummary(): Record<string, unknown> {
	return {
		contract: CLEAN_CODE_SCHEMA,
		complete: false,
		aspects: [
			{
				aspect: 'duplication',
				status: 'complete',
				findings_total: 2,
				findings_truncated: false,
				severity_counts: { warning: 2 },
				metrics: {
					files: 12,
					loc: 900,
					clusters: 2,
					clusters_retained: 2,
					items_returned: 2,
					items_omitted: 0,
					duplicated_lines: 40,
					ratio_bp: 444,
					removable_lines: 20,
					removable_ratio_bp: 222,
					exact_normalized_duplicated_lines: 40,
					exact_normalized_ratio_bp: 444,
					files_with_duplicates: 2,
					loc_parsed: 900,
				},
				gate: {
					verdict: 'pass',
					enforced: false,
					metrics: [
						{
							id: 'exact-normalized-duplicated-lines/v1',
							verdict: 'pass',
							value_bp: 444,
							threshold_bp: 1000,
							advisory: false,
						},
					],
				},
				checks: [
					{ name: 'coverage', status: 'computed' },
					{ name: 'discovery', status: 'computed' },
					{ name: 'delivery', status: 'computed' },
					{ name: 'gate', status: 'computed' },
				],
				findings: [
					{
						rule: 'duplication_exact',
						severity: 'warning',
						message: 'exact duplicated cluster across 2 locations',
						path: 'src/dup_a.rs',
						start_line: 10,
						end_line: 21,
						file_line: 'src/dup_a.rs:10',
						hint: 'Review and consolidate the exact duplicate cluster.',
					},
					{
						rule: 'duplication_normalized',
						severity: 'warning',
						message: 'normalized duplicated cluster across 2 locations',
						path: 'src/dup_c.rs',
						start_line: 40,
						end_line: 48,
						file_line: 'src/dup_c.rs:40',
						hint: 'Review and consolidate the normalized duplicate cluster.',
					},
				],
				artifacts: [
					{
						kind: 'duplication_report',
						format: 'coding.duplication/6',
						encoding: 'gzip+json',
						sha256: 'a'.repeat(64),
						compressed_bytes: 120,
						uncompressed_bytes: 480,
						complete: true,
						clusters: 2,
						locations: 4,
					},
				],
			},
			{
				aspect: 'design',
				status: 'complete',
				findings_total: 1,
				findings_truncated: false,
				severity_counts: { warning: 1 },
				metrics: {
					functions_analyzed: 42,
					functions_over_length: 1,
					functions_over_parameters: 0,
					functions_over_nesting: 0,
					boolean_flag_parameters: 2,
					wildcard_imports: 0,
					typing_hygiene_issues: 3,
					missing_annotations: 0,
					suppressions_total: 4,
					cycles: 0,
					dead_code_candidates: 5,
					architecture_violations: 0,
					high_fan_out_modules: 0,
					graph_nodes: 50,
					graph_edges: 80,
					graph_truncated: false,
					files_analyzed: 12,
				},
				checks: [
					{ name: 'structure_rules', status: 'computed' },
					{ name: 'suppressions', status: 'computed' },
					{ name: 'new_suppressions', status: 'not_computed', reason: 'changed_lines not supplied' },
				],
				findings: [
					{
						rule: 'long_function',
						severity: 'warning',
						message: 'function render_report is 120 lines (limit 80)',
						path: 'src/report.rs',
						start_line: 30,
						end_line: 149,
						file_line: 'src/report.rs:30',
						hint: 'split the function into smaller units',
					},
				],
			},
			{
				aspect: 'documentation',
				status: 'degraded',
				reason: 'documentation coverage incomplete: 2 files skipped',
				findings_total: 1,
				findings_truncated: false,
				severity_counts: { warning: 1 },
				metrics: {
					documented_symbols: 18,
					total_symbols: 25,
					doc_coverage_bp: 7200,
					doc_coverage_percent: 72,
					files_analyzed: 10,
				},
				checks: [
					{ name: 'doc_coverage', status: 'computed' },
					{ name: 'stale_references', status: 'unverified', reason: 'cap reached' },
					{ name: 'broken_links', status: 'computed' },
				],
				findings: [
					{
						rule: 'missing_doc',
						severity: 'warning',
						message: 'public function parse_frame has no documentation SENTINEL-DOC-7F3A',
						path: 'src/doc_sentinel.rs',
						start_line: 8,
						end_line: 8,
						file_line: 'src/doc_sentinel.rs:8',
						hint: 'add a doc comment to the public symbol',
					},
				],
			},
			{
				aspect: 'data_architecture',
				status: 'complete',
				findings_total: 1,
				findings_truncated: false,
				severity_counts: { error: 1 },
				metrics: {
					migrations: 27,
					tables: 14,
					models: 14,
					foreign_keys: 9,
					migrations_replayed: 27,
					immutability_compared: 0,
					files_analyzed: 30,
				},
				checks: [
					{ name: 'missing_primary_key', status: 'computed' },
					{ name: 'destructive_migration', status: 'computed' },
					{ name: 'schema_drift', status: 'not_computed', reason: 'migration replay unavailable' },
				],
				findings: [
					{
						rule: 'fk_without_index',
						severity: 'error',
						message: 'foreign key bookings.client_id has no supporting index',
						path: 'migrations/0025_bookings.sql',
						start_line: 14,
						end_line: 14,
						file_line: 'migrations/0025_bookings.sql:14',
						hint: 'create an index on the referencing column',
					},
				],
			},
			{
				aspect: 'tests',
				status: 'degraded',
				reason: 'coverage_lines not supplied',
				findings_total: 1,
				findings_truncated: false,
				severity_counts: { low: 1 },
				metrics: {
					coverage_lines_bp: 8250,
					coverage_functions_bp: 7800,
					coverage_branches_bp: 6100,
					files_analyzed: 12,
					tests_found: 40,
					skipped_tests: 2,
					assertion_free_tests: 1,
					empty_tests: 3,
					tautological_tests: 4,
					self_referential_tests: 5,
					unawaited_tests: 6,
					silent_return_tests: 7,
					flaky_tests: 0,
					patch_covered_lines: 10,
					patch_total_lines: 12,
				},
				gate: {
					verdict: 'indeterminate',
					enforced: false,
					reason: 'coverage_lines not supplied',
					metrics: [
						{ id: 'lines', verdict: 'indeterminate', threshold_bp: 8000, advisory: true },
						{ id: 'branches', verdict: 'indeterminate', threshold_bp: 7000, advisory: true },
					],
				},
				checks: [
					{ name: 'coverage_threshold', status: 'computed' },
					{ name: 'patch_coverage', status: 'not_computed', reason: 'changed_lines not supplied' },
					{ name: 'flaky_tests', status: 'not_computed', reason: 'flaky_tests not supplied' },
				],
				findings: [
					{
						rule: 'skipped_test',
						severity: 'low',
						message: 'test skip_me is skipped',
						path: 'tests/skip_test.rs',
						start_line: 5,
						end_line: 7,
						file_line: 'tests/skip_test.rs:5',
						hint: 'enable the test or delete it',
					},
				],
			},
		],
	};
}

function snippetResponse(): Record<string, unknown> {
	return {
		schema: 'coding.snippet_check/1',
		parsed: true,
		valid: true,
		status: 'valid',
		language: 'python',
		file: SNIPPET_PATH,
		start_line: 1,
		end_line: 4,
		bytes_checked: SNIPPET_CODE.length,
		issues: [
			{
				kind: 'error',
				node_kind: 'unresolved_reference',
				line: 4,
				column: 12,
				end_line: 4,
				end_column: 31,
				message: "unresolved reference 'reserve_bookingg'",
				rule: 'unresolved_reference',
				severity: 'warning',
				path: SNIPPET_PATH,
				name: 'reserve_bookingg',
				reference_kind: 'call',
				suggestion: 'reserve_booking',
				suggestions: ['reserve_booking'],
			},
		],
		issues_truncated: false,
		truncated: false,
		verdict: 'issues',
		checks: [
			{ id: 'syntax', status: 'computed' },
			{ id: 'import_binding', status: 'computed' },
			{ id: 'references', status: 'computed' },
		],
		execution: {
			status: 'not_computed',
			reason: 'snippet validation never executes code',
			executed: false,
		},
		digest: 'sha256:snippet-digest',
	};
}

function formRequest(fields: Record<string, string>): Request {
	const form = new FormData();
	for (const [key, value] of Object.entries(fields)) form.set(key, value);
	return { formData: async () => form } as unknown as Request;
}

function jsonResponse(data: unknown) {
	return { ok: true, status: 200, data };
}

function analyzeJob(
	id: string,
	finishedAt: string,
	result: Record<string, unknown> | null,
): Record<string, unknown> {
	return {
		id,
		kind: 'analyze',
		status: 'succeeded',
		workspace_id: 'ws-1',
		timings: {
			queued_at: '2026-12-24T10:00:00Z',
			started_at: '2026-12-24T10:00:01Z',
			finished_at: finishedAt,
		},
		result,
	};
}

function structureOnlyResult(): Record<string, unknown> {
	return {
		schema: 'coding.analysis/1',
		ecosystem: 'rust',
		checks: [{ name: 'analysis:structure', status: 'passed' }],
		analysis: [
			{
				ecosystem: 'rust',
				families: [
					{
						family: 'structure',
						status: 'ran',
						duration_ms: 3,
						structure: { files: 3, symbols: 4, loc: 10, truncated: false },
					},
				],
			},
		],
	};
}

describe('clean-code canonical contract', () => {
	it('parses and validates the canonical summary from the job result', () => {
		const document = makeCanonicalSummary();
		expect(cleanCodeContractErrors(document)).toEqual([]);
		const summary = parseCleanCodeSummary(document);
		expect(summary).not.toBeNull();
		expect(summary?.contract).toBe(CLEAN_CODE_SCHEMA);
		expect(summary?.complete).toBe(false);
		expect(summary?.aspects.map((aspect) => aspect.aspect)).toEqual([...CLEAN_CODE_ASPECTS]);
		expect(summary?.aspects.map((aspect) => aspect.status)).toEqual([
			'complete',
			'complete',
			'degraded',
			'complete',
			'degraded',
		]);
		expect(summary?.aspects_present).toEqual([...CLEAN_CODE_ASPECTS]);

		const byAspect = new Map(summary?.aspects.map((aspect) => [aspect.aspect, aspect]));
		const duplication = byAspect.get('duplication');
		expect(duplication?.counts.warning).toBe(2);
		expect(duplication?.counts.total).toBe(2);
		expect(duplication?.metrics.clusters).toBe(2);
		expect(duplication?.gate?.verdict).toBe('pass');
		expect(duplication?.checks.map((check) => check.name)).toContain('coverage');
		expect(duplication?.artifacts).toHaveLength(1);
		expect(duplication?.artifact?.kind).toBe('duplication_report');
		expect(duplication?.findings[0]?.file_line).toBe('src/dup_a.rs:10');

		expect(byAspect.get('design')?.findings[0]?.rule).toBe('long_function');
		const documentation = byAspect.get('documentation');
		expect(documentation?.status).toBe('degraded');
		expect(documentation?.reason).toContain('documentation coverage incomplete');
		expect(documentation?.findings[0]?.message).toContain('SENTINEL-DOC-7F3A');
		expect(documentation?.checks.find((check) => check.name === 'stale_references')?.status).toBe(
			'unverified',
		);

		const tests = byAspect.get('tests');
		expect(tests?.gate?.verdict).toBe('indeterminate');
		expect(tests?.gate?.metrics[0]?.id).toBe('lines');
		expect(tests?.counts.low).toBe(1);
		expect(tests?.metrics.coverage_lines_bp).toBe(8250);
		expect(byAspect.get('data_architecture')?.counts.error).toBe(1);
		expect(byAspect.get('data_architecture')?.findings[0]?.file_line).toBe('migrations/0025_bookings.sql:14');
	});

	it('rejects a document that violates the shared contract and never re-derives a summary', () => {
		expect(parseCleanCodeSummary(structureOnlyResult())).toBeNull();
		const missing = makeCanonicalSummary();
		delete missing.contract;
		expect(cleanCodeContractErrors(missing).join(' ')).toContain('contract');
		expect(parseCleanCodeSummary(missing)).toBeNull();

		const extra = makeCanonicalSummary();
		extra.unexpected = true;
		expect(cleanCodeContractErrors(extra).join(' ')).toContain('unexpected');
		expect(parseCleanCodeSummary(extra)).toBeNull();

		const wrongCount = makeCanonicalSummary();
		const aspects = wrongCount.aspects as Record<string, unknown>[];
		const first = aspects[0] as Record<string, unknown>;
		first.findings_total = 'two';
		expect(cleanCodeContractErrors(wrongCount).join(' ')).toContain('findings_total');
		expect(parseCleanCodeSummary(wrongCount)).toBeNull();
	});
});

describe('clean-code console rendering', () => {
	// @verify=CC-U8-02
	it('clean_code_summary_renders_from_job_result', async () => {
		const job = analyzeJob('job-cc-1', '2026-12-24T10:00:30Z', {
			clean_code: makeCanonicalSummary(),
		});
		pageUpstream.mockImplementation(async (_cookies: unknown, _url: URL, path: string) => {
			if (path === '/api/jobs/list') return jsonResponse({ jobs: [job] });
			if (path === `/api/jobs/${job.id}`) return jsonResponse(job);
			return jsonResponse({});
		});

		const cleanCode = await loadCleanCodeInsights(
			{} as never,
			new URL('https://coding.nonagentic.ai'),
			[{ name: 'api', workspace_id: 'ws-1' }],
			4,
		);
		expect(pageUpstream).toHaveBeenCalledWith(
			expect.anything(),
			expect.anything(),
			'/api/jobs/list',
			expect.objectContaining({ json: { kind: 'analyze', limit: 200 } }),
		);
		expect(cleanCode.rows).toHaveLength(1);
		expect(cleanCode.rows[0]?.job?.id).toBe('job-cc-1');
		expect(cleanCode.rows[0]?.summary?.contract).toBe(CLEAN_CODE_SCHEMA);

		render(InsightsPage, {
			data: {
				project,
				stats: null,
				statsError: 'Statistics unavailable in test (sections still render)',
				architecture: null,
				architectureError: null,
				insights: { rows: [] },
				cleanCode,
			},
			form: null,
		});

		const section = screen.getByTestId('insights-clean-code');
		expect(section).toBeTruthy();
		const body = (document.body.textContent ?? '').replace(/\s+/g, ' ');

		for (const [aspect, label] of [
			['duplication', 'Duplication'],
			['design', 'Design'],
			['documentation', 'Documentation'],
			['data_architecture', 'Data architecture'],
			['tests', 'Tests'],
		] as const) {
			const node = screen.getByTestId(`clean-code-aspect-${aspect}`);
			expect(node.textContent).toContain(label);
			expect(node.querySelector('[data-testid="clean-code-counts"]')?.textContent).toContain('findings ·');
			expect(node.querySelector('[data-testid="clean-code-metrics"]')?.textContent).not.toBe('');
		}

		const duplication = screen.getByTestId('clean-code-aspect-duplication');
		expect(duplication.textContent).toContain('warning · 2');
		expect(duplication.textContent).toContain('clusters · 2');
		expect(duplication.textContent).toContain('gate · pass');
		expect(duplication.textContent).toContain('src/dup_a.rs:10');
		expect(duplication.textContent).toContain('duplication_report');

		const design = screen.getByTestId('clean-code-aspect-design');
		expect(design.textContent).toContain('functions · 42');
		expect(design.textContent).toContain('src/report.rs:30');
		expect(design.textContent).toContain('long_function');

		const documentation = screen.getByTestId('clean-code-aspect-documentation');
		expect(documentation.getAttribute('data-status')).toBe('degraded');
		expect(documentation.querySelector('[data-testid="clean-code-degraded"]')?.textContent).toContain(
			'degraded',
		);
		expect(documentation.textContent).toContain('documentation coverage incomplete: 2 files skipped');
		expect(documentation.textContent).toContain('src/doc_sentinel.rs:8');
		expect(documentation.textContent).toContain('SENTINEL-DOC-7F3A');
		expect(documentation.textContent).toContain('stale_references');
		expect(documentation.textContent).toContain('unverified');

		const tests = screen.getByTestId('clean-code-aspect-tests');
		expect(tests.textContent).toContain('line coverage · 82.5%');
		for (const label of [
			'tests found · 40',
			'assertion-free tests · 1',
			'empty tests · 3',
			'always-true tests · 4',
			'tests of their own source · 5',
			'un-awaited assertions · 6',
			'silent returns · 7',
		]) {
			expect(tests.textContent).toContain(label);
		}
		expect(tests.textContent).toContain('gate · indeterminate');
		expect(tests.textContent).toContain('low · 1');
		expect(tests.getAttribute('data-status')).toBe('degraded');

		const dataArchitecture = screen.getByTestId('clean-code-aspect-data_architecture');
		expect(dataArchitecture.textContent).toContain('error · 1');
		expect(dataArchitecture.textContent).toContain('migrations/0025_bookings.sql:14');
		expect(dataArchitecture.textContent).toContain('schema_drift');

		expect(body).toContain('summary incomplete');
		expect(body).not.toContain('fixture');
		const sectionSource = read('src/lib/insights/clean-code-section.svelte');
		expect(sectionSource).not.toContain('catalog-fixture');
		expect(sectionSource).not.toContain('SENTINEL-DOC-7F3A');
		expect(sectionSource).not.toContain('src/doc_sentinel.rs');
	});

	// @verify=CC-U22-03
	it('console_renders_canonical_summary', async () => {
		// The newest analyze job is a structure-only run; an earlier one carries the summary.
		const structure = analyzeJob('job-structure-2', '2026-12-24T10:05:00Z', structureOnlyResult());
		const clean = analyzeJob('job-cc-1', '2026-12-24T10:00:30Z', {
			clean_code: makeCanonicalSummary(),
		});
		pageUpstream.mockImplementation(async (_cookies: unknown, _url: URL, path: string) => {
			if (path === '/api/jobs/list') return jsonResponse({ jobs: [clean, structure] });
			if (path === '/api/jobs/job-structure-2') return jsonResponse(structure);
			if (path === '/api/jobs/job-cc-1') return jsonResponse(clean);
			if (path === '/api/validation/snippet') return jsonResponse(snippetResponse());
			return jsonResponse({});
		});

		const cleanCode = await loadCleanCodeInsights(
			{} as never,
			new URL('https://coding.nonagentic.ai'),
			[{ name: 'api', workspace_id: 'ws-1' }],
			4,
		);
		expect(cleanCode.rows).toHaveLength(1);
		expect(cleanCode.rows[0]?.job?.id).toBe('job-cc-1');
		expect(cleanCode.rows[0]?.summary?.contract).toBe(CLEAN_CODE_SCHEMA);
		const detailPaths = pageUpstream.mock.calls
			.map((call) => String(call[2]))
			.filter((path) => path.startsWith('/api/jobs/') && path !== '/api/jobs/list');
		expect(detailPaths).toEqual(['/api/jobs/job-structure-2', '/api/jobs/job-cc-1']);

		render(InsightsPage, {
			data: {
				project,
				stats: null,
				statsError: 'Statistics unavailable in test (sections still render)',
				architecture: null,
				architectureError: null,
				insights: { rows: [] },
				cleanCode,
			},
			form: null,
		});
		const section = screen.getByTestId('insights-clean-code');
		expect(section.textContent).toContain('job-cc-1');
		expect(section.textContent).not.toContain('job-structure-2');
		expect(section.textContent).toContain('summary incomplete');
		expect(screen.getByTestId('clean-code-aspect-duplication').textContent).toContain('src/dup_a.rs:10');
		expect(screen.getByTestId('clean-code-aspect-documentation').getAttribute('data-status')).toBe(
			'degraded',
		);

		// The snippet-check view still submits through the server action and shows its verdict.
		const form = screen.getByTestId('snippet-check-form');
		expect(form.getAttribute('action')).toBe('?/snippetCheck');
		const snippetAction = actions.snippetCheck;
		if (!snippetAction) throw new Error('snippetCheck action is not exported');
		const outcome = (await snippetAction({
			request: formRequest({
				id: 'ws-1',
				path: SNIPPET_PATH,
				code: SNIPPET_CODE,
				mode: 'snippet',
			}),
			cookies: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
			url: new URL('https://coding.nonagentic.ai/projects/p-1/insights'),
			params: { id: 'p-1' },
		} as never)) as unknown as { snippetCheck: SnippetCheckActionData };
		expect(outcome.snippetCheck.error).toBeNull();
		expect(outcome.snippetCheck.result?.verdict).toBe('issues');
		expect(outcome.snippetCheck.result?.issues[0]?.suggestion).toBe('reserve_booking');

		cleanup();
		render(InsightsPage, {
			data: {
				project,
				stats: null,
				statsError: 'Statistics unavailable in test (sections still render)',
				architecture: null,
				architectureError: null,
				insights: { rows: [] },
				cleanCode,
			},
			form: { snippetCheck: outcome.snippetCheck },
		});
		expect(screen.getByTestId('snippet-verdict').textContent).toContain('issues');
		const issueRow = document.body.querySelector('[data-rule="unresolved_reference"]');
		expect(issueRow).not.toBeNull();
		expect(issueRow?.textContent).toContain('reserve_bookingg');
		expect(issueRow?.textContent).toContain(`${SNIPPET_PATH}:4`);
	});
});
