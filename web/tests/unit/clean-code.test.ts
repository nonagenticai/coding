import { readFileSync } from 'node:fs';
import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { pageUpstream } = vi.hoisted(() => ({ pageUpstream: vi.fn() }));

vi.mock('$lib/server/proxy', () => ({
	pageUpstream: (...args: unknown[]) => pageUpstream(...args),
}));
vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
	invalidateAll: vi.fn(async () => {}),
}));

import InsightsPage from '../../src/routes/projects/[id]/insights/+page.svelte';
import { loadCleanCodeInsights } from '../../src/lib/insights/loader.server';
import {
	CLEAN_CODE_ASPECTS,
	CLEAN_CODE_SCHEMA,
	deriveCleanCodeSummary,
} from '../../src/lib/insights/clean-code';
import type { ProjectMeta } from '../../src/lib/api/types';

afterEach(cleanup);
beforeEach(() => pageUpstream.mockReset());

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

const COVERAGE_COMPLETE = {
	complete: true,
	partition: {
		files_walked: 14,
		files_eligible: 12,
		files_outside_scope: 2,
		files_analyzed: 12,
		files_skipped: { unsupported_language: 0, too_large: 0, unreadable: 0, cap: 0 },
	},
};

/**
 * Captured/real-shaped analyze job result: one `analysis[]` item whose families cover all five
 * clean-code aspects, with the documentation aspect incomplete (`complete: false`, status
 * degraded). Shapes follow `src/runner/result.rs` FamilyReport / *Report structs.
 */
function makeAnalyzeResult(): Record<string, unknown> {
	return {
		schema: 'coding.analysis/1',
		ecosystem: 'rust',
		checks: [
			{ name: 'analysis:duplication', status: 'passed' },
			{ name: 'analysis:design', status: 'passed' },
			{ name: 'analysis:documentation', status: 'failed', reason: 'documentation coverage incomplete' },
			{ name: 'analysis:tests', status: 'passed' },
			{ name: 'analysis:data_architecture', status: 'passed' },
		],
		analysis: [
			{
				ecosystem: 'rust',
				families: [
					{
						family: 'duplication',
						status: 'ran',
						duration_ms: 11,
						duplication: {
							engine: {
								name: 'coding-duplication',
								version: '6.0.0',
								contract: 'coding.duplication/6',
							},
							mode: 'bounded',
							files: 12,
							loc: 900,
							clusters: 2,
							clusters_retained: 2,
							clusters_omitted: 0,
							items_returned: 2,
							items_omitted: 0,
							duplicated_lines: 40,
							ratio_bp: 444,
							removable_lines: 20,
							removable_ratio_bp: 222,
							files_with_duplicates: 2,
							complete: true,
							truncated: false,
							truncation_reasons: [],
							coverage: COVERAGE_COMPLETE,
							gate: {
								metric: 'exact-normalized-duplicated-lines/v1',
								basis: 'union of duplicated line spans',
								kinds: ['exact', 'normalized'],
								threshold_bp: 1000,
								threshold_origin: 'repo_config',
								value_bp: 444,
								passed: true,
								exact_normalized_value_bp: 444,
								exact_normalized_passed: true,
								comparable_to_jscpd: false,
								enforced: false,
								verdict: 'pass',
								metrics: [
									{
										metric: 'exact-normalized-duplicated-lines/v1',
										value_bp: 444,
										threshold_bp: 1000,
										passed: true,
										verdict: 'pass',
										advisory: false,
									},
								],
							},
							items: [
								{
									cluster_id: 'cluster-a',
									kind: 'exact',
									language: 'Rust',
									tokens: 30,
									lines: 12,
									similarity: 10000,
									similarity_metric: 'content_identity',
									granularity: 'symbol',
									same_file: false,
									overlap_lines: 0,
									min_pairwise_similarity_bp: 10000,
									actionable: true,
									locations_total: 2,
									locations_omitted: 0,
									locations: [
										{ path: 'src/dup_a.rs', start_line: 10, end_line: 21, role: 'production' },
										{ path: 'src/dup_b.rs', start_line: 5, end_line: 16, role: 'production' },
									],
								},
								{
									cluster_id: 'cluster-b',
									kind: 'normalized',
									language: 'Rust',
									tokens: 24,
									lines: 9,
									similarity: 9500,
									similarity_metric: 'token_sequence_identity',
									granularity: 'symbol',
									same_file: false,
									overlap_lines: 0,
									min_pairwise_similarity_bp: 9500,
									actionable: true,
									locations_total: 2,
									locations_omitted: 0,
									locations: [
										{ path: 'src/dup_c.rs', start_line: 40, end_line: 48, role: 'production' },
										{ path: 'src/dup_d.rs', start_line: 3, end_line: 11, role: 'production' },
									],
								},
							],
						},
					},
					{
						family: 'design',
						status: 'ran',
						duration_ms: 21,
						design: {
							engine: { name: 'coding-design', version: '1.0.0', contract: 'coding.design/1' },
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
							findings: [
								{
									rule: 'long_function',
									severity: 'warning',
									message: 'function render_report is 120 lines (limit 80)',
									path: 'src/report.rs',
									start_line: 30,
									end_line: 149,
									hint: 'split the function into smaller units',
								},
							],
							findings_total: 1,
							findings_truncated: false,
							coverage: COVERAGE_COMPLETE,
							checks: [
								{ name: 'structure_rules', status: 'computed' },
								{ name: 'suppressions', status: 'computed' },
								{ name: 'new_suppressions', status: 'not_computed', reason: 'changed_lines not supplied' },
							],
						},
					},
					{
						family: 'documentation',
						status: 'degraded',
						reason: 'documentation coverage incomplete: 2 files skipped',
						duration_ms: 15,
						documentation: {
							engine: { name: 'coding-documentation', version: '1.0.0', contract: 'coding.documentation/1' },
							metrics: {
								documented_symbols: 18,
								total_symbols: 25,
								doc_coverage_bp: 7200,
								doc_coverage_percent: 72,
								files_analyzed: 10,
							},
							findings: [
								{
									rule: 'missing_doc',
									severity: 'warning',
									message: 'public function parse_frame has no documentation SENTINEL-DOC-7F3A',
									path: 'src/doc_sentinel.rs',
									start_line: 8,
									end_line: 8,
									hint: 'add a doc comment to the public symbol',
								},
							],
							findings_total: 1,
							findings_truncated: false,
							coverage: {
								complete: false,
								partition: {
									files_walked: 13,
									files_eligible: 12,
									files_outside_scope: 1,
									files_analyzed: 10,
									files_skipped: { unsupported_language: 1, too_large: 0, unreadable: 0, cap: 1 },
								},
							},
							checks: [
								{ name: 'doc_coverage', status: 'computed' },
								{ name: 'stale_references', status: 'unverified', reason: 'cap reached' },
								{ name: 'broken_links', status: 'computed' },
							],
						},
					},
					{
						family: 'tests',
						status: 'ran',
						duration_ms: 13,
						tests: {
							engine: { name: 'coding-tests', version: '1.0.0', contract: 'coding.tests/1' },
							metrics: {
								coverage_lines_bp: 8250,
								coverage_functions_bp: 7800,
								coverage_branches_bp: 6100,
								files_analyzed: 12,
								skipped_tests: 2,
								assertion_free_tests: 1,
								flaky_tests: 0,
								patch_covered_lines: 10,
								patch_total_lines: 12,
							},
							findings: [
								{
									rule: 'skipped_test',
									severity: 'low',
									message: 'test skip_me is skipped',
									path: 'tests/skip_test.rs',
									start_line: 5,
									end_line: 7,
									hint: 'enable the test or delete it',
								},
							],
							findings_total: 1,
							findings_truncated: false,
							coverage: COVERAGE_COMPLETE,
							checks: [
								{ name: 'coverage_threshold', status: 'computed' },
								{ name: 'patch_coverage', status: 'not_computed', reason: 'changed_lines not supplied' },
								{ name: 'flaky_tests', status: 'not_computed', reason: 'flaky_tests not supplied' },
							],
							gate: {
								enforced: false,
								verdict: 'indeterminate',
								reason: 'coverage_lines not supplied',
								metrics: [
									{ metric: 'lines', threshold_bp: 8000, verdict: 'indeterminate' },
									{ metric: 'branches', threshold_bp: 7000, verdict: 'indeterminate' },
								],
							},
							patch_coverage: {
								status: 'not_computed',
								reason: 'changed_lines not supplied',
								covered_lines: 0,
								total_lines: 0,
								findings: 0,
							},
							coverage_delta: { status: 'not_computed', reason: 'basis not supplied' },
						},
					},
					{
						family: 'data_architecture',
						status: 'ran',
						duration_ms: 9,
						data_architecture: {
							engine: {
								name: 'coding-data-architecture',
								version: '1.0.0',
								contract: 'coding.data_architecture/1',
							},
							metrics: {
								migrations: 27,
								tables: 14,
								models: 14,
								foreign_keys: 9,
								migrations_replayed: 27,
								immutability_compared: 0,
								files_analyzed: 30,
							},
							findings: [
								{
									rule: 'fk_without_index',
									severity: 'error',
									message: 'foreign key bookings.client_id has no supporting index',
									path: 'migrations/0025_bookings.sql',
									start_line: 14,
									end_line: 14,
									hint: 'create an index on the referencing column',
								},
							],
							findings_total: 1,
							findings_truncated: false,
							coverage: COVERAGE_COMPLETE,
							checks: [
								{ name: 'missing_primary_key', status: 'computed' },
								{ name: 'destructive_migration', status: 'computed' },
								{ name: 'schema_drift', status: 'not_computed', reason: 'migration replay unavailable' },
							],
						},
					},
				],
			},
		],
		families: [...CLEAN_CODE_ASPECTS],
	};
}

function jsonResponse(data: unknown) {
	return { ok: true, status: 200, data };
}

describe('clean-code summary shaping', () => {
	it('aggregates the five aspects with severity counts, metrics, gates, checks and findings', () => {
		const summary = deriveCleanCodeSummary(makeAnalyzeResult());
		expect(summary.schema).toBe(CLEAN_CODE_SCHEMA);
		expect(summary.aspects.map((aspect) => aspect.aspect)).toEqual([...CLEAN_CODE_ASPECTS]);
		expect(summary.aspects.map((aspect) => aspect.status)).toEqual([
			'complete',
			'complete',
			'degraded',
			'complete',
			'complete',
		]);
		expect(summary.complete).toBe(false);
		expect(summary.aspects_present).toEqual([...CLEAN_CODE_ASPECTS]);

		const byAspect = new Map(summary.aspects.map((aspect) => [aspect.aspect, aspect]));
		expect(byAspect.get('duplication')?.counts.warning).toBe(2);
		expect(byAspect.get('duplication')?.metrics.clusters).toBe(2);
		expect(byAspect.get('duplication')?.gate?.verdict).toBe('pass');
		expect(byAspect.get('duplication')?.checks.map((check) => check.name)).toContain('analysis:duplication');

		expect(byAspect.get('design')?.counts.warning).toBe(1);
		expect(byAspect.get('design')?.metrics.functions_analyzed).toBe(42);
		expect(byAspect.get('design')?.checks.map((check) => check.status)).toContain('not_computed');

		const documentation = byAspect.get('documentation');
		expect(documentation?.status).toBe('degraded');
		expect(documentation?.complete).toBe(false);
		expect(documentation?.counts.warning).toBe(1);
		expect(documentation?.reason).toContain('documentation coverage incomplete');
		expect(documentation?.findings[0]?.file_line).toBe('src/doc_sentinel.rs:8');

		expect(byAspect.get('tests')?.gate?.verdict).toBe('indeterminate');
		expect(byAspect.get('tests')?.counts.low).toBe(1);
		expect(byAspect.get('tests')?.metrics.coverage_lines_bp).toBe(8250);

		expect(byAspect.get('data_architecture')?.counts.error).toBe(1);
		expect(byAspect.get('data_architecture')?.findings[0]?.file_line).toBe('migrations/0025_bookings.sql:14');
	});

	it('marks missing aspects not_run and artifact-mode aspects with their bounded counts and pointer', () => {
		const result = makeAnalyzeResult();
		const analysis = (result.analysis as Record<string, unknown>[])[0] ?? {};
		const families = (analysis.families as Record<string, unknown>[]) ?? [];
		const duplicationFamily = families.find((family) => family.family === 'duplication');
		const duplication = duplicationFamily?.duplication as Record<string, unknown>;
		duplication.report = 'artifact';
		duplication.artifact = {
			format: 'json',
			encoding: 'gzip+base64',
			sha256: 'abcdef0123456789abcdef',
			compressed_bytes: 120,
			uncompressed_bytes: 480,
			clusters: 2,
			locations: 4,
			complete: true,
		};
		analysis.families = families.filter((family) => family.family !== 'data_architecture');

		const summary = deriveCleanCodeSummary(result);
		const duplicationAspect = summary.aspects.find((aspect) => aspect.aspect === 'duplication');
		expect(duplicationAspect?.report_mode).toBe('artifact');
		expect(duplicationAspect?.artifact?.sha256).toBe('abcdef0123456789abcdef');
		expect(duplicationAspect?.artifact?.clusters).toBe(2);
		expect(duplicationAspect?.artifact?.locations).toBe(4);
		// Inline counts remain from the bounded report.
		expect(duplicationAspect?.metrics.clusters).toBe(2);
		expect(duplicationAspect?.counts.warning).toBe(2);

		const dataArchitecture = summary.aspects.find((aspect) => aspect.aspect === 'data_architecture');
		expect(dataArchitecture?.status).toBe('not_run');
		expect(dataArchitecture?.findings).toEqual([]);
		expect(dataArchitecture?.checks).toEqual([]);
		expect(summary.aspects_present).not.toContain('data_architecture');
		expect(summary.complete).toBe(false);
	});
});

describe('clean-code console rendering', () => {
	// @verify=CC-U8-02
	it('clean_code_summary_renders_from_job_result', async () => {
		const captured = makeAnalyzeResult();
		const job = {
			id: 'job-cc-1',
			kind: 'analyze',
			status: 'succeeded',
			workspace_id: 'ws-1',
			timings: {
				queued_at: '2026-12-24T10:00:00Z',
				started_at: '2026-12-24T10:00:01Z',
				finished_at: '2026-12-24T10:00:30Z',
			},
			result: captured,
		};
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
		expect(cleanCode.rows[0]?.summary?.schema).toBe(CLEAN_CODE_SCHEMA);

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

		// All five aspects render from the real job result with their counts and headline metrics.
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

		const design = screen.getByTestId('clean-code-aspect-design');
		expect(design.textContent).toContain('functions · 42');
		expect(design.textContent).toContain('src/report.rs:30');
		expect(design.textContent).toContain('long_function');

		// The degraded aspect carries its visible degraded marker, reason and finding.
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
		expect(tests.textContent).toContain('gate · indeterminate');
		expect(tests.textContent).toContain('low · 1');

		const dataArchitecture = screen.getByTestId('clean-code-aspect-data_architecture');
		expect(dataArchitecture.textContent).toContain('error · 1');
		expect(dataArchitecture.textContent).toContain('migrations/0025_bookings.sql:14');
		expect(dataArchitecture.textContent).toContain('schema_drift');

		expect(body).toContain('summary incomplete');
		// No fixture data: only values carried by the job result are shown, and the component
		// carries no fixture module or embedded sample data.
		expect(body).not.toContain('fixture');
		const sectionSource = read('src/lib/insights/clean-code-section.svelte');
		expect(sectionSource).not.toContain('catalog-fixture');
		expect(sectionSource).not.toContain('SENTINEL-DOC-7F3A');
		expect(sectionSource).not.toContain('src/doc_sentinel.rs');
	});
});
