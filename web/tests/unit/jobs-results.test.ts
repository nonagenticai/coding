import { cleanup, render, screen, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it } from 'vitest';
import JobResult from '../../src/lib/jobs/JobResult.svelte';
import {
	resultClosure,
	resultCommand,
	resultCrateMaps,
	resultFiles,
	resultHunt,
	resultIntelligence,
	resultKind,
	resultParity,
	resultSboms,
	resultTests,
} from '../../src/lib/jobs/results';

afterEach(cleanup);

const HUNT_FINDING = {
	rule_id: 'rust.unwrap',
	severity: 'high',
	category: 'panic',
	message: 'unwrap on a fallible value',
	file: 'src/lib.rs',
	line: 42,
	column: 9,
	evidence: 'let x = maybe.unwrap();',
	fingerprint: 'f'.repeat(64),
};

const HUNT_JOB_RESULT = {
	status: 'succeeded',
	schema: 'coding.hunt/1',
	mode: 'hunt',
	profile: 'rust',
	profiles_applied: ['rust'],
	findings: [HUNT_FINDING],
	summary: { total: 1, by_severity: { high: 1 }, by_rule: { 'rust.unwrap': 1 } },
	files_scanned: 12,
	files_skipped: 2,
	truncated: false,
	digest: 'a'.repeat(64),
};

const RECHECK_RESULT = {
	status: 'succeeded',
	schema: 'coding.hunt/1',
	mode: 'recheck',
	profile: 'auto',
	profiles_applied: ['rust'],
	findings: [HUNT_FINDING],
	summary: { total: 1, by_severity: { high: 1 }, by_rule: { 'rust.unwrap': 1 } },
	files_scanned: 12,
	files_skipped: 2,
	truncated: false,
	digest: 'b'.repeat(64),
	recheck: {
		baseline_job_id: 'job-base',
		baseline_findings: 2,
		current_findings: 1,
		new: [HUNT_FINDING],
		fixed: [
			{
				...HUNT_FINDING,
				rule_id: 'rust.todo',
				message: 'todo marker',
				file: 'src/old.rs',
				line: 7,
			},
		],
		unchanged: [
			{
				fingerprint: 'e'.repeat(64),
				rule_id: 'rust.unwrap',
				severity: 'high',
				file: 'src/same.rs',
				line: 3,
			},
		],
		counts: { new: 1, fixed: 1, unchanged: 1 },
	},
};

const CLOSURE_FINDING = {
	rule_id: 'closure.unchecked_dod',
	severity: 'medium',
	category: 'completeness',
	classification: 'unverified',
	message: 'Definition of Done contains an unchecked task box.',
	closed_ref: 'issue#42',
	path: '',
	line: 9,
	evidence: '- [ ] not done',
	fingerprint: 'c'.repeat(64),
};

const CLOSURE_AUDIT_RESULT = {
	status: 'succeeded',
	schema: 'coding.closure_audit/1',
	mode: 'audit',
	repo: 'nonagenticai/conveyor',
	source_commit: 'abc123',
	snapshot_digest: 'd'.repeat(64),
	rule_set: 'v2',
	findings: [CLOSURE_FINDING],
	summary: {
		total: 1,
		by_severity: { medium: 1 },
		by_rule: { 'closure.unchecked_dod': 1 },
		by_classification: { unverified: 1 },
	},
	files_scanned: 6522,
	items_checked: 1644,
	truncated: true,
	source_truncated: false,
	digest: 'a'.repeat(64),
};

describe('result shape classification and normalisation', () => {
	it('recognises hunt, command, intelligence, files, tests, sbom, crate map and parity shapes', () => {
		expect(resultKind(HUNT_JOB_RESULT)).toBe('hunt');
		expect(resultKind(RECHECK_RESULT)).toBe('hunt');
		expect(resultKind({ status: 'succeeded', stdout: 'hi', stderr: '' })).toBe('command');
		expect(
			resultKind({
				schema: 'coding.graph/1',
				nodes: [],
				edges: [],
				files_parsed: 1,
				files_skipped: 0,
				truncated: false,
				digest: 'd',
			}),
		).toBe('intelligence');
		expect(resultKind({ files: [{ path: 'a.rs' }] })).toBe('files');
		expect(resultKind({ files_artifact: { count: 2, total_bytes: 10 } })).toBe('files');
		expect(resultKind({ tests: [{ check: 'cargo test', total: 1 }] })).toBe('tests');
		expect(resultKind({ coverage: { computed: true, files: [] } })).toBe('tests');
		expect(resultKind({ list_tests: { check: 'cargo', names: [] } })).toBe('tests');
		expect(resultKind({ sboms: [{ format: 'cyclonedx-json' }] })).toBe('sbom');
		expect(resultKind({ crate_maps: [{ map_version: '1' }] })).toBe('crate_map');
		expect(resultKind({ parity: { mode: 'slice' } })).toBe('parity');
		expect(resultKind({ parity_schema: { computed: true } })).toBe('parity');
		expect(resultKind({ parity_behaviour: { computed: true } })).toBe('parity');
		expect(resultKind({ analysis: [{ families: [] }] })).toBe('analysis');
		expect(resultKind({ checks: [{ name: 'scan:secret' }] })).toBe('checks');
		expect(resultKind({ passed: 4, failed: 0 })).toBe('generic');
		expect(resultKind(null)).toBe('generic');
		// Evidence bundles carry findings but are not hunt results.
		expect(resultKind({ schema: 'coding.evidence/1', bundle: 'bug_hunt', findings: [] })).toBe('generic');
	});

	it('normalises hunt and recheck results with null guards', () => {
		const view = resultHunt(HUNT_JOB_RESULT);
		expect(view).not.toBeNull();
		expect(view?.mode).toBe('hunt');
		expect(view?.findings[0]).toMatchObject({
			rule_id: 'rust.unwrap',
			severity: 'high',
			message: 'unwrap on a fallible value',
			file: 'src/lib.rs',
			line: 42,
			column: 9,
		});
		expect(view?.summary).toEqual({
			total: 1,
			by_severity: { high: 1 },
			by_rule: { 'rust.unwrap': 1 },
		});
		expect(view?.files_scanned).toBe(12);
		expect(view?.files_skipped).toBe(2);

		const recheck = resultHunt(RECHECK_RESULT);
		expect(recheck?.mode).toBe('recheck');
		expect(recheck?.recheck).toMatchObject({
			baseline_job_id: 'job-base',
			baseline_findings: 2,
			current_findings: 1,
			counts: { new: 1, fixed: 1, unchanged: 1 },
		});
		expect(recheck?.recheck?.fixed_findings[0]?.rule_id).toBe('rust.todo');
		expect(recheck?.recheck?.unchanged[0]?.file).toBe('src/same.rs');

		// Missing or malformed fields become safe defaults rather than throwing.
		const bare = resultHunt({ schema: 'coding.hunt/1', findings: [null, 'x', {}], summary: null });
		expect(bare?.findings).toHaveLength(1);
		expect(bare?.files_scanned).toBe(0);
		expect(bare?.recheck).toBeNull();
		expect(resultHunt({ passed: 4 })).toBeNull();
	});

	it('normalises command, files, tests, sbom, crate map and parity payloads', () => {
		expect(
			resultCommand({
				stdout: 'out',
				stderr: 'err',
				stdout_truncated: true,
				stderr_truncated: false,
			}),
		).toEqual({ stdout: 'out', stderr: 'err', stdout_truncated: true, stderr_truncated: false });
		expect(resultCommand({ stdout: 5 })).toBeNull();

		const files = resultFiles({
			files: [{ path: 'a.rs', sha256: 'abc', size: 12, encoding: 'gzip+base64', data: 'zz' }],
			files_artifact: { count: 2, total_bytes: 99 },
		});
		expect(files?.files[0]).toMatchObject({
			path: 'a.rs',
			sha256: 'abc',
			size: 12,
			has_inline_data: true,
		});
		expect(files?.artifact).toEqual({ count: 2, total_bytes: 99 });

		const tests = resultTests({
			tests: [
				{
					check: 'pytest',
					total: 3,
					passed: 2,
					failed: 1,
					skipped: 0,
					failures: [{ name: 'suite::fails', path: 'tests/test_a.py', message: 'boom' }],
					truncated: false,
				},
			],
			coverage: {
				computed: true,
				files: [{ path: 'src/a.py', lines: { covered: 8, total: 10, percent: 80 }, functions: null }],
				totals: { lines: { covered: 8, total: 10, percent: 80 } },
				files_clipped: false,
			},
			list_tests: {
				check: 'pytest',
				names: ['suite::passes', 'suite::fails'],
				count: 2,
				truncated: false,
			},
		});
		expect(tests?.tests[0]?.failures[0]?.message).toBe('boom');
		expect(tests?.coverage?.totals.lines?.percent).toBe(80);
		expect(tests?.coverage?.files[0]?.functions).toBeNull();
		expect(tests?.list_tests?.count).toBe(2);

		const uncomputed = resultTests({ coverage: { computed: false, error: 'no report' } });
		expect(uncomputed?.coverage).toMatchObject({ computed: false, error: 'no report' });

		const sboms = resultSboms({
			sboms: [
				{
					format: 'cyclonedx-json',
					spec_version: '1.6',
					tool: 'syft',
					components: [{ name: 'serde', version: '1.0.0', purl: 'pkg:cargo/serde@1.0.0', licenses: ['MIT'] }],
					count: 1,
					truncated: false,
				},
			],
		});
		expect(sboms[0]?.components[0]).toMatchObject({ name: 'serde', version: '1.0.0' });
		expect(sboms[0]?.components[0]?.licenses).toEqual(['MIT']);

		const maps = resultCrateMaps({
			crate_maps: [
				{
					map_version: '2026-01',
					mapped: [
						{
							pypi: 'requests',
							version: '2.31',
							dev: false,
							crates: ['reqwest'],
							tools: [],
							note: 'partial',
						},
					],
					unmapped: ['numpy'],
					count: 2,
					truncated: true,
				},
			],
		});
		expect(maps[0]?.mapped[0]).toMatchObject({ pypi: 'requests', crates: ['reqwest'] });
		expect(maps[0]?.unmapped).toEqual(['numpy']);
		expect(maps[0]?.truncated).toBe(true);

		const parity = resultParity({
			parity: {
				mode: 'slice',
				target: 'target',
				sources: ['target', 'origin'],
				counts: { routes: 1, equal: 0, differ: 1, missing: 0, extra: 0 },
				routes: [
					{
						method: 'GET',
						path: '/api/items',
						status: 'differ',
						against: ['origin'],
						differences: [{ source: 'origin', pointer: '/responses', expected: 200, actual: 201 }],
					},
				],
				extra: [],
				truncated: false,
			},
			parity_schema: {
				computed: true,
				target: 'target',
				sources: ['target', 'origin'],
				equal: false,
				vacuous: false,
				counts: { objects: 1, equal: 0, differ: 1, missing: 0, extra: 0 },
				objects: [
					{
						kind: 'table',
						name: 'users',
						status: 'differ',
						against: ['origin'],
						differences: [{ source: 'origin', pointer: '/columns', expected: ['id'], actual: [] }],
					},
				],
				truncated: false,
			},
			parity_behaviour: {
				computed: true,
				target: 'target',
				sources: ['target', 'origin'],
				equal: false,
				counts: { cases: 1, equal: 0, differ: 1, error: 0 },
				cases: [
					{
						name: 'login',
						status: 'differ',
						sides: [
							{ source: 'target', kind: 'http', status_code: 200, error: null },
							{ source: 'origin', kind: 'http', status_code: 401, error: null },
						],
						differences: [{ source: 'origin', pointer: '/status', expected: 200, actual: 401 }],
					},
				],
				truncated: false,
			},
		});
		expect(parity?.openapi?.routes[0]?.differences[0]).toMatchObject({
			pointer: '/responses',
			expected: '200',
			actual: '201',
		});
		expect(parity?.schema?.objects[0]?.name).toBe('users');
		expect(parity?.schema?.objects[0]?.differences[0]?.expected).toBe('["id"]');
		expect(parity?.behaviour?.cases[0]?.sides[0]?.status_code).toBe(200);
	});

	it('normalises each code-intelligence document shape', () => {
		const graph = resultIntelligence({
			schema: 'coding.graph/1',
			nodes: [
				{ id: 'file:src/a.rs', kind: 'file', name: 'a.rs', path: 'src/a.rs', language: 'rust' },
				{ id: 'symbol:a::f', kind: 'symbol', name: 'f', path: 'src/a.rs', start_line: 1 },
			],
			edges: [{ from: 'file:src/a.rs', to: 'symbol:a::f', kind: 'contains', confidence: 'exact' }],
			files_parsed: 1,
			files_skipped: 0,
			truncated: false,
			digest: 'digest',
		});
		expect(graph?.kind).toBe('graph');
		expect(graph?.graph?.nodes).toHaveLength(2);
		expect(graph?.graph?.nodes_by_kind).toEqual({ file: 1, symbol: 1 });
		expect(graph?.graph?.edges_by_kind).toEqual({ contains: 1 });

		// The worker graph job nests GraphResponse.graph under `graph` and may attach analyses.
		const wrappedGraph = resultIntelligence({
			status: 'succeeded',
			graph: {
				schema: 'coding.graph/1',
				nodes: [{ id: 'n1', kind: 'symbol', name: 'charge', path: 'src/charge.rs' }],
				edges: [],
				files_parsed: 1,
				files_skipped: 0,
				truncated: false,
				digest: 'inner-digest',
			},
			analyses: {
				schema: 'coding.analyses/1',
				requested: ['cycles', 'routes'],
				cycles: { method: 'tarjan', modules: 2, edges: 2, cycles: [['a', 'b', 'a']] },
				routes: [{ method: 'GET', route: '/api/items', framework: 'axum', file: 'src/main.rs', line: 7 }],
				dead_code: {
					method: 'reverse-call',
					candidates: [
						{ id: 's1', name: 'unused', path: 'src/old.rs', kind: 'function', line: 3, reason: 'no callers' },
					],
					total: 1,
					truncated: false,
				},
				boundaries: { method: 'rules', config_found: true, rules_checked: 2, violations: [] },
				truncated: false,
				digest: 'analyses-digest',
			},
		});
		expect(wrappedGraph?.kind).toBe('graph');
		expect(wrappedGraph?.schema).toBe('coding.graph/1');
		expect(wrappedGraph?.digest).toBe('inner-digest');
		expect(wrappedGraph?.graph?.nodes[0]?.name).toBe('charge');
		expect(wrappedGraph?.graph?.analyses?.cycles?.cycles).toEqual([['a', 'b', 'a']]);
		expect(wrappedGraph?.graph?.analyses?.routes[0]?.route).toBe('/api/items');
		expect(wrappedGraph?.graph?.analyses?.dead_code?.candidates[0]?.reason).toBe('no callers');
		expect(wrappedGraph?.graph?.analyses?.boundaries?.rules_checked).toBe(2);

		const diagram = resultIntelligence({
			schema: 'coding.diagram/1',
			diagrams: [
				{
					kind: 'class',
					method: 'graph',
					nodes: [{ id: 'n1', label: 'Order', kind: 'class' }],
					edges: [],
					truncated: false,
					formats: { mermaid: 'classDiagram' },
					digest: 'd1',
				},
			],
			digest: 'd2',
		});
		expect(diagram?.kind).toBe('diagram');
		expect(diagram?.diagram?.diagrams[0]?.formats.mermaid).toBe('classDiagram');

		const architecture = resultIntelligence({
			schema: 'coding.architecture/1',
			components: [
				{
					id: 'c1',
					name: 'api',
					path: 'src',
					kind: 'module',
					languages: ['rust'],
					files: 3,
					symbols: 10,
					dependencies: ['c2'],
				},
			],
			interfaces: [
				{
					id: 'i1',
					kind: 'http',
					method: 'GET',
					route: '/api/health',
					framework: 'axum',
					handler: 'health',
					component: 'c1',
					file: 'src/main.rs',
					line: 10,
				},
			],
			data: [],
			external_dependencies: [],
			integrations: [],
			entrypoints: [],
			dependency_edges: [],
			digest: 'd3',
		});
		expect(architecture?.kind).toBe('architecture');
		expect(architecture?.architecture?.components[0]?.name).toBe('api');
		expect(architecture?.architecture?.interfaces[0]?.route).toBe('/api/health');

		const trace = resultIntelligence({
			schema: 'coding.traceability/1',
			scenarios: [
				{
					id: 's1',
					name: 'login',
					feature: 'auth',
					verify: 'v1',
					path: 'features/auth.feature',
					line: 3,
					tags: ['@verify=v1'],
					steps: ['Given a user'],
					tests: ['test_login'],
					symbols: [],
					status: 'linked',
				},
			],
			anchors: [
				{
					id: 'a1',
					kind: 'route',
					status: 'matched',
					matches: [{ node_id: 'route:login', kind: 'route', name: 'login', path: 'src/auth.rs', line: 5 }],
				},
			],
			gaps: [{ kind: 'missing_anchor', id: 'a2', detail: 'anchor not found' }],
			unmapped: { components: ['legacy'], routes: [] },
			counts: {
				scenarios: 1,
				scenarios_without_test: 0,
				anchors_matched: 1,
				anchors_missing: 1,
				anchors_ambiguous: 0,
				gaps: 1,
				unmapped_components: 1,
				unmapped_routes: 0,
			},
			digest: 'd4',
		});
		expect(trace?.kind).toBe('traceability');
		expect(trace?.traceability?.counts.gaps).toBe(1);
		expect(trace?.traceability?.anchors[0]?.matches[0]?.path).toBe('src/auth.rs');

		const impact = resultIntelligence({
			schema: 'coding.impact/1',
			changed_paths: ['src/auth.rs'],
			affected: {
				files: ['src/auth.rs'],
				symbols: ['login'],
				components: ['api'],
				routes: ['POST /api/login'],
				tests: ['test_login'],
				scenarios: ['login'],
			},
			counts: {
				changed_paths: 1,
				files: 1,
				symbols: 1,
				components: 1,
				routes: 1,
				tests: 1,
				scenarios: 1,
			},
			truncated: false,
			digest: 'd5',
		});
		expect(impact?.kind).toBe('impact');
		expect(impact?.impact?.affected.routes).toEqual(['POST /api/login']);
		expect(resultIntelligence({ schema: 'coding.graph/1', graph: {}, repos: [] })).toBeNull();
	});
});

describe('JobResult renders structured views for non-analysis shapes', () => {
	it('renders closure audit findings, classification and truncation', () => {
		expect(resultKind(CLOSURE_AUDIT_RESULT)).toBe('closure');
		const view = resultClosure(CLOSURE_AUDIT_RESULT);
		expect(view?.summary.by_classification.unverified).toBe(1);
		expect(view?.truncated).toBe(true);
		render(JobResult, { result: CLOSURE_AUDIT_RESULT });
		const closure = within(screen.getByTestId('closure-result'));
		expect(closure.getAllByTestId('closure-finding').length).toBe(1);
		expect(closure.getByText('Closure audit')).toBeTruthy();
		expect(closure.getByText('closure.unchecked_dod')).toBeTruthy();
		expect(closure.getByText('unverified')).toBeTruthy();
		expect(closure.getByText('issue#42')).toBeTruthy();
		expect(closure.getByText('rules v2')).toBeTruthy();
		expect(closure.getByText('Closure audit incomplete')).toBeTruthy();
		expect(screen.queryByText(/No structured view matches/)).toBeNull();
	});

	it('renders closure snapshot exports and recheck comparisons', () => {
		const snapshotResult = {
			status: 'succeeded',
			schema: 'coding.closures.export/1',
			snapshot_digest: 'e'.repeat(64),
			snapshot: {
				schema: 'coding.closures/1',
				repo: 'nonagenticai/conveyor',
				issues: [{ number: 1 }, { number: 2 }],
				pulls: [{ number: 3 }],
				open_issues: [4],
				truncated: false,
			},
		};
		expect(resultKind(snapshotResult)).toBe('closure');
		expect(resultClosure(snapshotResult)?.snapshot?.issues).toBe(2);
		const recheckResult = {
			...CLOSURE_AUDIT_RESULT,
			mode: 'recheck',
			recheck: {
				baseline_job_id: 'job-base',
				baseline_findings: 2,
				current_findings: 1,
				counts: { new: 1, fixed: 0, unchanged: 0 },
				new: [CLOSURE_FINDING],
				fixed: [],
				unchanged: [],
			},
		};
		expect(resultClosure(recheckResult)?.recheck?.counts.new).toBe(1);
		render(JobResult, { result: recheckResult });
		const recheck = within(screen.getByTestId('closure-recheck'));
		expect(recheck.getByText('job-base')).toBeTruthy();
		expect(recheck.getByTestId('closure-recheck-new')).toBeTruthy();
		expect(recheck.queryByTestId('closure-recheck-fixed')).toBeNull();
		expect(recheck.queryByTestId('closure-recheck-unchanged')).toBeNull();
	});

	it('renders closure recheck new, fixed and unchanged finding lists', () => {
		const recheckResult = {
			...CLOSURE_AUDIT_RESULT,
			mode: 'recheck',
			recheck: {
				baseline_job_id: 'job-base',
				baseline_findings: 3,
				current_findings: 2,
				counts: { new: 1, fixed: 1, unchanged: 1 },
				new: [
					{
						...CLOSURE_FINDING,
						severity: 'high',
						message: 'New finding message',
						rule_id: 'closure.new_rule',
						closed_ref: 'issue#99',
						path: 'docs/NEW.md',
						line: 12,
					},
				],
				fixed: [
					{
						...CLOSURE_FINDING,
						severity: 'low',
						message: 'Fixed finding message',
						rule_id: 'closure.fixed_rule',
						closed_ref: 'issue#7',
						path: 'docs/FIXED.md',
						line: 34,
					},
				],
				unchanged: [
					{
						fingerprint: 'e'.repeat(64),
						rule_id: 'closure.unchanged_rule',
						severity: 'medium',
						closed_ref: 'issue#5',
						path: 'docs/SAME.md',
						line: 56,
					},
				],
			},
		};
		render(JobResult, { result: recheckResult });
		const newSection = screen.getByTestId('closure-recheck-new');
		const newView = within(newSection);
		expect(newView.getByText('New findings (1)')).toBeTruthy();
		expect(newView.getByText('New finding message')).toBeTruthy();
		expect(newView.getByText('high').className).toContain('chip');
		expect(newView.getByText('issue#99 · docs/NEW.md:12')).toBeTruthy();
		expect(newSection.textContent ?? '').not.toContain('Fixed finding message');
		expect(newSection.textContent ?? '').not.toContain('closure.unchanged_rule');

		const fixedSection = screen.getByTestId('closure-recheck-fixed');
		const fixedView = within(fixedSection);
		expect(fixedView.getByText('Fixed findings (1)')).toBeTruthy();
		expect(fixedView.getByText('Fixed finding message')).toBeTruthy();
		expect(fixedView.getByText('low').className).toContain('chip');
		expect(fixedView.getByText('issue#7 · docs/FIXED.md:34')).toBeTruthy();
		expect(fixedSection.textContent ?? '').not.toContain('New finding message');
		expect(fixedSection.textContent ?? '').not.toContain('closure.unchanged_rule');

		const unchanged = screen.getByTestId('closure-recheck-unchanged');
		expect(unchanged.tagName).toBe('DETAILS');
		const unchangedView = within(unchanged);
		expect(unchangedView.getByText('Unchanged findings (1)')).toBeTruthy();
		expect(unchangedView.getByText('closure.unchanged_rule')).toBeTruthy();
		expect(unchangedView.getByText('medium').className).toContain('chip');
		expect(unchangedView.getByText('issue#5 · docs/SAME.md:56')).toBeTruthy();
		expect(unchanged.textContent ?? '').not.toContain('New finding message');
		expect(unchanged.textContent ?? '').not.toContain('Fixed finding message');
	});

	it('renders closure recheck fixed and unchanged lists when new findings are empty', () => {
		const recheckResult = {
			...CLOSURE_AUDIT_RESULT,
			mode: 'recheck',
			recheck: {
				baseline_job_id: 'job-base',
				baseline_findings: 2,
				current_findings: 1,
				counts: { new: 0, fixed: 1, unchanged: 1 },
				new: [],
				fixed: [
					{
						...CLOSURE_FINDING,
						severity: 'low',
						message: 'Fixed finding message',
						rule_id: 'closure.fixed_rule',
						closed_ref: 'issue#7',
						path: 'docs/FIXED.md',
						line: 34,
					},
				],
				unchanged: [
					{
						fingerprint: 'e'.repeat(64),
						rule_id: 'closure.unchanged_rule',
						severity: 'medium',
						closed_ref: 'issue#5',
						path: 'docs/SAME.md',
						line: 56,
					},
				],
			},
		};
		render(JobResult, { result: recheckResult });
		const recheck = within(screen.getByTestId('closure-recheck'));
		expect(recheck.getByText('job-base')).toBeTruthy();
		expect(recheck.queryByTestId('closure-recheck-new')).toBeNull();
		expect(recheck.queryByText(/New findings/)).toBeNull();

		const fixedView = within(recheck.getByTestId('closure-recheck-fixed'));
		expect(fixedView.getByText('Fixed findings (1)')).toBeTruthy();
		expect(fixedView.getByText('Fixed finding message')).toBeTruthy();
		expect(fixedView.getByText('low').className).toContain('chip');
		expect(fixedView.getByText('issue#7 · docs/FIXED.md:34')).toBeTruthy();

		const unchanged = recheck.getByTestId('closure-recheck-unchanged');
		expect(unchanged.tagName).toBe('DETAILS');
		const unchangedView = within(unchanged);
		expect(unchangedView.getByText('Unchanged findings (1)')).toBeTruthy();
		expect(unchangedView.getByText('closure.unchanged_rule')).toBeTruthy();
		expect(unchangedView.getByText('medium').className).toContain('chip');
		expect(unchangedView.getByText('issue#5 · docs/SAME.md:56')).toBeTruthy();
	});

	it('renders hunt findings, summary, files scanned and recheck comparison', () => {
		render(JobResult, { result: RECHECK_RESULT });
		expect(screen.getByTestId('hunt-result')).toBeTruthy();
		expect(screen.getByTestId('hunt-recheck')).toBeTruthy();
		const body = document.body.textContent ?? '';
		expect(body).toContain('Bug hunt');
		expect(body).toContain('unwrap on a fallible value');
		expect(body).toContain('src/lib.rs:42:9');
		expect(body).toContain('rust.unwrap');
		expect(body).toContain('files scanned 12');
		expect(body).toContain('job-base');
		expect(body).toContain('Fixed findings (1)');
		expect(body).toContain('todo marker');
		expect(screen.queryByText(/No structured view matches/)).toBeNull();
	});

	it('renders command stdout/stderr and check command output', () => {
		render(JobResult, {
			result: {
				status: 'failed',
				summary: 'command failed',
				stdout: 'cargo output line',
				stderr: 'error: boom',
				stdout_truncated: false,
				stderr_truncated: true,
				checks: [
					{
						name: 'cargo add serde',
						status: 'failed',
						exit_code: 101,
						output_tail: 'check tail output',
					},
				],
			},
		});
		expect(screen.getByTestId('command-result')).toBeTruthy();
		expect(screen.getByTestId('command-stdout').textContent).toContain('cargo output line');
		expect(screen.getByTestId('command-stderr').textContent).toContain('error: boom');
		expect(screen.getByTestId('checks-result')).toBeTruthy();
		expect(document.body.textContent).toContain('check tail output');
	});

	it('renders graph, diagram, architecture, traceability and impact intelligence documents', () => {
		const graph = render(JobResult, {
			result: {
				status: 'succeeded',
				graph: {
					schema: 'coding.graph/1',
					nodes: [{ id: 'n1', kind: 'symbol', name: 'charge', path: 'src/charge.rs', start_line: 2 }],
					edges: [{ from: 'n1', to: 'n2', kind: 'calls', confidence: 'exact' }],
					files_parsed: 4,
					files_skipped: 1,
					truncated: false,
					digest: 'd'.repeat(64),
				},
				analyses: {
					schema: 'coding.analyses/1',
					requested: ['routes'],
					routes: [
						{
							method: 'POST',
							route: '/api/charge',
							framework: 'axum',
							handler: 'charge',
							file: 'src/main.rs',
							line: 9,
						},
					],
					truncated: false,
				},
			},
		});
		expect(screen.getByTestId('intelligence-result')).toBeTruthy();
		expect(document.body.textContent).toContain('Code graph');
		expect(document.body.textContent).toContain('charge');
		expect(document.body.textContent).toContain('n1 → n2');
		expect(screen.getByTestId('graph-analyses').textContent).toContain('POST /api/charge');
		graph.unmount();

		const diagram = render(JobResult, {
			result: {
				schema: 'coding.diagram/1',
				diagrams: [
					{
						kind: 'class',
						method: 'graph',
						nodes: [{ id: 'n1', label: 'Order', kind: 'class' }],
						edges: [],
						truncated: false,
						formats: { mermaid: 'classDiagram\nclass Order' },
						digest: 'x',
					},
				],
				digest: 'y',
			},
		});
		expect(document.body.textContent).toContain('classDiagram');
		expect(document.body.textContent).toContain('Order');
		diagram.unmount();

		const arch = render(JobResult, {
			result: {
				schema: 'coding.architecture/1',
				components: [
					{
						id: 'c1',
						name: 'api',
						path: 'src',
						kind: 'module',
						languages: ['rust'],
						files: 3,
						symbols: 10,
						dependencies: [],
					},
				],
				interfaces: [],
				data: [],
				external_dependencies: [],
				integrations: [],
				entrypoints: [],
				dependency_edges: [],
				digest: 'z',
			},
		});
		expect(document.body.textContent).toContain('Architecture');
		expect(document.body.textContent).toContain('api');
		arch.unmount();

		const trace = render(JobResult, {
			result: {
				schema: 'coding.traceability/1',
				scenarios: [
					{
						id: 's1',
						name: 'login works',
						feature: 'auth',
						path: 'features/auth.feature',
						line: 3,
						tags: [],
						steps: [],
						tests: [],
						symbols: [],
						status: 'linked',
					},
				],
				anchors: [],
				gaps: [{ kind: 'missing_anchor', id: 'a2', detail: 'anchor not found' }],
				unmapped: { components: [], routes: [] },
				counts: {
					scenarios: 1,
					scenarios_without_test: 1,
					anchors_matched: 0,
					anchors_missing: 1,
					anchors_ambiguous: 0,
					gaps: 1,
					unmapped_components: 0,
					unmapped_routes: 0,
				},
				digest: 't',
			},
		});
		expect(document.body.textContent).toContain('Traceability');
		expect(document.body.textContent).toContain('login works');
		expect(document.body.textContent).toContain('anchor not found');
		trace.unmount();

		render(JobResult, {
			result: {
				schema: 'coding.impact/1',
				changed_paths: ['src/auth.rs'],
				affected: {
					files: ['src/auth.rs'],
					symbols: ['login'],
					components: [],
					routes: [],
					tests: [],
					scenarios: [],
				},
				counts: {
					changed_paths: 1,
					files: 1,
					symbols: 1,
					components: 0,
					routes: 0,
					tests: 0,
					scenarios: 0,
				},
				truncated: false,
				digest: 'i',
			},
		});
		expect(document.body.textContent).toContain('Impact analysis');
		expect(document.body.textContent).toContain('src/auth.rs');
	});

	it('renders changed files and files_artifact without dumping encoded data', () => {
		render(JobResult, {
			result: {
				status: 'succeeded',
				files: [
					{
						path: 'src/formatted.rs',
						sha256: 'a'.repeat(64),
						size: 2048,
						encoding: 'gzip+base64',
						data: 'SECRET_BASE64_BLOB',
					},
				],
				files_artifact: { count: 3, total_bytes: 4096 },
			},
		});
		const body = document.body.textContent ?? '';
		expect(screen.getByTestId('files-result')).toBeTruthy();
		expect(body).toContain('src/formatted.rs');
		expect(body).toContain('Stored files');
		expect(body).toContain('3');
		expect(screen.getByTestId('changed-file')).toBeTruthy();
		// Encoded payload stays out of the readable view; raw JSON still carries it when expanded.
		expect(screen.getByTestId('files-result').textContent).not.toContain('SECRET_BASE64_BLOB');
		expect(screen.getByTestId('raw-json').textContent).toContain('SECRET_BASE64_BLOB');
	});

	it('renders test reports, coverage metrics/uncomputed state and test lists', () => {
		const first = render(JobResult, {
			result: {
				tests: [
					{
						check: 'pytest',
						total: 3,
						passed: 2,
						failed: 1,
						skipped: 0,
						failures: [{ name: 'suite::fails', path: 'tests/test_a.py', message: 'boom' }],
						truncated: false,
					},
				],
				coverage: {
					computed: true,
					files: [
						{
							path: 'src/a.py',
							lines: { covered: 8, total: 10, percent: 80 },
							functions: { covered: 2, total: 2, percent: 100 },
						},
					],
					totals: {
						lines: { covered: 8, total: 10, percent: 80 },
						functions: { covered: 2, total: 2, percent: 100 },
					},
					files_clipped: false,
				},
				list_tests: { check: 'pytest', names: ['suite::passes', 'suite::fails'], count: 2 },
			},
		});
		const body = document.body.textContent ?? '';
		expect(screen.getByTestId('tests-result')).toBeTruthy();
		expect(body).toContain('pytest');
		expect(body).toContain('suite::fails');
		expect(body).toContain('boom');
		expect(screen.getByTestId('coverage-result').textContent).toContain('80%');
		expect(screen.getByTestId('coverage-result').textContent).toContain('src/a.py');
		expect(screen.getByTestId('list-tests-result').textContent).toContain('suite::passes');
		first.unmount();

		const second = render(JobResult, {
			result: { coverage: { computed: false, error: 'coverage.py not installed' } },
		});
		expect(screen.getByTestId('coverage-result').textContent).toContain('coverage.py not installed');
		second.unmount();
	});

	it('renders SBOM, crate-map and parity reports', () => {
		const sbom = render(JobResult, {
			result: {
				sboms: [
					{
						format: 'cyclonedx-json',
						spec_version: '1.6',
						tool: 'syft',
						components: [
							{
								name: 'serde',
								version: '1.0.0',
								purl: 'pkg:cargo/serde@1.0.0',
								kind: 'library',
								licenses: ['MIT'],
							},
						],
						count: 1,
						truncated: false,
					},
				],
			},
		});
		expect(screen.getByTestId('sbom-result').textContent).toContain('serde@1.0.0');
		expect(screen.getByTestId('sbom-result').textContent).toContain('MIT');
		sbom.unmount();

		const map = render(JobResult, {
			result: {
				crate_maps: [
					{
						map_version: '2026-01',
						mapped: [
							{
								pypi: 'requests',
								version: '2.31',
								dev: false,
								crates: ['reqwest'],
								tools: ['curl'],
								note: 'partial',
							},
						],
						unmapped: ['numpy'],
						count: 2,
						truncated: true,
					},
				],
			},
		});
		expect(screen.getByTestId('crate-map-result').textContent).toContain('requests==2.31');
		expect(screen.getByTestId('crate-map-result').textContent).toContain('reqwest');
		expect(screen.getByTestId('crate-map-result').textContent).toContain('numpy');
		map.unmount();

		render(JobResult, {
			result: {
				parity: {
					mode: 'slice',
					target: 'target',
					sources: ['target', 'origin'],
					counts: { routes: 1, equal: 0, differ: 1, missing: 0, extra: 0 },
					routes: [
						{
							method: 'GET',
							path: '/api/items',
							status: 'differ',
							against: ['origin'],
							differences: [{ source: 'origin', pointer: '/responses', expected: 200, actual: 201 }],
						},
					],
					extra: [],
					truncated: false,
				},
				parity_schema: {
					computed: true,
					target: 'target',
					sources: ['target', 'origin'],
					equal: false,
					vacuous: false,
					counts: { objects: 1, equal: 0, differ: 1, missing: 0, extra: 0 },
					objects: [
						{
							kind: 'table',
							name: 'users',
							status: 'differ',
							against: ['origin'],
							differences: [{ source: 'origin', pointer: '/columns', expected: ['id'], actual: [] }],
						},
					],
					truncated: false,
				},
				parity_behaviour: {
					computed: true,
					target: 'target',
					sources: ['target', 'origin'],
					equal: false,
					counts: { cases: 1, equal: 0, differ: 1, error: 0 },
					cases: [
						{
							name: 'login',
							status: 'differ',
							sides: [{ source: 'target', kind: 'http', status_code: 200 }],
							differences: [{ source: 'origin', pointer: '/status', expected: 200, actual: 401 }],
						},
					],
					truncated: false,
				},
			},
		});
		expect(screen.getByTestId('parity-result')).toBeTruthy();
		const body = document.body.textContent ?? '';
		expect(body).toContain('OpenAPI parity');
		expect(body).toContain('GET /api/items');
		expect(body).toContain('/responses');
		expect(body).toContain('Database schema parity');
		expect(body).toContain('users');
		expect(body).toContain('Behaviour parity');
		expect(body).toContain('login');
		expect(body).toContain('HTTP 200');
	});

	it('keeps the formatted JSON fallback for unknown shapes and partial payloads', () => {
		render(JobResult, { result: { passed: 4, failed: 0 } });
		expect(screen.getByTestId('job-result').textContent).toContain('No structured view matches');
		expect(screen.getByTestId('raw-json').textContent).toContain('"passed": 4');
	});

	it('renders malformed nested entries without crashing', () => {
		render(JobResult, {
			result: {
				status: 'succeeded',
				schema: 'coding.graph/1',
				nodes: [null, { id: 'n1' }],
				edges: ['bad'],
				files_parsed: null,
				digest: 123,
			},
		});
		expect(screen.getByTestId('intelligence-result')).toBeTruthy();
		expect(screen.getByTestId('intelligence-result').textContent).toContain('Code graph');
	});
});
