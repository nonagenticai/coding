import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import GraphView from '../../src/lib/projects/graph-view.svelte';
import ArchitecturePanel from '../../src/lib/projects/architecture-panel.svelte';
import GraphPage from '../../src/routes/projects/[id]/graph/+page.svelte';
import InsightsPage from '../../src/routes/projects/[id]/insights/+page.svelte';
import type { ProjectGraphResponse, ProjectMeta, ProjectStatsResponse } from '../../src/lib/api/types';
import type { ArchitectureBundle, NormalizedArchitecture } from '../../src/lib/projects/architecture';

vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
	invalidateAll: vi.fn(async () => {}),
}));

afterEach(cleanup);

const project: ProjectMeta = {
	id: 'p-1',
	name: 'Console',
	created_at: '2026-12-17T10:00:00Z',
	updated_at: '2026-12-17T10:00:00Z',
	repos: [
		{
			workspace_id: 'ws-api',
			name: 'api',
			position: 0,
			revision: 1,
			files: 2,
			bytes: 120,
			base_kind: 'upload',
		},
	],
};

const smallGraph: ProjectGraphResponse = {
	schema: 'coding.project_graph/1',
	graph: {
		schema: 'coding.graph/1',
		files_parsed: 1,
		files_skipped: 0,
		truncated: false,
		digest: 'graphdigest123456',
		unsupported: [{ path: 'README.md', language: 'Markdown' }],
		nodes: [
			{
				id: 'api:file:src/main.rs',
				kind: 'file',
				name: 'main.rs',
				path: 'src/main.rs',
				language: 'Rust',
				attrs: { repo: 'api' },
			},
			{
				id: 'api:symbol:src/main.rs#run:function',
				kind: 'symbol',
				name: 'run',
				qualified: 'run',
				path: 'src/main.rs',
				language: 'Rust',
				start_line: 3,
				end_line: 5,
				signature: 'pub fn run()',
				attrs: { repo: 'api', symbol_kind: 'function' },
			},
			{
				id: 'api:module:',
				kind: 'module',
				name: '(root)',
				attrs: { repo: 'api' },
			},
		],
		edges: [
			{
				from: 'api:file:src/main.rs',
				to: 'api:symbol:src/main.rs#run:function',
				kind: 'contains',
				confidence: 'resolved',
				path: 'src/main.rs',
				line: 3,
			},
		],
	},
	repos: [
		{
			repo: 'api',
			files_parsed: 1,
			files_skipped: 0,
			truncated: false,
			digest: 'graphdigest123456',
		},
	],
	errors: [],
	truncated: false,
};

const architectureBundle: ArchitectureBundle = {
	schema: 'coding.architecture/1',
	components: [
		{
			id: 'module:crates/svc',
			name: 'crates/svc',
			path: 'crates/svc',
			kind: 'component',
			languages: ['Rust'],
			files: 2,
			symbols: 3,
			dependencies: ['module:shared'],
		},
		{
			id: 'module:shared',
			name: 'shared',
			path: 'shared',
			kind: 'directory',
			languages: ['Rust'],
			files: 1,
			symbols: 1,
			dependencies: [],
		},
	],
	interfaces: [
		{
			id: 'route:GET:/api/items',
			kind: 'http',
			method: 'GET',
			route: '/api/items',
			framework: 'axum',
			handler: 'list_items',
			component: 'module:crates/svc',
			file: 'crates/svc/src/routes.rs',
			line: 3,
		},
	],
	data: [
		{
			id: 'table:items',
			name: 'items',
			columns: [{ name: 'id', type_hint: 'UUID' }],
			file: 'migrations/0001.sql',
			line: 1,
			source: 'sql_migration',
		},
	],
	external_dependencies: [
		{
			id: 'dependency:cargo:serde',
			name: 'serde',
			ecosystem: 'cargo',
			manifest: 'crates/svc/Cargo.toml',
		},
	],
	integrations: [
		{
			id: 'env:DATABASE_URL:crates/svc/src/main.rs:3',
			kind: 'env_var',
			name: 'DATABASE_URL',
			file: 'crates/svc/src/main.rs',
			line: 3,
		},
	],
	entrypoints: [
		{
			id: 'route:GET:/api/items',
			name: 'GET /api/items',
			kind: 'route',
			file: 'crates/svc/src/routes.rs',
			line: 3,
		},
	],
	dependency_edges: [{ from: 'module:crates/svc', to: 'module:shared' }],
	digest: 'archdigest123456',
};

const architecture: NormalizedArchitecture = {
	schema: 'coding.project_architecture/1',
	repos: [{ repo: 'api', bundle: architectureBundle }],
	errors: [],
};

const stats: ProjectStatsResponse = {
	schema: 'coding.project_stats/1',
	truncated: false,
	errors: [],
	combined: {
		files: 2,
		bytes: 120,
		languages: { Rust: { files: 2, bytes: 120 } },
		nodes: 5,
		edges: 3,
		nodes_by_kind: { symbol: 2, file: 3 },
		edges_by_kind: { calls: 3 },
		density: 0.15,
		top_in_degree: [{ id: 'api:sym', name: 'run', kind: 'symbol', repo: 'api', degree: 2 }],
		top_out_degree: [{ id: 'api:file', name: 'main.rs', kind: 'file', repo: 'api', degree: 2 }],
	},
	repos: [
		{
			repo: 'api',
			files: 2,
			bytes: 120,
			languages: { Rust: { files: 2, bytes: 120 } },
			nodes: 5,
			edges: 3,
			nodes_by_kind: { symbol: 2, file: 3 },
			edges_by_kind: { calls: 3 },
			density: 0.15,
			top_in_degree: [],
			top_out_degree: [],
		},
	],
};

describe('GraphView', () => {
	it('renders the small graph, inspector details and jump-to-source link', async () => {
		render(GraphView, { project, response: smallGraph, error: null });
		expect(screen.getByTestId('graph-summary').textContent).toContain('Showing');
		expect(screen.getByTestId('graph-canvas')).toBeTruthy();
		expect(screen.getByTestId('graph-inspector-empty')).toBeTruthy();
		expect(document.body.textContent).toContain('README.md');
		expect(document.body.textContent).toContain('graphdigest12345');

		const node = screen.getByRole('button', { name: /symbol run in api/i });
		await fireEvent.click(node);
		expect(screen.getByTestId('graph-inspector').textContent).toContain('pub fn run()');
		expect(screen.getByTestId('graph-inspector').textContent).toContain('lines 3–5');
		const link = screen.getByTestId('graph-source-link');
		expect(link.getAttribute('href')).toBe('/projects/p-1/files?path=src%2Fmain.rs&workspace=ws-api');

		const edgeButtons = screen.getAllByRole('button', { name: /Inspect contains edge/ });
		await fireEvent.click(edgeButtons[0]!);
		expect(screen.getByTestId('graph-inspector').textContent).toContain('Selected edge');
		expect(screen.getByTestId('graph-inspector').textContent).toContain('main.rs');
	});

	it('reports per-repo failures and truncation visibly', () => {
		render(GraphView, {
			project,
			response: {
				...smallGraph,
				truncated: true,
				errors: [{ repo: 'broken', error: 'workspace_not_found' }],
			},
			error: null,
		});
		const text = document.body.textContent ?? '';
		expect(text).toContain('Some repositories could not be included in the graph');
		expect(text).toContain('workspace_not_found');
		expect(text).toContain('Combined graph truncated');
	});

	it('opens large graphs clustered and drills into a bounded detail view', async () => {
		const nodes = Array.from({ length: 301 }, (_, index) => ({
			id: `big:symbol:${index}`,
			kind: 'symbol',
			name: `fn_${index}`,
			attrs: { repo: 'big' },
		}));
		render(GraphView, {
			project,
			response: {
				schema: 'coding.project_graph/1',
				graph: {
					schema: 'coding.graph/1',
					files_parsed: 1,
					files_skipped: 0,
					truncated: false,
					digest: 'd',
					nodes,
					edges: [],
				},
				repos: [],
				errors: [],
				truncated: false,
			},
			error: null,
		});
		expect(screen.getByTestId('graph-clusters')).toBeTruthy();
		expect(document.body.textContent).toContain('Large graph: clustered view is the initial view');
		const open = screen.getByRole('button', { name: /Open cluster big in detail view/i });
		await fireEvent.click(open);
		expect(screen.getByTestId('graph-canvas')).toBeTruthy();
		expect(document.body.textContent).toContain('Detail view is bounded');
		expect(document.body.textContent).toContain('highest-degree nodes');
	});

	it('filters by repo, kind and search text', async () => {
		render(GraphView, { project, response: smallGraph, error: null });
		const search = screen.getByLabelText('Search nodes');
		await fireEvent.input(search, { target: { value: 'run' } });
		expect(screen.getByTestId('graph-summary').textContent).toContain('1');
		expect(screen.queryByRole('button', { name: /file main.rs in api/i })).toBeNull();
		expect(screen.getByRole('button', { name: /symbol run in api/i })).toBeTruthy();
	});
});

describe('ArchitecturePanel and project pages', () => {
	it('renders architecture components, boundaries and the honest rule-validation gap', () => {
		render(ArchitecturePanel, {
			response: architecture,
			error: null,
			projectId: 'p-1',
			repos: project.repos ?? [],
		});
		const text = document.body.textContent ?? '';
		expect(text).toContain('Rule validation not computed');
		expect(text).toContain('No architecture rules report');
		expect(text).toContain('crates/svc');
		expect(text).toContain('/api/items');
		expect(text).toContain('GET');
		expect(text).toContain('items');
		expect(text).toContain('DATABASE_URL');
		expect(text).toContain('serde');
		const links = screen.getAllByRole('link', { name: 'crates/svc/src/routes.rs:3' });
		expect(links.length).toBeGreaterThan(0);
		expect(links[0]?.getAttribute('href')).toBe(
			'/projects/p-1/files?path=crates%2Fsvc%2Fsrc%2Froutes.rs&workspace=ws-api',
		);
	});

	it('renders computed pass/fail/not_computed rule outcomes with offending details', () => {
		const withRules: NormalizedArchitecture = {
			schema: 'coding.project_architecture/1',
			repos: [
				{
					repo: 'api',
					bundle: {
						...architectureBundle,
						rules: {
							schema: 'coding.architecture_rules/1',
							method: 'import-edge evaluation',
							graph_digest: 'graphdigest',
							graph_truncated: false,
							rules: [
								{
									index: 0,
									name: 'no-b-to-a',
									kind: 'no_import',
									status: 'fail',
									unit: 'module',
									checked_edges: 9,
									offending_total: 1,
									offending_edges: [
										{
											from: 'b',
											to: 'a',
											path: 'b/src/b.rs',
											line: 3,
										},
									],
									violating_units: ['b'],
									cycles: [],
									truncated: false,
								},
								{
									index: 1,
									name: 'layers',
									kind: 'layers',
									status: 'pass',
									unit: 'module',
									checked_edges: 9,
									offending_total: 0,
									offending_edges: [],
									violating_units: [],
									cycles: [],
									truncated: false,
								},
								{
									index: 2,
									name: 'no-cycles',
									kind: 'no_cycles',
									status: 'not_computed',
									reason: 'no applicable import edges',
									unit: 'module',
									checked_edges: 0,
									offending_total: 0,
									offending_edges: [],
									violating_units: [],
									cycles: [],
									truncated: false,
								},
							],
							passed: 1,
							failed: 1,
							not_computed: 1,
							offending_total: 1,
							truncated: false,
							digest: 'rulesdigest',
						},
					},
				},
			],
			errors: [],
		};
		render(ArchitecturePanel, {
			response: withRules,
			error: null,
			projectId: 'p-1',
			repos: project.repos ?? [],
		});
		const text = document.body.textContent ?? '';
		expect(screen.getByTestId('architecture-rules-api')).toBeTruthy();
		expect(text).toContain('Rule validation failed');
		expect(text).not.toContain('Rule validation not computed');
		expect(text).toContain('no-b-to-a');
		expect(text).toContain('layers');
		expect(text).toContain('no-cycles');
		expect(text).toContain('not computed');
		expect(text).toContain('b → a');
		expect(text).toContain('b/src/b.rs:3');
		expect(text).toContain('no applicable import edges');
		expect(text).toContain('Units: b');
	});

	it('switches the graph page between graph and architecture tabs', async () => {
		render(GraphPage, {
			data: {
				project,
				graph: smallGraph,
				graphError: null,
				architecture,
				architectureError: null,
			},
		});
		expect(screen.getByTestId('graph-canvas')).toBeTruthy();
		await fireEvent.click(screen.getByTestId('graph-tab-architecture'));
		expect(document.body.textContent).toContain('Rule validation not computed');
		expect(screen.queryByTestId('graph-canvas')).toBeNull();
	});

	it('renders insights stats detail, future-wave placeholders and architecture rules', () => {
		render(InsightsPage, {
			data: {
				project,
				stats,
				statsError: null,
				architecture,
				architectureError: null,
			},
		});
		const text = document.body.textContent ?? '';
		expect(text).toContain('Language mix');
		expect(text).toContain('Graph composition');
		expect(text).toContain('Highest in-degree');
		expect(text).toContain('Largest files not reported');
		expect(text).toContain('Rule validation not computed');
		expect(text).toContain('Analyses');
		expect(text).toContain('Validation');
		expect(text).toContain('Security');
		expect(text).toContain('Contracts');
		expect(text).toContain('Testing & quality');
		expect(text).toContain('Rust');
	});
});
