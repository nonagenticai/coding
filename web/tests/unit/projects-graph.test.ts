import { describe, expect, it } from 'vitest';
import {
	ANALYSIS_KINDS,
	CLUSTER_THRESHOLD,
	EDGE_KIND_ORDER,
	MAX_RENDER_EDGES,
	MAX_RENDER_NODES,
	NODE_KIND_ORDER,
	boundForRender,
	buildClusters,
	clusterKey,
	edgeKey,
	edgeKindOptions,
	edgePath,
	filterEdges,
	filterNodes,
	incidentEdges,
	initialViewMode,
	layoutEdges,
	layoutGraph,
	layoutNodeMap,
	lineRange,
	nodeKindOptions,
	nodeRepo,
	nodeSearchText,
	normalizeProjectGraph,
	repoOptions,
	shortLabel,
	sourceFileHref,
	type GraphViewEdge,
	type GraphViewNode,
} from '../../src/lib/projects/graph';
import { buildProjectArchitectureRequest, buildProjectGraphRequest } from '../../src/lib/projects/graph-api';
import type { GraphEdge, GraphNode, ProjectGraphResponse } from '../../src/lib/api/types';

function viewNode(overrides: Partial<GraphViewNode> & Pick<GraphViewNode, 'id'>): GraphViewNode {
	return {
		...overrides,
		kind: overrides.kind ?? 'symbol',
		name: overrides.name ?? overrides.id,
		repo: overrides.repo ?? 'api',
		degree: overrides.degree ?? 0,
	};
}

function viewEdge(overrides: Partial<GraphViewEdge> & Pick<GraphViewEdge, 'from' | 'to'>): GraphViewEdge {
	return {
		...overrides,
		kind: overrides.kind ?? 'calls',
		repo: overrides.repo ?? 'api',
		crossRepo: overrides.crossRepo ?? false,
	};
}

const rawNode = (overrides: Partial<GraphNode> & Pick<GraphNode, 'id'>): GraphNode => ({
	...overrides,
	kind: overrides.kind ?? 'symbol',
	name: overrides.name ?? overrides.id,
});

const rawEdge = (overrides: Partial<GraphEdge> & Pick<GraphEdge, 'from' | 'to'>): GraphEdge => ({
	...overrides,
	kind: overrides.kind ?? 'calls',
	confidence: overrides.confidence ?? 'syntactic',
});

describe('normalizeProjectGraph', () => {
	it('normalises nodes, edges, repo attrs, degree and cross-repo flags', () => {
		const response: ProjectGraphResponse = {
			schema: 'coding.project_graph/1',
			graph: {
				schema: 'coding.graph/1',
				files_parsed: 7,
				files_skipped: 2,
				truncated: false,
				digest: 'abc123',
				unsupported: [{ path: 'docs/readme.md', language: 'Markdown' }],
				nodes: [
					rawNode({
						id: 'api:file:src/main.rs',
						kind: 'file',
						name: 'main.rs',
						path: 'src/main.rs',
						language: 'Rust',
						attrs: { repo: 'api' },
					}),
					rawNode({
						id: 'api:symbol:src/main.rs#run:function',
						kind: 'symbol',
						name: 'run',
						qualified: 'run',
						path: 'src/main.rs',
						start_line: 4,
						end_line: 9,
						signature: 'pub fn run()',
						attrs: { repo: 'api', symbol_kind: 'function' },
					}),
					rawNode({ id: 'lib:module:', kind: 'module', name: 'lib' }),
					rawNode({ id: 'plain', kind: 'file', name: 'plain' }),
				],
				edges: [
					rawEdge({
						from: 'api:file:src/main.rs',
						to: 'api:symbol:src/main.rs#run:function',
						kind: 'contains',
						path: 'src/main.rs',
						line: 4,
					}),
					rawEdge({
						from: 'api:symbol:src/main.rs#run:function',
						to: 'lib:module:',
						kind: 'imports',
						confidence: 'resolved',
					}),
					// duplicates are collapsed
					rawEdge({
						from: 'api:file:src/main.rs',
						to: 'api:symbol:src/main.rs#run:function',
						kind: 'contains',
						path: 'src/main.rs',
						line: 4,
					}),
				],
			},
			repos: [
				{
					repo: 'api',
					files_parsed: 5,
					files_skipped: 1,
					truncated: false,
					digest: 'api-digest',
				},
				{ repo: 'lib', files_parsed: 2, files_skipped: 1, truncated: true, digest: 'lib-digest' },
			],
			errors: [{ repo: 'broken', error: 'workspace_not_found' }],
			truncated: false,
		};

		const normalized = normalizeProjectGraph(response);
		expect(normalized.schema).toBe('coding.project_graph/1');
		expect(normalized.filesParsed).toBe(7);
		expect(normalized.filesSkipped).toBe(2);
		expect(normalized.digest).toBe('abc123');
		expect(normalized.truncated).toBe(false);
		expect(normalized.unsupported).toEqual([{ path: 'docs/readme.md', language: 'Markdown' }]);
		expect(normalized.errors).toEqual([{ repo: 'broken', error: 'workspace_not_found' }]);
		expect(normalized.repos).toHaveLength(2);
		expect(normalized.repos[1]?.truncated).toBe(true);

		expect(normalized.nodes.map((n) => [n.id, n.repo, n.degree])).toEqual([
			['api:file:src/main.rs', 'api', 1],
			['api:symbol:src/main.rs#run:function', 'api', 2],
			['lib:module:', 'lib', 1],
			['plain', '', 0],
		]);
		expect(normalized.edges).toHaveLength(2);
		expect(normalized.edges[0]).toMatchObject({
			kind: 'contains',
			repo: 'api',
			crossRepo: false,
			path: 'src/main.rs',
			line: 4,
		});
		expect(normalized.edges[1]).toMatchObject({
			kind: 'imports',
			repo: 'api',
			crossRepo: true,
		});
	});

	it('derives repo from the namepaced id when attrs.repo is absent and drops malformed entries', () => {
		const normalized = normalizeProjectGraph({
			schema: 'coding.project_graph/1',
			graph: {
				nodes: [
					rawNode({ id: 'svc:file:src/a.rs', kind: 'file', name: 'a.rs' }),
					{ id: '', kind: 'file', name: 'bad' },
					{ id: 'no-namespace', kind: 'file' },
					'not an object',
				],
				edges: [rawEdge({ from: 'svc:file:src/a.rs', to: 'svc:file:src/a.rs' }), { from: 'a', to: 'b' }],
				truncated: true,
			},
			repos: [{ repo: '' }, { files_parsed: 1 }, 'x'],
			errors: [{ repo: 'r' }, { error: 'missing repo' }],
			truncated: false,
		});
		expect(normalized.nodes).toHaveLength(1);
		expect(normalized.nodes[0]?.repo).toBe('svc');
		expect(normalized.edges).toHaveLength(1);
		expect(normalized.truncated).toBe(true);
		expect(normalized.repos).toEqual([]);
		expect(normalized.errors).toEqual([]);
	});

	it('returns an empty structure for null or non-object responses', () => {
		const empty = normalizeProjectGraph(null);
		expect(empty.nodes).toEqual([]);
		expect(empty.edges).toEqual([]);
		expect(empty.schema).toBeNull();
		expect(empty.truncated).toBe(false);
	});

	it('nodeRepo prefers attrs.repo and only decodes known inner id prefixes', () => {
		expect(nodeRepo({ id: 'a:b:file:x', attrs: { repo: 'repo:with:colon' } })).toBe('repo:with:colon');
		expect(nodeRepo({ id: 'web:file:src/app.ts' })).toBe('web');
		expect(nodeRepo({ id: 'web:table:users' })).toBe('web');
		expect(nodeRepo({ id: 'web:unknown:x' })).toBe('');
		expect(nodeRepo({ id: 'plain' })).toBe('');
	});
});

describe('filters and search', () => {
	const nodes = [
		viewNode({
			id: 'api:symbol:a',
			kind: 'symbol',
			name: 'handleRequest',
			qualified: 'Router.handleRequest',
			path: 'src/router.ts',
			language: 'TypeScript',
			repo: 'api',
			attrs: { symbol_kind: 'method' },
		}),
		viewNode({
			id: 'api:file:b',
			kind: 'file',
			name: 'main.rs',
			path: 'src/main.rs',
			language: 'Rust',
			repo: 'api',
		}),
		viewNode({
			id: 'web:symbol:c',
			kind: 'symbol',
			name: 'render',
			path: 'src/page.svelte',
			repo: 'web',
		}),
	];
	const edges = [
		viewEdge({ from: 'api:file:b', to: 'api:symbol:a', kind: 'contains' }),
		viewEdge({ from: 'api:symbol:a', to: 'web:symbol:c', kind: 'imports', crossRepo: true }),
		viewEdge({ from: 'web:symbol:c', to: 'missing:node:x', kind: 'calls' }),
	];

	it('filters nodes by repo, kind and free-text search across fields and attrs', () => {
		expect(filterNodes(nodes, { repo: 'api' }).map((n) => n.id)).toEqual(['api:symbol:a', 'api:file:b']);
		expect(filterNodes(nodes, { nodeKind: 'symbol' }).map((n) => n.id)).toEqual([
			'api:symbol:a',
			'web:symbol:c',
		]);
		expect(filterNodes(nodes, { search: '  ROUTER ' }).map((n) => n.id)).toEqual(['api:symbol:a']);
		expect(filterNodes(nodes, { search: 'method' }).map((n) => n.id)).toEqual(['api:symbol:a']);
		expect(filterNodes(nodes, { search: 'page.svelte' }).map((n) => n.id)).toEqual(['web:symbol:c']);
		expect(filterNodes(nodes, { repo: 'api', nodeKind: 'file', search: 'rust' })).toHaveLength(1);
		expect(filterNodes(nodes, { search: 'nothing-matches' })).toEqual([]);
		expect(nodeSearchText(nodes[0]!)).toContain('router.handlerequest');
	});

	it('filters edges to visible endpoints and optional edge kind', () => {
		const ids = new Set(nodes.map((n) => n.id));
		expect(filterEdges(edges, ids).map((e) => e.kind)).toEqual(['contains', 'imports']);
		expect(filterEdges(edges, ids, 'imports')).toHaveLength(1);
		expect(filterEdges(edges, new Set(['api:symbol:a']), 'contains')).toEqual([]);
		expect(filterEdges(edges, new Set(['web:symbol:c']), 'calls')).toEqual([]);
	});

	it('builds stable option lists', () => {
		expect(repoOptions(nodes)).toEqual(['api', 'web']);
		expect(repoOptions([viewNode({ id: 'x', repo: '' }), ...nodes])).toEqual(['api', 'web']);
		expect(nodeKindOptions(nodes)).toEqual(['file', 'symbol']);
		expect(nodeKindOptions([viewNode({ id: 'z', kind: 'custom' }), ...nodes])).toEqual([
			'file',
			'symbol',
			'custom',
		]);
		expect(edgeKindOptions(edges)).toEqual(['contains', 'imports', 'calls']);
		expect(NODE_KIND_ORDER).toContain('data_entity');
		expect(EDGE_KIND_ORDER).toContain('route_handler');
		expect(ANALYSIS_KINDS).toEqual(['cycles', 'coupling', 'routes', 'dead_code', 'boundaries']);
	});
});

describe('clustering and bounded render', () => {
	const nodes = [
		viewNode({ id: 'api:a', repo: 'api', kind: 'symbol', name: 'alpha', degree: 3 }),
		viewNode({ id: 'api:b', repo: 'api', kind: 'file', name: 'beta', degree: 2 }),
		viewNode({ id: 'api:c', repo: 'api', kind: 'symbol', name: 'gamma', degree: 1 }),
		viewNode({ id: 'api:d', repo: 'api', kind: 'symbol', name: 'delta', degree: 0 }),
		viewNode({ id: 'web:a', repo: 'web', kind: 'symbol', name: 'epsilon', degree: 4 }),
		viewNode({ id: 'web:b', repo: 'web', kind: 'test', name: 'zeta', degree: 1 }),
	];
	const edges = [
		viewEdge({ from: 'api:a', to: 'api:b', kind: 'contains' }),
		viewEdge({ from: 'api:a', to: 'api:c', kind: 'calls' }),
		viewEdge({ from: 'api:a', to: 'web:a', kind: 'imports', crossRepo: true, repo: 'api' }),
		viewEdge({ from: 'web:a', to: 'web:b', kind: 'tests', repo: 'web' }),
	];

	it('groups by repository with internal/external edge counts and top nodes', () => {
		const clusters = buildClusters(nodes, edges, 'repo');
		expect(clusters.map((c) => c.key)).toEqual(['api', 'web']);
		const [api, web] = clusters;
		expect(api).toMatchObject({
			label: 'api',
			nodes: 4,
			internalEdges: 2,
			externalEdges: 1,
		});
		expect(web).toMatchObject({ label: 'web', nodes: 2, internalEdges: 1, externalEdges: 1 });
		expect(api?.kinds).toEqual([
			{ kind: 'symbol', count: 3 },
			{ kind: 'file', count: 1 },
		]);
		expect(api?.topNodes).toEqual([
			{ id: 'api:a', name: 'alpha', kind: 'symbol', degree: 3 },
			{ id: 'api:b', name: 'beta', kind: 'file', degree: 2 },
			{ id: 'api:c', name: 'gamma', kind: 'symbol', degree: 1 },
		]);
	});

	it('groups by kind and labels unassigned repos honestly', () => {
		const byKind = buildClusters(nodes, edges, 'kind');
		expect(byKind.find((c) => c.key === 'symbol')?.nodes).toBe(4);
		expect(byKind.find((c) => c.key === 'test')?.nodes).toBe(1);
		const unassigned = buildClusters([viewNode({ id: 'x', repo: '' })], [], 'repo');
		expect(unassigned[0]?.label).toBe('(no repository)');
		expect(clusterKey(nodes[0]!, 'repo')).toBe('api');
	});

	it('opens large graphs in clustered view first', () => {
		expect(initialViewMode(0)).toBe('detail');
		expect(initialViewMode(CLUSTER_THRESHOLD)).toBe('detail');
		expect(initialViewMode(CLUSTER_THRESHOLD + 1)).toBe('clusters');
		expect(initialViewMode(5, 4)).toBe('clusters');
	});

	it('bounds render to the highest-degree nodes and edges between them', () => {
		const bounded = boundForRender(nodes, edges, 3, 2);
		expect(bounded.totalNodes).toBe(6);
		expect(bounded.totalEdges).toBe(4);
		expect(bounded.nodes).toHaveLength(3);
		expect(bounded.nodes.map((n) => n.id).sort()).toEqual(['api:a', 'api:b', 'web:a']);
		expect(bounded.nodesCapped).toBe(true);
		expect(bounded.edges.every((e) => bounded.nodes.some((n) => n.id === e.from))).toBe(true);
		expect(bounded.edges.length).toBeLessThanOrEqual(2);
		expect(bounded.nodes.map((n) => n.id)).toEqual(['api:b', 'api:a', 'web:a']);

		const small = boundForRender(nodes.slice(0, 2), edges.slice(0, 1));
		expect(small.nodesCapped).toBe(false);
		expect(small.edgesCapped).toBe(false);
		expect(MAX_RENDER_NODES).toBeGreaterThan(0);
		expect(MAX_RENDER_EDGES).toBeGreaterThan(0);

		const zero = boundForRender(nodes, edges, 0, 0);
		expect(zero.nodes).toEqual([]);
		expect(zero.edges).toEqual([]);
		expect(zero.nodesCapped).toBe(true);
	});
});

describe('layout and helpers', () => {
	const nodes = [
		viewNode({ id: 'api:sym', repo: 'api', kind: 'symbol', name: 'run', degree: 1 }),
		viewNode({ id: 'api:file', repo: 'api', kind: 'file', name: 'main.rs', degree: 1 }),
		viewNode({ id: 'web:sym', repo: 'web', kind: 'symbol', name: 'render', degree: 0 }),
	];
	const edges = [
		viewEdge({ from: 'api:file', to: 'api:sym', kind: 'contains' }),
		viewEdge({ from: 'api:sym', to: 'web:sym', kind: 'imports', crossRepo: true }),
		viewEdge({ from: 'api:sym', to: 'missing', kind: 'calls' }),
	];

	it('lays out one band per repository deterministically within bounds', () => {
		const first = layoutGraph(nodes);
		const second = layoutGraph([...nodes].reverse());
		expect(first).toEqual(second);
		expect(first.bands.map((b) => b.repo)).toEqual(['api', 'web']);
		expect(first.nodes).toHaveLength(3);
		const positions = new Set(first.nodes.map((n) => `${n.x},${n.y}`));
		expect(positions.size).toBe(3);
		for (const item of first.nodes) {
			const band = first.bands.find((b) => b.repo === item.node.repo);
			expect(band).toBeTruthy();
			expect(item.x).toBeGreaterThanOrEqual(band!.x);
			expect(item.x).toBeLessThanOrEqual(band!.x + band!.width);
			expect(item.y).toBeGreaterThanOrEqual(band!.y);
			expect(item.y).toBeLessThanOrEqual(band!.y + band!.height);
			expect(item.y).toBeLessThanOrEqual(first.height);
		}
		expect(first.height).toBeLessThanOrEqual(1000);
		expect(layoutGraph([])).toEqual({ width: 0, height: 0, nodes: [], bands: [] });
	});

	it('builds edge paths and skips edges whose endpoints are not laid out', () => {
		const layout = layoutGraph(nodes, { columns: 2 });
		const map = layoutNodeMap(layout);
		expect(map.size).toBe(3);
		const rendered = layoutEdges(layout, edges);
		expect(rendered).toHaveLength(2);
		const first = rendered[0]!;
		expect(first.d).toBe(edgePath(first.from, first.to));
		expect(first.d).toMatch(/^M [\d.]+ [\d.]+ L [\d.]+ [\d.]+$/);
		expect(rendered.map((e) => e.key)).toEqual(edges.slice(0, 2).map((e) => edgeKey(e)));
	});

	it('derives incident edges, line ranges, truncated labels and source links', () => {
		const normalizedEdges = edges.map((e) => ({ ...e }));
		const incident = incidentEdges(normalizedEdges, 'api:sym');
		expect(incident.incoming.map((e) => e.from)).toEqual(['api:file']);
		expect(incident.outgoing.map((e) => e.to)).toEqual(['missing', 'web:sym']);

		expect(lineRange(4, 9)).toBe('lines 4–9');
		expect(lineRange(4, 4)).toBe('line 4');
		expect(lineRange(4)).toBe('line 4');
		expect(lineRange(null)).toBe('');

		expect(shortLabel('short')).toBe('short');
		expect(shortLabel('a-very-long-symbol-name', 10)).toBe('a-very-lo…');
		expect(shortLabel('abcdef', 1)).toBe('…');

		expect(sourceFileHref('p-1', [{ name: 'api', workspace_id: 'ws-api' }], 'api', 'src/main.rs')).toBe(
			'/projects/p-1/files?path=src%2Fmain.rs&workspace=ws-api',
		);
		expect(sourceFileHref('p-1', [{ name: 'api', workspace_id: 'ws-api' }], 'other', 'a.ts')).toBe(
			'/projects/p-1/files?path=a.ts',
		);
		expect(sourceFileHref('a b', null, null, 'x y.ts')).toBe('/projects/a%20b/files?path=x+y.ts');
	});

	it('edgeKey distinguishes path and line and is stable', () => {
		const base = edgeKey({ from: 'a', to: 'b', kind: 'calls' });
		expect(edgeKey({ from: 'a', to: 'b', kind: 'calls' })).toBe(base);
		expect(edgeKey({ from: 'a', to: 'b', kind: 'calls', path: 'x', line: 1 })).not.toBe(base);
		expect(edgeKey({ from: 'a', to: 'b', kind: 'calls', path: 'x', line: 2 })).not.toBe(
			edgeKey({ from: 'a', to: 'b', kind: 'calls', path: 'x', line: 1 }),
		);
	});
});

describe('request payload builders', () => {
	it('omits empty scope arrays and copies provided filters', () => {
		expect(buildProjectGraphRequest('p-1')).toEqual({ id: 'p-1' });
		expect(
			buildProjectGraphRequest('p-1', {
				include: [],
				exclude: [],
				languages: [],
			}),
		).toEqual({ id: 'p-1' });
		const include = ['src/**'];
		const body = buildProjectGraphRequest('p-1', { include, exclude: ['tests/**'], languages: ['rust'] }, [
			'cycles',
			'boundaries',
		]);
		expect(body).toEqual({
			id: 'p-1',
			include: ['src/**'],
			exclude: ['tests/**'],
			languages: ['rust'],
			analyses: ['cycles', 'boundaries'],
		});
		include.push('other');
		expect(body.include).toEqual(['src/**']);
	});

	it('builds the architecture request with only the id and non-empty scope fields', () => {
		expect(buildProjectArchitectureRequest('p-2')).toEqual({ id: 'p-2' });
		expect(buildProjectArchitectureRequest('p-2', { languages: ['python'], exclude: [] })).toEqual({
			id: 'p-2',
			languages: ['python'],
		});
	});
});
