// Pure derivations over the `POST /api/projects/graph` response (`coding.project_graph/1`):
// response normalisation, repo/kind/search filters, clustering, bounded-render selection,
// deterministic layout coordinates, and jump-to-source links.

import type { GraphEdge, GraphNode, ProjectRepo, ProjectRepoError, ProjectRepoStatus } from '$lib/api/types';
import { projectPath } from './model';

/** Filtered graphs larger than this open in the clustered view first. */
export const CLUSTER_THRESHOLD = 300;
/** Most nodes drawn in the detail SVG at once (bounded render). */
export const MAX_RENDER_NODES = 240;
/** Most edges drawn in the detail SVG at once (bounded render). */
export const MAX_RENDER_EDGES = 2000;
/** Node radius in the layout viewBox units. */
export const NODE_RADIUS = 7;

/** Backend node kinds (`NodeKind` in src/intelligence/mod.rs), in display order. */
export const NODE_KIND_ORDER = [
	'module',
	'file',
	'symbol',
	'test',
	'route',
	'scenario',
	'data_entity',
	'dependency',
] as const;

/** Backend edge kinds (`EdgeKind` in src/intelligence/mod.rs), in display order. */
export const EDGE_KIND_ORDER = [
	'contains',
	'imports',
	'calls',
	'extends',
	'implements',
	'tests',
	'verifies',
	'route_handler',
	'uses',
] as const;

/** Analysis names accepted by `POST /api/projects/graph` (validated by the backend). */
export const ANALYSIS_KINDS = ['cycles', 'coupling', 'routes', 'dead_code', 'boundaries'] as const;

const INNER_ID_RE = /^(module|file|symbol|test|route|scenario|table|dependency|entrypoint):/;

function asRecord(value: unknown): Record<string, unknown> | null {
	return value !== null && typeof value === 'object' && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

const str = (value: unknown): string => (typeof value === 'string' ? value : '');
const strArray = (value: unknown): string[] =>
	Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
const finiteNumber = (value: unknown): number | undefined =>
	typeof value === 'number' && Number.isFinite(value) ? value : undefined;

export interface UnsupportedFile {
	path: string;
	language: string;
}

export interface GraphViewNode extends GraphNode {
	/** Repository this node belongs to (from `attrs.repo`, or decoded from the namespaced id). */
	repo: string;
	/** Total incident edge count in the normalised edge list. */
	degree: number;
}

export interface GraphViewEdge extends GraphEdge {
	/** Repository of the edge's source node. */
	repo: string;
	/** True when source and target nodes belong to different repositories. */
	crossRepo: boolean;
}

export interface NormalizedGraph {
	schema: string | null;
	nodes: GraphViewNode[];
	edges: GraphViewEdge[];
	filesParsed: number;
	filesSkipped: number;
	truncated: boolean;
	unsupported: UnsupportedFile[];
	digest: string;
	repos: ProjectRepoStatus[];
	errors: ProjectRepoError[];
}

function normalizeNode(raw: unknown): GraphNode | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const id = str(rec.id);
	const kind = str(rec.kind);
	const name = str(rec.name);
	if (!id || !kind || !name) return null;
	const node: GraphNode = { id, kind, name };
	const qualified = str(rec.qualified);
	if (qualified) node.qualified = qualified;
	const path = str(rec.path);
	if (path) node.path = path;
	const language = str(rec.language);
	if (language) node.language = language;
	const startLine = finiteNumber(rec.start_line);
	if (startLine !== undefined) node.start_line = startLine;
	const endLine = finiteNumber(rec.end_line);
	if (endLine !== undefined) node.end_line = endLine;
	const signature = str(rec.signature);
	if (signature) node.signature = signature;
	const attrsRaw = asRecord(rec.attrs);
	if (attrsRaw) {
		const attrs: Record<string, string> = {};
		for (const [key, value] of Object.entries(attrsRaw)) {
			if (typeof value === 'string') attrs[key] = value;
		}
		if (Object.keys(attrs).length > 0) node.attrs = attrs;
	}
	return node;
}

function normalizeEdge(raw: unknown): GraphEdge | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const from = str(rec.from);
	const to = str(rec.to);
	const kind = str(rec.kind);
	if (!from || !to || !kind) return null;
	const edge: GraphEdge = { from, to, kind };
	const confidence = str(rec.confidence);
	if (confidence) edge.confidence = confidence;
	const path = str(rec.path);
	if (path) edge.path = path;
	const line = finiteNumber(rec.line);
	if (line !== undefined) edge.line = line;
	return edge;
}

/** The repository a merged node belongs to: `attrs.repo` first, then the id namespace prefix. */
export function nodeRepo(node: Pick<GraphNode, 'id' | 'attrs'>): string {
	const attrRepo = node.attrs?.repo;
	if (typeof attrRepo === 'string' && attrRepo.trim()) return attrRepo.trim();
	const index = node.id.indexOf(':');
	if (index > 0 && INNER_ID_RE.test(node.id.slice(index + 1))) return node.id.slice(0, index);
	return '';
}

/** Stable, collision-free identity for an edge (the graph document has no edge id). */
export function edgeKey(edge: Pick<GraphEdge, 'from' | 'to' | 'kind'> & Partial<GraphEdge>): string {
	return JSON.stringify([edge.from, edge.to, edge.kind, edge.path ?? null, edge.line ?? null]);
}

/** Leniently normalise a `POST /api/projects/graph` response. Malformed entries are dropped. */
export function normalizeProjectGraph(raw: unknown): NormalizedGraph {
	const root = asRecord(raw);
	const graphRec = asRecord(root?.graph);

	const nodes: GraphNode[] = [];
	const seenNodes = new Set<string>();
	for (const item of Array.isArray(graphRec?.nodes) ? graphRec.nodes : []) {
		const node = normalizeNode(item);
		if (node && !seenNodes.has(node.id)) {
			seenNodes.add(node.id);
			nodes.push(node);
		}
	}

	const edges: GraphEdge[] = [];
	const seenEdges = new Set<string>();
	for (const item of Array.isArray(graphRec?.edges) ? graphRec.edges : []) {
		const edge = normalizeEdge(item);
		if (!edge) continue;
		const key = edgeKey(edge);
		if (!seenEdges.has(key)) {
			seenEdges.add(key);
			edges.push(edge);
		}
	}

	const viewNodes: GraphViewNode[] = nodes.map((node) => ({
		...node,
		repo: nodeRepo(node),
		degree: 0,
	}));
	const nodeById = new Map(viewNodes.map((node) => [node.id, node]));
	const viewEdges: GraphViewEdge[] = [];
	for (const edge of edges) {
		const fromNode = nodeById.get(edge.from);
		const toNode = nodeById.get(edge.to);
		const fromRepo = fromNode ? fromNode.repo : nodeRepo({ id: edge.from });
		const toRepo = toNode ? toNode.repo : nodeRepo({ id: edge.to });
		viewEdges.push({
			...edge,
			repo: fromRepo,
			crossRepo: fromRepo !== '' && toRepo !== '' && fromRepo !== toRepo,
		});
		if (fromNode) fromNode.degree += 1;
		if (toNode) toNode.degree += 1;
	}

	const repos: ProjectRepoStatus[] = [];
	for (const item of Array.isArray(root?.repos) ? root.repos : []) {
		const rec = asRecord(item);
		const repo = str(rec?.repo);
		if (!rec || !repo) continue;
		repos.push({
			repo,
			files_parsed: finiteNumber(rec.files_parsed) ?? 0,
			files_skipped: finiteNumber(rec.files_skipped) ?? 0,
			truncated: rec.truncated === true,
			digest: str(rec.digest),
		});
	}

	const errors: ProjectRepoError[] = [];
	for (const item of Array.isArray(root?.errors) ? root.errors : []) {
		const rec = asRecord(item);
		const repo = str(rec?.repo);
		const message = str(rec?.error);
		if (repo && message) errors.push({ repo, error: message });
	}

	const unsupported: UnsupportedFile[] = [];
	for (const item of Array.isArray(graphRec?.unsupported) ? graphRec.unsupported : []) {
		const rec = asRecord(item);
		const path = str(rec?.path);
		if (!rec || !path) continue;
		unsupported.push({ path, language: str(rec.language) });
	}

	const schema = str(root?.schema) || str(graphRec?.schema) || null;
	const digest = str(graphRec?.digest);
	return {
		schema,
		nodes: viewNodes,
		edges: viewEdges,
		filesParsed: finiteNumber(graphRec?.files_parsed) ?? 0,
		filesSkipped: finiteNumber(graphRec?.files_skipped) ?? 0,
		truncated: root?.truncated === true || graphRec?.truncated === true,
		unsupported,
		digest,
		repos,
		errors,
	};
}

// ── Filters and search ──

export interface GraphFilter {
	repo?: string;
	nodeKind?: string;
	edgeKind?: string;
	search?: string;
}

/** Lower-cased search text for one node: identity, names, path, kind, language and attrs. */
export function nodeSearchText(node: GraphNode): string {
	const parts = [node.id, node.kind, node.name, node.qualified ?? '', node.path ?? '', node.language ?? ''];
	if (node.attrs) {
		for (const [key, value] of Object.entries(node.attrs)) parts.push(key, value);
	}
	return parts.join(' ').toLowerCase();
}

export function filterNodes(nodes: GraphViewNode[], filter: GraphFilter = {}): GraphViewNode[] {
	const repo = filter.repo ?? '';
	const nodeKind = filter.nodeKind ?? '';
	const query = (filter.search ?? '').trim().toLowerCase();
	return nodes.filter((node) => {
		if (repo && node.repo !== repo) return false;
		if (nodeKind && node.kind !== nodeKind) return false;
		if (query && !nodeSearchText(node).includes(query)) return false;
		return true;
	});
}

/** Keep only edges whose endpoints are visible and, optionally, whose kind matches. */
export function filterEdges(
	edges: GraphViewEdge[],
	visibleNodeIds: ReadonlySet<string>,
	edgeKind = '',
): GraphViewEdge[] {
	return edges.filter(
		(edge) =>
			(!edgeKind || edge.kind === edgeKind) && visibleNodeIds.has(edge.from) && visibleNodeIds.has(edge.to),
	);
}

function sortKinds(present: Set<string>, order: readonly string[]): string[] {
	const known = order.filter((kind) => present.has(kind));
	const extra = [...present].filter((kind) => !order.includes(kind)).sort((a, b) => a.localeCompare(b));
	return [...known, ...extra];
}

export function repoOptions(nodes: GraphViewNode[]): string[] {
	const repos = new Set<string>();
	for (const node of nodes) if (node.repo) repos.add(node.repo);
	return [...repos].sort((a, b) => a.localeCompare(b));
}

export function nodeKindOptions(nodes: GraphViewNode[]): string[] {
	const kinds = new Set<string>();
	for (const node of nodes) kinds.add(node.kind);
	return sortKinds(kinds, NODE_KIND_ORDER);
}

export function edgeKindOptions(edges: GraphViewEdge[]): string[] {
	const kinds = new Set<string>();
	for (const edge of edges) kinds.add(edge.kind);
	return sortKinds(kinds, EDGE_KIND_ORDER);
}

// ── Clustering and bounded render ──

export type ClusterGroupBy = 'repo' | 'kind';

export interface GraphClusterKindCount {
	kind: string;
	count: number;
}

export interface GraphClusterTopNode {
	id: string;
	name: string;
	kind: string;
	degree: number;
}

export interface GraphCluster {
	key: string;
	label: string;
	groupBy: ClusterGroupBy;
	nodes: number;
	internalEdges: number;
	externalEdges: number;
	kinds: GraphClusterKindCount[];
	topNodes: GraphClusterTopNode[];
}

export function clusterKey(node: GraphViewNode, groupBy: ClusterGroupBy): string {
	return groupBy === 'repo' ? node.repo : node.kind;
}

/** Group visible nodes into clusters and count internal vs boundary edges. */
export function buildClusters(
	nodes: GraphViewNode[],
	edges: GraphViewEdge[],
	groupBy: ClusterGroupBy = 'repo',
): GraphCluster[] {
	const members = new Map<string, GraphViewNode[]>();
	const clusterOf = new Map<string, string>();
	for (const node of nodes) {
		const key = clusterKey(node, groupBy);
		clusterOf.set(node.id, key);
		const list = members.get(key);
		if (list) list.push(node);
		else members.set(key, [node]);
	}
	const internal = new Map<string, number>();
	const external = new Map<string, number>();
	for (const edge of edges) {
		const from = clusterOf.get(edge.from);
		const to = clusterOf.get(edge.to);
		if (from === undefined || to === undefined) continue;
		if (from === to) {
			internal.set(from, (internal.get(from) ?? 0) + 1);
		} else {
			external.set(from, (external.get(from) ?? 0) + 1);
			external.set(to, (external.get(to) ?? 0) + 1);
		}
	}
	const clusters: GraphCluster[] = [];
	for (const [key, list] of members) {
		const kindCounts = new Map<string, number>();
		for (const node of list) kindCounts.set(node.kind, (kindCounts.get(node.kind) ?? 0) + 1);
		const kinds = [...kindCounts.entries()]
			.map(([kind, count]) => ({ kind, count }))
			.sort((a, b) => b.count - a.count || a.kind.localeCompare(b.kind));
		const topNodes = [...list]
			.sort((a, b) => b.degree - a.degree || a.name.localeCompare(b.name) || a.id.localeCompare(b.id))
			.slice(0, 3)
			.map((node) => ({
				id: node.id,
				name: node.name,
				kind: node.kind,
				degree: node.degree,
			}));
		clusters.push({
			key,
			label: groupBy === 'repo' ? key || '(no repository)' : key,
			groupBy,
			nodes: list.length,
			internalEdges: internal.get(key) ?? 0,
			externalEdges: external.get(key) ?? 0,
			kinds,
			topNodes,
		});
	}
	return clusters.sort((a, b) => b.nodes - a.nodes || a.key.localeCompare(b.key));
}

export type GraphViewMode = 'clusters' | 'detail';

/** Clustered first when a large graph (> threshold nodes) is loaded. */
export function initialViewMode(nodeCount: number, threshold = CLUSTER_THRESHOLD): GraphViewMode {
	return nodeCount > threshold ? 'clusters' : 'detail';
}

export interface BoundedGraph {
	nodes: GraphViewNode[];
	edges: GraphViewEdge[];
	totalNodes: number;
	totalEdges: number;
	nodesCapped: boolean;
	edgesCapped: boolean;
}

function compareNodes(a: GraphViewNode, b: GraphViewNode): number {
	return (
		a.repo.localeCompare(b.repo) ||
		a.kind.localeCompare(b.kind) ||
		a.name.localeCompare(b.name) ||
		a.id.localeCompare(b.id)
	);
}

function compareEdges(a: GraphViewEdge, b: GraphViewEdge): number {
	return (
		a.from.localeCompare(b.from) ||
		a.to.localeCompare(b.to) ||
		a.kind.localeCompare(b.kind) ||
		(a.path ?? '').localeCompare(b.path ?? '') ||
		(a.line ?? 0) - (b.line ?? 0)
	);
}

/**
 * Pick at most `maxNodes` nodes (highest degree first) and `maxEdges` edges between them.
 * Returned nodes are re-sorted into a stable display order.
 */
export function boundForRender(
	nodes: GraphViewNode[],
	edges: GraphViewEdge[],
	maxNodes = MAX_RENDER_NODES,
	maxEdges = MAX_RENDER_EDGES,
): BoundedGraph {
	const nodeLimit = Math.max(0, maxNodes);
	const edgeLimit = Math.max(0, maxEdges);
	const picked = [...nodes]
		.sort(
			(a, b) =>
				b.degree - a.degree ||
				a.repo.localeCompare(b.repo) ||
				a.kind.localeCompare(b.kind) ||
				a.name.localeCompare(b.name) ||
				a.id.localeCompare(b.id),
		)
		.slice(0, nodeLimit);
	const pickedIds = new Set(picked.map((node) => node.id));
	const displayNodes = [...picked].sort(compareNodes);
	const eligibleEdges = edges.filter((edge) => pickedIds.has(edge.from) && pickedIds.has(edge.to));
	eligibleEdges.sort(compareEdges);
	const displayEdges = eligibleEdges.slice(0, edgeLimit);
	return {
		nodes: displayNodes,
		edges: displayEdges,
		totalNodes: nodes.length,
		totalEdges: edges.length,
		nodesCapped: nodes.length > displayNodes.length,
		edgesCapped: eligibleEdges.length > displayEdges.length,
	};
}

// ── Deterministic bounded layout ──

export interface LayoutOptions {
	columns?: number;
	cellWidth?: number;
	cellHeight?: number;
	margin?: number;
	bandHeader?: number;
	bandGap?: number;
}

export interface LayoutNode {
	node: GraphViewNode;
	x: number;
	y: number;
	r: number;
}

export interface LayoutBand {
	repo: string;
	label: string;
	x: number;
	y: number;
	width: number;
	height: number;
	count: number;
}

export interface GraphLayout {
	width: number;
	height: number;
	nodes: LayoutNode[];
	bands: LayoutBand[];
}

/**
 * Lay nodes out in one horizontal band per repository, each a deterministic grid sorted by kind
 * then name. Same input always produces the same coordinates.
 */
export function layoutGraph(nodes: GraphViewNode[], options: LayoutOptions = {}): GraphLayout {
	if (nodes.length === 0) return { width: 0, height: 0, nodes: [], bands: [] };
	const cellWidth = options.cellWidth ?? 96;
	const cellHeight = options.cellHeight ?? 44;
	const margin = options.margin ?? 16;
	const bandHeader = options.bandHeader ?? 22;
	const bandGap = options.bandGap ?? 14;
	const columns = Math.max(
		1,
		options.columns ?? Math.min(10, Math.max(4, Math.ceil(Math.sqrt(nodes.length * 1.6)))),
	);

	const groups = new Map<string, GraphViewNode[]>();
	for (const node of [...nodes].sort(compareNodes)) {
		const list = groups.get(node.repo);
		if (list) list.push(node);
		else groups.set(node.repo, [node]);
	}
	const repoKeys = [...groups.keys()].sort((a, b) => a.localeCompare(b));
	const width = margin * 2 + columns * cellWidth;
	const layoutNodes: LayoutNode[] = [];
	const bands: LayoutBand[] = [];
	let cursor = margin;
	for (const repo of repoKeys) {
		const list = groups.get(repo) ?? [];
		const rows = Math.max(1, Math.ceil(list.length / columns));
		const bandHeight = bandHeader + rows * cellHeight;
		bands.push({
			repo,
			label: repo || '(no repository)',
			x: margin,
			y: cursor,
			width: width - margin * 2,
			height: bandHeight,
			count: list.length,
		});
		list.forEach((node, index) => {
			const col = index % columns;
			const row = Math.floor(index / columns);
			layoutNodes.push({
				node,
				x: margin + col * cellWidth + cellWidth / 2,
				y: cursor + bandHeader + row * cellHeight + 16,
				r: NODE_RADIUS,
			});
		});
		cursor += bandHeight + bandGap;
	}
	const height = cursor - bandGap + margin;
	return { width, height, nodes: layoutNodes, bands };
}

export function layoutNodeMap(layout: GraphLayout): Map<string, LayoutNode> {
	const map = new Map<string, LayoutNode>();
	for (const item of layout.nodes) map.set(item.node.id, item);
	return map;
}

export function edgePath(from: Pick<LayoutNode, 'x' | 'y'>, to: Pick<LayoutNode, 'x' | 'y'>): string {
	const round = (value: number) => Math.round(value * 10) / 10;
	return `M ${round(from.x)} ${round(from.y)} L ${round(to.x)} ${round(to.y)}`;
}

export interface RenderedGraphEdge {
	key: string;
	edge: GraphViewEdge;
	from: LayoutNode;
	to: LayoutNode;
	d: string;
}

export function layoutEdges(layout: GraphLayout, edges: GraphViewEdge[]): RenderedGraphEdge[] {
	const map = layoutNodeMap(layout);
	const out: RenderedGraphEdge[] = [];
	for (const edge of edges) {
		const from = map.get(edge.from);
		const to = map.get(edge.to);
		if (!from || !to) continue;
		out.push({ key: edgeKey(edge), edge, from, to, d: edgePath(from, to) });
	}
	return out;
}

/** Truncate a node label for the canvas; full text stays in the inspector and `<title>`. */
export function shortLabel(name: string, max = 16): string {
	const chars = Array.from(name);
	if (chars.length <= max) return name;
	if (max <= 1) return '…';
	return `${chars.slice(0, max - 1).join('')}…`;
}

export interface IncidentEdges {
	outgoing: GraphViewEdge[];
	incoming: GraphViewEdge[];
}

export function incidentEdges(edges: GraphViewEdge[], nodeId: string): IncidentEdges {
	const outgoing = edges.filter((edge) => edge.from === nodeId).sort(compareEdges);
	const incoming = edges.filter((edge) => edge.to === nodeId).sort(compareEdges);
	return { outgoing, incoming };
}

/** `line 12`, `lines 12–20`, or `''` when no start line is present. */
export function lineRange(start?: number | null, end?: number | null): string {
	if (start == null) return '';
	if (end == null || end === start) return `line ${start}`;
	return `lines ${start}–${end}`;
}

/** The Files-page URL for a source path, including the workspace id when the repo is known. */
export function sourceFileHref(
	projectId: string,
	repos: Pick<ProjectRepo, 'name' | 'workspace_id'>[] | null | undefined,
	repoName: string | null | undefined,
	path: string,
): string {
	const params = new URLSearchParams();
	params.set('path', path);
	const workspace = repoName ? repos?.find((repo) => repo.name === repoName)?.workspace_id : undefined;
	if (workspace) params.set('workspace', workspace);
	return `${projectPath(projectId, 'files')}?${params.toString()}`;
}
