<script lang="ts">
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import type { ProjectGraphResponse, ProjectMeta } from '$lib/api/types';
	import { projectRepos } from './model';
	import GraphCanvas from './graph-canvas.svelte';
	import GraphClusters from './graph-clusters.svelte';
	import GraphInspector from './graph-inspector.svelte';
	import {
		CLUSTER_THRESHOLD,
		MAX_RENDER_EDGES,
		MAX_RENDER_NODES,
		boundForRender,
		buildClusters,
		edgeKey,
		edgeKindOptions,
		filterEdges,
		filterNodes,
		incidentEdges,
		initialViewMode,
		layoutEdges,
		layoutGraph,
		nodeKindOptions,
		normalizeProjectGraph,
		repoOptions,
		type ClusterGroupBy,
		type GraphCluster,
		type GraphViewEdge,
		type GraphViewMode,
	} from './graph';

	let {
		project,
		response,
		error,
		onRefresh,
	}: {
		project: ProjectMeta;
		response: ProjectGraphResponse | null;
		error: string | null;
		onRefresh?: () => void;
	} = $props();

	let repoFilter = $state('');
	let nodeKindFilter = $state('');
	let edgeKindFilter = $state('');
	let search = $state('');
	let groupBy = $state<ClusterGroupBy>('repo');
	let viewOverride = $state<GraphViewMode | null>(null);
	let selection = $state<{ kind: 'node'; id: string } | { kind: 'edge'; key: string } | null>(null);

	const normalized = $derived(response ? normalizeProjectGraph(response) : null);
	const repos = $derived(projectRepos(project));
	const repoChoices = $derived(normalized ? repoOptions(normalized.nodes) : []);
	const nodeKindChoices = $derived(normalized ? nodeKindOptions(normalized.nodes) : []);
	const edgeKindChoices = $derived(normalized ? edgeKindOptions(normalized.edges) : []);

	const filtered = $derived.by(() => {
		if (!normalized) return { nodes: [], edges: [], ids: new Set<string>() };
		const nodes = filterNodes(normalized.nodes, {
			repo: repoFilter,
			nodeKind: nodeKindFilter,
			search,
		});
		const ids = new Set(nodes.map((node) => node.id));
		const edges = filterEdges(normalized.edges, ids, edgeKindFilter);
		return { nodes, edges, ids };
	});

	const effectiveView = $derived(viewOverride ?? initialViewMode(filtered.nodes.length));
	const clusters = $derived(buildClusters(filtered.nodes, filtered.edges, groupBy));
	const bounded = $derived(boundForRender(filtered.nodes, filtered.edges));
	const layout = $derived(layoutGraph(bounded.nodes));
	const renderedEdges = $derived(layoutEdges(layout, bounded.edges));
	const nodeById = $derived(new Map((normalized?.nodes ?? []).map((node) => [node.id, node] as const)));
	const selectedNode = $derived(selection?.kind === 'node' ? (nodeById.get(selection.id) ?? null) : null);
	const selectedEdge = $derived.by(() => {
		if (!normalized || selection?.kind !== 'edge') return null;
		const key = selection.key;
		return normalized.edges.find((edge) => edgeKey(edge) === key) ?? null;
	});
	const selectedIncident = $derived(
		selectedNode ? incidentEdges(filtered.edges, selectedNode.id) : { outgoing: [], incoming: [] },
	);
	const filteredOut = $derived(
		repoFilter !== '' || nodeKindFilter !== '' || edgeKindFilter !== '' || search.trim() !== '',
	);

	function selectNode(id: string) {
		selection = { kind: 'node', id };
	}

	function selectEdge(edge: GraphViewEdge) {
		selection = { kind: 'edge', key: edgeKey(edge) };
	}

	function drillDown(cluster: GraphCluster) {
		if (cluster.groupBy === 'repo') {
			repoFilter = cluster.key;
		} else {
			nodeKindFilter = cluster.key;
		}
		viewOverride = 'detail';
	}

	function resetFilters() {
		repoFilter = '';
		nodeKindFilter = '';
		edgeKindFilter = '';
		search = '';
		viewOverride = null;
		selection = null;
	}
</script>

{#if error}
	<Unavailable reason={error} retry={onRefresh} />
{:else if !normalized}
	<Unavailable reason="The graph response was empty." retry={onRefresh} />
{:else}
	{#if normalized.errors.length > 0}
		<Callout kind="err" title="Some repositories could not be included in the graph">
			<ul class="err-list">
				{#each normalized.errors as entry (`${entry.repo}:${entry.error}`)}
					<li><span class="mono">{entry.repo}</span>: {entry.error}</li>
				{/each}
			</ul>
		</Callout>
	{/if}
	{#if normalized.truncated}
		<Callout kind="gap" title="Combined graph truncated">
			The combined graph hit a server node or edge cap; some nodes or edges across repositories are not
			included. Per-repository parse status is listed below.
		</Callout>
	{/if}

	<Card
		title="Combined graph"
		sub={`${normalized.nodes.length.toLocaleString('en-GB')} nodes · ${normalized.edges.length.toLocaleString('en-GB')} edges · ${normalized.repos.length} repositories parsed`}
	>
		{#snippet actions()}
			<div class="row">
				{#if selection}
					<button class="btn sm" type="button" onclick={() => (selection = null)}>Clear selection</button>
				{/if}
				{#if filteredOut}
					<button class="btn sm" type="button" onclick={resetFilters}>Reset filters</button>
				{/if}
				<div class="seg" role="group" aria-label="Graph view mode">
					<button
						type="button"
						class="tab"
						class:on={effectiveView === 'clusters'}
						aria-pressed={effectiveView === 'clusters'}
						onclick={() => (viewOverride = 'clusters')}
					>
						Clusters
					</button>
					<button
						type="button"
						class="tab"
						class:on={effectiveView === 'detail'}
						aria-pressed={effectiveView === 'detail'}
						onclick={() => (viewOverride = 'detail')}
					>
						Detail
					</button>
				</div>
			</div>
		{/snippet}

		<div class="stack">
			<div class="controls">
				<div class="field">
					<label for="graph-repo-filter">Repository</label>
					<select id="graph-repo-filter" class="input" bind:value={repoFilter}>
						<option value="">All repositories</option>
						{#each repoChoices as repo (repo)}
							<option value={repo}>{repo}</option>
						{/each}
					</select>
				</div>
				<div class="field">
					<label for="graph-kind-filter">Node kind</label>
					<select id="graph-kind-filter" class="input" bind:value={nodeKindFilter}>
						<option value="">All node kinds</option>
						{#each nodeKindChoices as kind (kind)}
							<option value={kind}>{kind}</option>
						{/each}
					</select>
				</div>
				<div class="field">
					<label for="graph-edge-kind-filter">Edge kind</label>
					<select id="graph-edge-kind-filter" class="input" bind:value={edgeKindFilter}>
						<option value="">All edge kinds</option>
						{#each edgeKindChoices as kind (kind)}
							<option value={kind}>{kind}</option>
						{/each}
					</select>
				</div>
				<div class="field grow">
					<label for="graph-search">Search nodes</label>
					<input
						id="graph-search"
						class="input"
						type="search"
						placeholder="name, path, kind or attr…"
						bind:value={search}
					/>
				</div>
			</div>

			<p class="summary" data-testid="graph-summary">
				Showing <b>{filtered.nodes.length.toLocaleString('en-GB')}</b> of
				{normalized.nodes.length.toLocaleString('en-GB')} nodes ·
				<b>{filtered.edges.length.toLocaleString('en-GB')}</b> of
				{normalized.edges.length.toLocaleString('en-GB')} edges
				{#if effectiveView === 'detail'}
					<span class="muted">
						· detail view draws up to {MAX_RENDER_NODES} nodes and {MAX_RENDER_EDGES.toLocaleString('en-GB')}
						edges
					</span>
				{/if}
			</p>

			{#if effectiveView === 'clusters'}
				<div class="split">
					<p class="note no-margin">
						{#if normalized.nodes.length > CLUSTER_THRESHOLD}
							Large graph: clustered view is the initial view for {normalized.nodes.length.toLocaleString(
								'en-GB',
							)}
							nodes. Open a cluster to drill into the detail view.
						{:else}
							Clustered view of the current filtered graph.
						{/if}
					</p>
					<div class="seg" role="group" aria-label="Cluster grouping">
						<button
							type="button"
							class="tab"
							class:on={groupBy === 'repo'}
							aria-pressed={groupBy === 'repo'}
							onclick={() => (groupBy = 'repo')}
						>
							By repository
						</button>
						<button
							type="button"
							class="tab"
							class:on={groupBy === 'kind'}
							aria-pressed={groupBy === 'kind'}
							onclick={() => (groupBy = 'kind')}
						>
							By kind
						</button>
					</div>
				</div>
				<GraphClusters {clusters} onDrill={drillDown} />
			{:else if filtered.nodes.length === 0}
				<p class="empty" data-testid="graph-empty">
					No nodes match the current filters.
					{#if filteredOut}
						<button class="table-action" type="button" onclick={resetFilters}>Reset filters</button>
					{/if}
				</p>
			{:else}
				{#if bounded.nodesCapped || bounded.edgesCapped}
					<Callout kind="gap" title="Detail view is bounded">
						{#if bounded.nodesCapped}
							Showing the {bounded.nodes.length.toLocaleString('en-GB')} highest-degree nodes of
							{filtered.nodes.length.toLocaleString('en-GB')}.{/if}
						{#if bounded.edgesCapped}
							Showing {bounded.edges.length.toLocaleString('en-GB')} of
							{filtered.edges.length.toLocaleString('en-GB')} edges between the drawn nodes.{/if}
						Narrow the filters or use the clustered view to reach the rest.
					</Callout>
				{/if}
				<div class="legend" aria-label="Node kind legend">
					<span><i class="dot kind-module"></i>module</span>
					<span><i class="dot kind-file"></i>file</span>
					<span><i class="dot kind-symbol"></i>symbol</span>
					<span><i class="dot kind-test"></i>test</span>
					<span><i class="dot kind-route"></i>route</span>
					<span><i class="dot kind-scenario"></i>scenario</span>
					<span><i class="dot kind-data_entity"></i>data_entity</span>
					<span><i class="dot kind-dependency"></i>dependency</span>
					<span><i class="dot cross"></i>dashed edge: cross-repo</span>
				</div>
				<div class="graph-split">
					<GraphCanvas
						{layout}
						edges={renderedEdges}
						selectedNodeId={selectedNode?.id ?? null}
						selectedEdgeKey={selection?.kind === 'edge' ? selection.key : null}
						onSelectNode={selectNode}
						onSelectEdge={(key) => (selection = { kind: 'edge', key })}
					/>
					<GraphInspector
						node={selectedNode}
						edge={selectedEdge}
						incident={selectedIncident}
						{nodeById}
						projectId={project.id}
						{repos}
						onSelectNode={selectNode}
						onSelectEdge={selectEdge}
					/>
				</div>
			{/if}
		</div>
	</Card>

	<Card
		title="Repository parse status"
		sub={`Schema ${normalized.schema ?? 'unknown'} · graph digest ${normalized.digest ? normalized.digest.slice(0, 16) : '—'} · ${normalized.filesParsed.toLocaleString('en-GB')} files parsed · ${normalized.filesSkipped.toLocaleString('en-GB')} skipped`}
		cls="flush"
	>
		{#if normalized.repos.length === 0}
			<p class="empty pad">No repository parse status was reported.</p>
		{:else}
			<div class="tbl-wrap">
				<table class="tbl dense">
					<thead>
						<tr>
							<th>Repository</th>
							<th class="r">Files parsed</th>
							<th class="r">Files skipped</th>
							<th>Status</th>
							<th>Digest</th>
						</tr>
					</thead>
					<tbody>
						{#each normalized.repos as repo (repo.repo)}
							<tr>
								<td class="mono">{repo.repo}</td>
								<td class="r">{repo.files_parsed.toLocaleString('en-GB')}</td>
								<td class="r">{repo.files_skipped.toLocaleString('en-GB')}</td>
								<td>
									{#if repo.truncated}
										<span class="chip warn">truncated</span>
									{:else}
										<span class="chip ok">complete</span>
									{/if}
								</td>
								<td class="mono" title={repo.digest}>{repo.digest ? repo.digest.slice(0, 16) : '—'}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}

		{#if normalized.unsupported.length > 0}
			<div class="unsupported">
				<h3>Unsupported files · {normalized.unsupported.length}</h3>
				<p class="note">
					These files were skipped because no parser supports their language; they are named rather than
					silently dropped.
				</p>
				<ul class="unsupported-list">
					{#each normalized.unsupported.slice(0, 40) as file (`${file.path}:${file.language}`)}
						<li><span class="mono">{file.path}</span> · {file.language || 'unknown language'}</li>
					{/each}
				</ul>
				{#if normalized.unsupported.length > 40}
					<p class="note">
						Showing 40 of {normalized.unsupported.length} unsupported files.
					</p>
				{/if}
			</div>
		{/if}
	</Card>
{/if}

<style>
	.err-list {
		margin: 4px 0 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		overflow-wrap: anywhere;
	}
	.controls {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
		gap: 10px;
		align-items: end;
	}
	.controls .grow {
		grid-column: span 2;
	}
	@media (max-width: 640px) {
		.controls .grow {
			grid-column: auto;
		}
	}
	.summary {
		margin: 0;
		font-size: 12.5px;
		color: var(--muted);
	}
	.summary b {
		color: var(--fg);
		font-variant-numeric: tabular-nums;
	}
	.no-margin {
		margin: 0;
	}
	.graph-split {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(260px, 340px);
		gap: 12px;
		align-items: start;
	}
	@media (max-width: 1000px) {
		.graph-split {
			grid-template-columns: minmax(0, 1fr);
		}
	}
	.legend .dot {
		display: inline-block;
		width: 9px;
		height: 9px;
		border-radius: 50%;
		background: var(--muted);
	}
	.legend .dot.kind-module {
		background: var(--tool);
	}
	.legend .dot.kind-file {
		background: var(--accent);
	}
	.legend .dot.kind-symbol {
		background: var(--cust);
	}
	.legend .dot.kind-test {
		background: var(--ok);
	}
	.legend .dot.kind-route,
	.legend .dot.kind-scenario {
		background: var(--work);
	}
	.legend .dot.kind-data_entity {
		background: var(--dead);
	}
	.legend .dot.kind-dependency {
		background: var(--faint);
	}
	.legend .dot.cross {
		width: 16px;
		height: 0;
		border-radius: 0;
		border-top: 2px dashed var(--dead);
		background: none;
	}
	.empty {
		margin: 0;
	}
	.pad {
		padding: 12px 16px;
	}
	.unsupported {
		padding: 12px 16px;
		border-top: 1px solid var(--line-2);
		margin-top: 8px;
	}
	.unsupported h3 {
		margin: 0;
		font: 600 13px/1.3 var(--cond);
		letter-spacing: 0.05em;
		text-transform: uppercase;
		color: var(--muted);
	}
	.unsupported-list {
		margin: 6px 0 0;
		padding-left: 18px;
		display: grid;
		gap: 2px;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
</style>
