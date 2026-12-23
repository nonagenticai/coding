<script lang="ts">
	import type { ProjectRepo } from '$lib/api/types';
	import {
		edgeKey,
		lineRange,
		sourceFileHref,
		type GraphViewEdge,
		type GraphViewNode,
		type IncidentEdges,
	} from './graph';

	let {
		node = null,
		edge = null,
		incident,
		nodeById,
		projectId,
		repos,
		onSelectNode,
		onSelectEdge,
	}: {
		node?: GraphViewNode | null;
		edge?: GraphViewEdge | null;
		incident: IncidentEdges;
		nodeById: ReadonlyMap<string, GraphViewNode>;
		projectId: string;
		repos: ProjectRepo[];
		onSelectNode: (id: string) => void;
		onSelectEdge: (edge: GraphViewEdge) => void;
	} = $props();

	const edgeFrom = $derived(edge ? (nodeById.get(edge.from) ?? null) : null);
	const edgeTo = $derived(edge ? (nodeById.get(edge.to) ?? null) : null);
	const nodeHref = $derived(node?.path ? sourceFileHref(projectId, repos, node.repo, node.path) : null);
	const edgeHref = $derived(edge?.path ? sourceFileHref(projectId, repos, edge.repo, edge.path) : null);
	const attrEntries = $derived(node?.attrs ? Object.entries(node.attrs) : []);
</script>

<aside class="inspector" data-testid="graph-inspector" aria-label="Graph inspector">
	{#if node}
		<header class="insp-head">
			<div>
				<span class="label">Selected node</span>
				<h3>{node.name}</h3>
				<div class="chips">
					<span class="chip accent">{node.kind}</span>
					{#if node.repo}<span class="chip muted">{node.repo}</span>{/if}
					{#if node.language}<span class="chip tool">{node.language}</span>{/if}
				</div>
			</div>
			{#if nodeHref}
				<a class="btn sm" href={nodeHref} data-testid="graph-source-link">Open in Files</a>
			{/if}
		</header>

		<dl class="kvs">
			<dt>Id</dt>
			<dd class="mono">{node.id}</dd>
			{#if node.qualified}
				<dt>Qualified</dt>
				<dd class="mono">{node.qualified}</dd>
			{/if}
			{#if node.path}
				<dt>Source</dt>
				<dd class="mono">
					{node.path}{node.start_line != null ? ` · ${lineRange(node.start_line, node.end_line)}` : ''}
				</dd>
			{:else}
				<dt>Source</dt>
				<dd class="muted">No source path reported for this node.</dd>
			{/if}
			{#if node.signature}
				<dt>Signature</dt>
				<dd class="mono">{node.signature}</dd>
			{/if}
			{#each attrEntries as [key, value] (key)}
				<dt>{key}</dt>
				<dd class="mono">{value}</dd>
			{/each}
		</dl>

		<section class="edges-section">
			<h4>Outgoing edges · {incident.outgoing.length}</h4>
			{#if incident.outgoing.length === 0}
				<p class="empty">No outgoing edges in the current filter.</p>
			{:else}
				<ul class="incident-list">
					{#each incident.outgoing as item (edgeKey(item))}
						{const target = $derived(nodeById.get(item.to))}
						<li>
							<button class="table-action" type="button" onclick={() => onSelectNode(item.to)}>
								{target?.name ?? item.to}
							</button>
							<span class="chip work">{item.kind}</span>
							{#if item.crossRepo}<span class="chip dead">cross-repo</span>{/if}
							{#if target?.repo && target.repo !== node.repo}
								<span class="muted mono">{target.repo}</span>
							{/if}
							<button
								class="btn sm"
								type="button"
								onclick={() => onSelectEdge(item)}
								aria-label={`Inspect ${item.kind} edge`}
							>
								edge
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</section>

		<section class="edges-section">
			<h4>Incoming edges · {incident.incoming.length}</h4>
			{#if incident.incoming.length === 0}
				<p class="empty">No incoming edges in the current filter.</p>
			{:else}
				<ul class="incident-list">
					{#each incident.incoming as item (edgeKey(item))}
						{const source = $derived(nodeById.get(item.from))}
						<li>
							<button class="table-action" type="button" onclick={() => onSelectNode(item.from)}>
								{source?.name ?? item.from}
							</button>
							<span class="chip tool">{item.kind}</span>
							{#if item.crossRepo}<span class="chip dead">cross-repo</span>{/if}
							<button
								class="btn sm"
								type="button"
								onclick={() => onSelectEdge(item)}
								aria-label={`Inspect ${item.kind} edge`}
							>
								edge
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</section>
	{:else if edge}
		<header class="insp-head">
			<div>
				<span class="label">Selected edge</span>
				<h3>{edge.kind}</h3>
				<div class="chips">
					<span class="chip work">{edge.kind}</span>
					{#if edge.confidence}<span class="chip muted">{edge.confidence}</span>{/if}
					{#if edge.crossRepo}<span class="chip dead">cross-repo</span>{/if}
				</div>
			</div>
			{#if edgeHref}
				<a class="btn sm" href={edgeHref} data-testid="graph-source-link">Open in Files</a>
			{/if}
		</header>

		<dl class="kvs">
			<dt>From</dt>
			<dd>
				<button class="table-action mono" type="button" onclick={() => onSelectNode(edge.from)}>
					{edgeFrom?.name ?? edge.from}
				</button>
				{#if edgeFrom?.repo}<span class="chip muted">{edgeFrom.repo}</span>{/if}
			</dd>
			<dt>To</dt>
			<dd>
				<button class="table-action mono" type="button" onclick={() => onSelectNode(edge.to)}>
					{edgeTo?.name ?? edge.to}
				</button>
				{#if edgeTo?.repo}<span class="chip muted">{edgeTo.repo}</span>{/if}
			</dd>
			<dt>Repository</dt>
			<dd>
				{#if edge.crossRepo}
					{edgeFrom?.repo ?? '(unknown)'} → {edgeTo?.repo ?? '(unknown)'}
				{:else}
					{edge.repo || '(unknown)'}
				{/if}
			</dd>
			{#if edge.path}
				<dt>Source</dt>
				<dd class="mono">
					{edge.path}{edge.line != null ? `:${edge.line}` : ''}
				</dd>
			{:else}
				<dt>Source</dt>
				<dd class="muted">No source path reported for this edge.</dd>
			{/if}
			<dt>Endpoints</dt>
			<dd class="mono">{edge.from} → {edge.to}</dd>
		</dl>
	{:else}
		<p class="empty" data-testid="graph-inspector-empty">
			Select a node or an edge to inspect its details, source location and connections.
		</p>
	{/if}
</aside>

<style>
	.inspector {
		border: 1px solid var(--line);
		border-radius: 6px;
		background: var(--panel);
		padding: 12px;
		display: grid;
		gap: 12px;
		align-content: start;
		min-width: 0;
		overflow: auto;
		max-height: 72vh;
	}
	.insp-head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: 10px;
	}
	.insp-head h3 {
		margin: 2px 0 6px;
		font: 600 16px/1.25 var(--cond);
		overflow-wrap: anywhere;
	}
	.edges-section {
		display: grid;
		gap: 6px;
	}
	.edges-section h4 {
		margin: 0;
		font: 600 12px/1.2 var(--cond);
		letter-spacing: 0.05em;
		text-transform: uppercase;
		color: var(--muted);
	}
	.incident-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 4px;
	}
	.incident-list li {
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
		align-items: center;
		font-size: 12.5px;
		border-bottom: 1px solid var(--line-2);
		padding-bottom: 4px;
	}
	.incident-list li:last-child {
		border-bottom: 0;
	}
	.empty {
		margin: 0;
		padding: 6px 0;
	}
</style>
