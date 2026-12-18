<script lang="ts">
	import type { GraphCluster } from './graph';

	let {
		clusters,
		onDrill,
	}: {
		clusters: GraphCluster[];
		onDrill: (cluster: GraphCluster) => void;
	} = $props();
</script>

{#if clusters.length === 0}
	<p class="empty">No nodes match the current filters.</p>
{:else}
	<div class="cluster-grid" data-testid="graph-clusters">
		{#each clusters as cluster (cluster.key)}
			<article class="cluster-card">
				<header class="cluster-head">
					<div>
						<span class="label">{cluster.groupBy === 'repo' ? 'Repository' : 'Kind'}</span>
						<h3>{cluster.label}</h3>
					</div>
					<button
						class="btn sm"
						type="button"
						onclick={() => onDrill(cluster)}
						aria-label={`Open cluster ${cluster.label} in detail view`}
					>
						Open cluster
					</button>
				</header>
				<p class="cluster-counts">
					<b>{cluster.nodes.toLocaleString('en-GB')}</b> nodes ·
					<b>{cluster.internalEdges.toLocaleString('en-GB')}</b>
					internal edges · <b>{cluster.externalEdges.toLocaleString('en-GB')}</b> boundary edges
				</p>
				<div class="chips">
					{#each cluster.kinds as entry (entry.kind)}
						<span class="chip muted">{entry.kind} · {entry.count.toLocaleString('en-GB')}</span>
					{/each}
				</div>
				{#if cluster.topNodes.length > 0}
					<div class="cluster-top">
						<span class="label">Highest degree</span>
						<ul class="list-plain">
							{#each cluster.topNodes as node (node.id)}
								<li>
									<span class="mono">{node.name}</span>
									<span class="chip tool">{node.kind} · {node.degree}</span>
								</li>
							{/each}
						</ul>
					</div>
				{/if}
			</article>
		{/each}
	</div>
{/if}

<style>
	.cluster-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
		gap: 12px;
	}
	.cluster-card {
		border: 1px solid var(--line);
		border-radius: 8px;
		background: var(--bg);
		padding: 12px;
		display: grid;
		gap: 8px;
		align-content: start;
		min-width: 0;
	}
	.cluster-head {
		display: flex;
		justify-content: space-between;
		gap: 8px;
		align-items: flex-start;
	}
	.cluster-head h3 {
		margin: 2px 0 0;
		font: 600 15px/1.25 var(--cond);
		overflow-wrap: anywhere;
	}
	.cluster-counts {
		margin: 0;
		font-size: 12.5px;
		color: var(--muted);
	}
	.cluster-counts b {
		color: var(--fg);
		font-variant-numeric: tabular-nums;
	}
	.cluster-top {
		display: grid;
		gap: 4px;
	}
	.cluster-top .list-plain li {
		padding: 4px 0;
		font-size: 12px;
		gap: 6px;
	}
	.empty {
		margin: 0;
	}
</style>
