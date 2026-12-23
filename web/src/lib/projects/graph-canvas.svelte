<script lang="ts">
	import { shortLabel, type GraphLayout, type LayoutNode, type RenderedGraphEdge } from './graph';

	let {
		layout,
		edges,
		selectedNodeId = null,
		selectedEdgeKey = null,
		onSelectNode,
		onSelectEdge,
	}: {
		layout: GraphLayout;
		edges: RenderedGraphEdge[];
		selectedNodeId?: string | null;
		selectedEdgeKey?: string | null;
		onSelectNode: (id: string) => void;
		onSelectEdge: (key: string) => void;
	} = $props();

	const selectedEdge = $derived(edges.find((item) => item.key === selectedEdgeKey) ?? null);

	const active = $derived(selectedEdge !== null || selectedNodeId !== null);

	const connectedNodes = $derived.by(() => {
		const set = new Set<string>();
		if (selectedEdge) {
			set.add(selectedEdge.edge.from);
			set.add(selectedEdge.edge.to);
		} else if (selectedNodeId) {
			set.add(selectedNodeId);
			for (const item of edges) {
				if (item.edge.from === selectedNodeId) set.add(item.edge.to);
				if (item.edge.to === selectedNodeId) set.add(item.edge.from);
			}
		}
		return set;
	});

	const focusNodeId = $derived(selectedEdge ? null : selectedNodeId);

	function nodeActive(node: LayoutNode): boolean {
		if (!active) return true;
		return connectedNodes.has(node.node.id);
	}

	function edgeActive(item: RenderedGraphEdge): boolean {
		if (selectedEdge) return item.key === selectedEdge.key;
		if (selectedNodeId) return item.edge.from === selectedNodeId || item.edge.to === selectedNodeId;
		return true;
	}
</script>

<div class="canvas-wrap" data-testid="graph-canvas">
	<svg
		width={layout.width}
		height={layout.height}
		viewBox={`0 0 ${layout.width} ${layout.height}`}
		role="img"
		aria-label={`Code graph with ${layout.nodes.length} nodes in ${layout.bands.length} repositories`}
	>
		<g class="bands">
			{#each layout.bands as band (band.repo || '(none)')}
				<rect class="band" x={band.x} y={band.y} width={band.width} height={band.height} rx="6" />
				<text class="band-label" x={band.x + 10} y={band.y + 15}>
					{band.label} · {band.count}
				</text>
			{/each}
		</g>

		<g class="edges">
			{#each edges as item (item.key)}
				<path
					class={[
						'edge',
						`kind-${item.edge.kind}`,
						{
							selected: item.key === selectedEdgeKey,
							dim: active && !edgeActive(item),
							cross: item.edge.crossRepo,
						},
					]}
					d={item.d}
				/>
				<path
					class="edge-hit"
					d={item.d}
					role="button"
					tabindex="-1"
					aria-label={`${item.edge.kind} edge from ${item.from.node.name} to ${item.to.node.name}`}
					onclick={() => onSelectEdge(item.key)}
					onkeydown={(event) => {
						if (event.key === 'Enter' || event.key === ' ') {
							event.preventDefault();
							onSelectEdge(item.key);
						}
					}}
				/>
			{/each}
		</g>

		<g class="nodes">
			{#each layout.nodes as item (item.node.id)}
				{const selected = $derived(
					selectedNodeId === item.node.id || (selectedEdge !== null && focusNodeId === item.node.id),
				)}
				{const endpoint = $derived(
					selectedEdge !== null &&
						(selectedEdge.edge.from === item.node.id || selectedEdge.edge.to === item.node.id),
				)}
				<g
					class={[
						'node',
						`kind-${item.node.kind}`,
						{ selected: selected || endpoint, dim: active && !nodeActive(item) },
					]}
					transform={`translate(${item.x},${item.y})`}
					role="button"
					tabindex="0"
					aria-label={`${item.node.kind} ${item.node.name}${item.node.repo ? ` in ${item.node.repo}` : ''}`}
					onclick={() => onSelectNode(item.node.id)}
					onkeydown={(event) => {
						if (event.key === 'Enter' || event.key === ' ') {
							event.preventDefault();
							onSelectNode(item.node.id);
						}
					}}
				>
					<title>
						{item.node.kind} · {item.node.name}{item.node.repo ? ` · ${item.node.repo}` : ''}
					</title>
					<circle r={item.r} />
					<text y={item.r + 11}>{shortLabel(item.node.name, 15)}</text>
				</g>
			{/each}
		</g>
	</svg>
</div>

<style>
	.canvas-wrap {
		overflow: auto;
		max-height: 72vh;
		border: 1px solid var(--line);
		border-radius: 6px;
		background: var(--bg);
	}
	svg {
		display: block;
	}
	.band {
		fill: color-mix(in srgb, var(--panel) 55%, transparent);
		stroke: var(--line);
		stroke-dasharray: 4 3;
	}
	.band-label {
		fill: var(--muted);
		font: 600 11px var(--cond);
		letter-spacing: 0.04em;
	}
	.edge {
		fill: none;
		stroke: var(--line);
		stroke-width: 1;
		opacity: 0.55;
	}
	.edge.kind-imports {
		stroke: var(--accent);
	}
	.edge.kind-calls {
		stroke: var(--cust);
	}
	.edge.kind-route_handler,
	.edge.kind-verifies {
		stroke: var(--work);
	}
	.edge.kind-uses {
		stroke: var(--dead);
	}
	.edge.cross {
		stroke-dasharray: 4 3;
		stroke-width: 1.4;
	}
	.edge.selected {
		opacity: 1;
		stroke-width: 2.4;
		stroke: var(--fg);
	}
	.edge.dim {
		opacity: 0.12;
	}
	.edge-hit {
		fill: none;
		stroke: transparent;
		stroke-width: 9;
		cursor: pointer;
	}
	.edge-hit:hover + .edge,
	.edge:hover {
		opacity: 0.9;
	}
	.node {
		cursor: pointer;
	}
	.node circle {
		fill: var(--muted);
		stroke: var(--panel);
		stroke-width: 1.5;
	}
	.node.kind-module circle {
		fill: var(--tool);
	}
	.node.kind-file circle {
		fill: var(--accent);
	}
	.node.kind-symbol circle {
		fill: var(--cust);
	}
	.node.kind-test circle {
		fill: var(--ok);
	}
	.node.kind-route circle,
	.node.kind-scenario circle {
		fill: var(--work);
	}
	.node.kind-data_entity circle {
		fill: var(--dead);
	}
	.node.kind-dependency circle {
		fill: var(--faint);
	}
	.node text {
		fill: var(--muted);
		font: 9px var(--mono);
		text-anchor: middle;
		pointer-events: none;
	}
	.node.selected circle {
		stroke: var(--fg);
		stroke-width: 2.5;
	}
	.node.selected text {
		fill: var(--fg);
		font-weight: 600;
	}
	.node.dim {
		opacity: 0.3;
	}
	.node:hover circle {
		stroke: var(--fg);
	}
	.node:focus-visible circle {
		stroke: var(--accent);
		stroke-width: 2.5;
	}
</style>
