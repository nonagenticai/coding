<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import { ApiError } from '$lib/api/errors';
	import type { ProjectGraphResponse, ProjectMeta } from '$lib/api/types';
	import type { NormalizedArchitecture } from '$lib/projects/architecture';
	import { errorMessage, projectRepos } from '$lib/projects/model';
	import { fetchProjectArchitecture, fetchProjectGraph } from '$lib/projects/graph-api';
	import GraphView from '$lib/projects/graph-view.svelte';
	import ArchitecturePanel from '$lib/projects/architecture-panel.svelte';

	interface Data {
		project: ProjectMeta;
		graph: ProjectGraphResponse | null;
		graphError: string | null;
		architecture: NormalizedArchitecture | null;
		architectureError: string | null;
	}
	let { data }: { data: Data } = $props();

	let tab = $state<'graph' | 'architecture'>('graph');
	let local = $state<{
		graph: ProjectGraphResponse | null;
		graphError: string | null;
		architecture: NormalizedArchitecture | null;
		architectureError: string | null;
	} | null>(null);
	let refreshing = $state(false);
	let refreshError = $state<string | null>(null);

	const graph = $derived(local ? local.graph : data.graph);
	const graphError = $derived(local ? local.graphError : data.graphError);
	const architecture = $derived(local ? local.architecture : data.architecture);
	const architectureError = $derived(local ? local.architectureError : data.architectureError);
	const repos = $derived(projectRepos(data.project));

	async function refresh() {
		if (refreshing) return;
		refreshing = true;
		refreshError = null;
		try {
			const [nextGraph, nextArchitecture] = await Promise.all([
				fetchProjectGraph(data.project.id),
				fetchProjectArchitecture(data.project.id),
			]);
			local = {
				graph: nextGraph,
				graphError: null,
				architecture: nextArchitecture,
				architectureError: null,
			};
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			refreshError = errorMessage(err, 'Could not refresh the graph or architecture.');
		} finally {
			refreshing = false;
		}
	}
</script>

<svelte:head><title>Graph · {data.project.name} · Coding</title></svelte:head>

<div class="row tools-row">
	<div class="seg" role="tablist" aria-label="Graph sections">
		<button
			type="button"
			class="tab"
			role="tab"
			class:on={tab === 'graph'}
			aria-selected={tab === 'graph'}
			data-testid="graph-tab-graph"
			onclick={() => (tab = 'graph')}
		>
			Graph
		</button>
		<button
			type="button"
			class="tab"
			role="tab"
			class:on={tab === 'architecture'}
			aria-selected={tab === 'architecture'}
			data-testid="graph-tab-architecture"
			onclick={() => (tab = 'architecture')}
		>
			Architecture
		</button>
	</div>
	<button class="btn sm" type="button" disabled={refreshing} onclick={() => void refresh()}>
		{refreshing ? 'Refreshing…' : 'Refresh'}
	</button>
</div>

{#if refreshError}
	<Callout kind="err" title="Refresh failed">{refreshError}</Callout>
{/if}

{#if tab === 'graph'}
	<GraphView project={data.project} response={graph} error={graphError} onRefresh={() => void refresh()} />
{:else}
	<ArchitecturePanel
		response={architecture}
		error={architectureError}
		projectId={data.project.id}
		{repos}
		onRefresh={() => void refresh()}
	/>
{/if}

<style>
	.tools-row {
		justify-content: space-between;
	}
</style>
