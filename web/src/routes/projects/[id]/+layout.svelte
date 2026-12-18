<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import PageHead from '$lib/ui/PageHead.svelte';
	import { formatTime } from '$lib/helpers';
	import { PROJECT_TABS, activeProjectTab, projectPath, projectRepos } from '$lib/projects/model';
	import type { Capabilities, ProjectMeta } from '$lib/api/types';

	interface Data {
		project: ProjectMeta;
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
	}
	let { children, data }: { children: Snippet; data: Data } = $props();

	const repos = $derived(projectRepos(data.project));
	const activeTab = $derived(activeProjectTab(page.url.pathname, data.project.id));
	const repoLabel = $derived(`${repos.length} ${repos.length === 1 ? 'repository' : 'repositories'}`);
</script>

<svelte:head><title>{data.project.name} · Projects · Coding</title></svelte:head>

<PageHead
	title={data.project.name}
	sub={`Project ${data.project.id} · ${repoLabel} · created ${formatTime(data.project.created_at)}`}
	help="A project groups repositories (workspaces) under one combined statistics, graph and architecture view."
>
	{#snippet actions()}
		<a class="btn" href="/projects">All projects</a>
	{/snippet}
</PageHead>

<nav class="tabs" aria-label="Project sections">
	{#each PROJECT_TABS as tab (tab.id)}
		<a
			class="tab"
			class:on={activeTab === tab.id}
			href={projectPath(data.project.id, tab.id)}
			aria-current={activeTab === tab.id ? 'page' : undefined}
			data-testid={`project-tab-${tab.id}`}
		>
			{tab.label}
			{#if tab.id === 'repositories' && repos.length > 0}
				<span class="count">{repos.length}</span>
			{/if}
		</a>
	{/each}
</nav>

{@render children()}
