<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import { formatTime, formatBytes } from '$lib/helpers';
	import { createProject as createProjectApi, deleteProject as deleteProjectApi } from '$lib/api/client';
	import { ApiError } from '$lib/api/errors';
	import {
		DELETE_PROJECT_NOTE,
		errorMessage,
		projectNameError,
		projectPath,
		projectRepos,
	} from '$lib/projects/model';
	import type { ProjectMeta } from '$lib/api/types';

	interface Data {
		projects: ProjectMeta[];
		listError: string | null;
	}
	let { data }: { data: Data } = $props();

	let name = $state('');
	let creating = $state(false);
	let createError = $state<string | null>(null);
	let deletingId = $state<string | null>(null);
	let confirmDeleteId = $state<string | null>(null);
	let actionError = $state<string | null>(null);

	const nameIssue = $derived(projectNameError(name));

	async function onCreate(event: SubmitEvent) {
		event.preventDefault();
		if (creating || nameIssue) return;
		creating = true;
		createError = null;
		try {
			const project = await createProjectApi(name.trim());
			await goto(projectPath(project.id));
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			createError = errorMessage(err, 'Could not create the project.');
		} finally {
			creating = false;
		}
	}

	async function onDelete(id: string) {
		if (deletingId) return;
		deletingId = id;
		actionError = null;
		try {
			await deleteProjectApi(id);
			confirmDeleteId = null;
			await invalidateAll();
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			actionError = errorMessage(err, 'Could not delete the project.');
		} finally {
			deletingId = null;
		}
	}
</script>

<svelte:head><title>Projects · Coding</title></svelte:head>

<PageHead
	title="Projects"
	sub="Group repositories into a project, then inspect combined statistics, graph and insights."
>
	{#snippet actions()}
		<a class="btn" href="/jobs">Jobs</a>
	{/snippet}
</PageHead>

<Card title="New project" sub="A project groups one or more workspaces (repositories).">
	<form class="stack" onsubmit={onCreate} novalidate>
		<div class="field">
			<label for="project-name">Project name</label>
			<input
				id="project-name"
				class="input"
				bind:value={name}
				maxlength="200"
				placeholder="e.g. coding-console"
				aria-describedby="project-name-hint"
				autocomplete="off"
			/>
			<p id="project-name-hint" class="muted hint">1–200 characters. Trimming happens before saving.</p>
		</div>
		{#if createError}
			<div role="alert" aria-live="assertive" data-testid="create-project-error">
				<Callout kind="err" title="Project not created">{createError}</Callout>
			</div>
		{/if}
		<div class="row">
			<button class="btn primary" type="submit" disabled={creating || !!nameIssue}>
				{creating ? 'Creating…' : 'Create project'}
			</button>
			{#if nameIssue}<span class="muted reason">{nameIssue}</span>{/if}
		</div>
	</form>
</Card>

<Card title="Projects" sub="Newest first. Open a project to manage its repositories." cls="flush">
	{#if data.listError}
		<div class="pad">
			<Unavailable reason={data.listError} />
		</div>
	{:else if data.projects.length === 0}
		<p class="empty pad" data-testid="projects-empty">
			No projects yet. Create your first project with the form above to start grouping repositories.
		</p>
	{:else}
		{#if actionError}
			<div role="alert" aria-live="assertive" class="pad" data-testid="project-action-error">
				<Callout kind="err" title="Action failed">{actionError}</Callout>
			</div>
		{/if}
		<div class="tbl-wrap">
			<table class="tbl">
				<thead>
					<tr>
						<th>Name</th>
						<th>Repositories</th>
						<th>Files</th>
						<th>Bytes</th>
						<th>Created</th>
						<th>Updated</th>
						<th class="r">Actions</th>
					</tr>
				</thead>
				<tbody>
					{#each data.projects as project (project.id)}
						{const repos = $derived(projectRepos(project))}
						{const files = $derived(repos.reduce((sum, repo) => sum + (repo.files ?? 0), 0))}
						{const bytes = $derived(repos.reduce((sum, repo) => sum + (repo.bytes ?? 0), 0))}
						<tr>
							<td>
								<a class="cell-title" href={projectPath(project.id)}>{project.name}</a>
								<span class="cell-sub mono">{project.id}</span>
							</td>
							<td>{repos.length}</td>
							<td>{files.toLocaleString('en-GB')}</td>
							<td>{formatBytes(bytes)}</td>
							<td>{formatTime(project.created_at)}</td>
							<td>{formatTime(project.updated_at)}</td>
							<td class="r">
								<div class="row actions-cell">
									<a class="btn sm" href={projectPath(project.id)}>Open</a>
									{#if confirmDeleteId === project.id}
										<button
											class="btn sm danger"
											type="button"
											disabled={deletingId === project.id}
											onclick={() => void onDelete(project.id)}
										>
											{deletingId === project.id ? 'Deleting…' : 'Confirm delete'}
										</button>
										<button class="btn sm" type="button" onclick={() => (confirmDeleteId = null)}>
											Cancel
										</button>
									{:else}
										<button
											class="btn sm danger"
											type="button"
											onclick={() => {
												confirmDeleteId = project.id;
												actionError = null;
											}}
										>
											Delete
										</button>
									{/if}
								</div>
							</td>
						</tr>
						{#if confirmDeleteId === project.id}
							<tr>
								<td colspan="7">
									<Callout kind="gap" title={`Delete ${project.name}?`}>
										<span>{DELETE_PROJECT_NOTE}</span>
									</Callout>
								</td>
							</tr>
						{/if}
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</Card>

<style>
	.hint {
		margin: 0;
		font-size: 12px;
	}
	.reason {
		font-size: 12px;
	}
	.pad {
		padding: 8px 16px 16px;
	}
	.empty {
		margin: 0;
	}
	.actions-cell {
		justify-content: flex-end;
		gap: 6px;
	}
</style>
