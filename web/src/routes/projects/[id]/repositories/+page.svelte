<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import ActionButton from '$lib/ui/ActionButton.svelte';
	import { fmt } from '$lib/format';
	import { formatBytes } from '$lib/helpers';
	import { addProjectRepo, createWorkspace, removeProjectRepo, uploadSourceArchive } from '$lib/api/client';
	import { ApiError } from '$lib/api/errors';
	import { normalizeSources } from '$lib/jobs/capabilities';
	import { SourceError, validateArchiveBytes, validateArchivePrefix } from '$lib/jobs/source-pack';
	import {
		MAX_PROJECT_REPOS,
		REMOVE_REPO_NOTE,
		addRepoName,
		buildEmptyWorkspaceRequest,
		buildGitWorkspaceRequest,
		buildUploadWorkspaceRequest,
		errorMessage,
		projectPath,
		projectRepos,
		repoNameError,
		repoSourceLabel,
	} from '$lib/projects/model';
	import type { Capabilities, ProjectMeta } from '$lib/api/types';

	interface Data {
		project: ProjectMeta;
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
	}
	let { data }: { data: Data } = $props();

	type AddMode = 'upload' | 'git' | 'empty';

	const repos = $derived(projectRepos(data.project));
	const sources = $derived(normalizeSources(data.capabilities));
	const atCap = $derived(repos.length >= MAX_PROJECT_REPOS);
	const overviewHref = $derived(projectPath(data.project.id));

	let mode = $state<AddMode>('upload');
	let repoName = $state('');
	let archiveFile = $state<File | null>(null);
	let archiveInput = $state<HTMLInputElement | null>(null);
	let archiveError = $state<string | null>(null);
	let gitRepo = $state('');
	let gitRef = $state('main');
	let pending = $state(false);
	let progress = $state('');
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let confirmDetachId = $state<string | null>(null);
	let detachingId = $state<string | null>(null);

	const nameIssue = $derived(repoNameError(repoName));
	const gitBuild = $derived(buildGitWorkspaceRequest(repoName, gitRepo, gitRef, sources.git.host));
	const gitProblem = $derived.by(() => {
		if (pending) return 'Working…';
		if (atCap) return `A project may hold at most ${MAX_PROJECT_REPOS} repositories.`;
		if (nameIssue) return nameIssue;
		if (!sources.git.enabled) return 'GitHub cloning is not enabled on this service.';
		return gitBuild.errors[0] ?? null;
	});
	const uploadProblem = $derived.by(() => {
		if (pending) return 'Working…';
		if (atCap) return `A project may hold at most ${MAX_PROJECT_REPOS} repositories.`;
		if (nameIssue) return nameIssue;
		if (archiveError) return 'Fix the archive problem above.';
		if (!archiveFile) return 'Choose a .tar.gz archive first.';
		return null;
	});
	const emptyProblem = $derived.by(() => {
		if (pending) return 'Working…';
		if (atCap) return `A project may hold at most ${MAX_PROJECT_REPOS} repositories.`;
		if (nameIssue) return nameIssue;
		return null;
	});

	function switchMode(next: AddMode) {
		if (mode === next) return;
		mode = next;
		error = null;
		notice = null;
	}

	async function onArchivePicked(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const chosen = input.files?.[0] ?? null;
		archiveFile = chosen;
		archiveError = null;
		error = null;
		notice = null;
		if (!chosen) return;
		try {
			const prefix = new Uint8Array(await chosen.slice(0, 3).arrayBuffer());
			validateArchivePrefix(prefix, chosen.size, sources.upload);
		} catch (err) {
			archiveError =
				err instanceof SourceError
					? err.message
					: 'Could not read the selected archive; choose the file again.';
		}
	}

	interface WorkHelpers {
		setProgress: (text: string) => void;
		setWorkspace: (id: string) => void;
	}

	async function work(fn: (helpers: WorkHelpers) => Promise<void>): Promise<boolean> {
		if (pending) return false;
		pending = true;
		error = null;
		notice = null;
		archiveError = null;
		let workspaceId: string | null = null;
		try {
			await fn({
				setProgress: (text) => {
					progress = text;
				},
				setWorkspace: (id) => {
					workspaceId = id;
				},
			});
			return true;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return false;
			const base = errorMessage(err, 'Could not add the repository.');
			error = workspaceId
				? `${base} (workspace ${workspaceId} was created before the failure; its id is shown here so it is not lost.)`
				: base;
			return false;
		} finally {
			pending = false;
			progress = '';
		}
	}

	async function addFromArchive() {
		if (uploadProblem || !archiveFile) return;
		const file = archiveFile;
		const chosenName = repoName.trim();
		const ok = await work(async ({ setProgress, setWorkspace }) => {
			const bytes = new Uint8Array(await file.arrayBuffer());
			validateArchiveBytes(bytes, sources.upload);
			setProgress('Uploading archive…');
			const upload = await uploadSourceArchive(bytes);
			setProgress(
				`Archive ${upload.id} uploaded (${fmt.n(upload.files)} files, ${formatBytes(upload.bytes)}). Creating workspace…`,
			);
			const ws = await createWorkspace(buildUploadWorkspaceRequest(repoName, upload.id));
			setWorkspace(ws.id);
			setProgress(`Workspace ${ws.id} created. Attaching repository to the project…`);
			await addProjectRepo(data.project.id, ws.id, addRepoName(repoName));
			await invalidateAll();
			notice = `Added repository "${chosenName}" from uploaded archive ${upload.id}.`;
		});
		if (ok) {
			repoName = '';
			archiveFile = null;
			archiveError = null;
			if (archiveInput) archiveInput.value = '';
		}
	}

	async function addFromGit() {
		if (gitProblem) return;
		const built = buildGitWorkspaceRequest(repoName, gitRepo, gitRef, sources.git.host);
		const request = built.request;
		if (!request) {
			error = built.errors.join(' ');
			return;
		}
		const refLabel = gitRef.trim() || 'main';
		const repoLabel = gitRepo.trim();
		const ok = await work(async ({ setProgress, setWorkspace }) => {
			setProgress(`Cloning ${repoLabel} at ${refLabel} into a workspace…`);
			const ws = await createWorkspace(request);
			setWorkspace(ws.id);
			setProgress(`Workspace ${ws.id} created. Attaching repository to the project…`);
			await addProjectRepo(data.project.id, ws.id, addRepoName(repoName));
			await invalidateAll();
			notice = `Cloned ${repoLabel} at ${refLabel} into workspace ${ws.id} and added it.`;
		});
		if (ok) {
			repoName = '';
			gitRepo = '';
			gitRef = 'main';
		}
	}

	async function addFromEmpty() {
		if (emptyProblem) return;
		const chosenName = repoName.trim();
		const ok = await work(async ({ setProgress, setWorkspace }) => {
			setProgress('Creating an empty workspace…');
			const ws = await createWorkspace(buildEmptyWorkspaceRequest(repoName));
			setWorkspace(ws.id);
			setProgress(`Workspace ${ws.id} created. Attaching repository to the project…`);
			await addProjectRepo(data.project.id, ws.id, addRepoName(repoName));
			await invalidateAll();
			notice = `Created empty workspace ${ws.id} and added it as repository "${chosenName}".`;
		});
		if (ok) repoName = '';
	}

	async function detach(workspaceId: string) {
		if (detachingId) return;
		detachingId = workspaceId;
		error = null;
		notice = null;
		try {
			await removeProjectRepo(data.project.id, workspaceId);
			confirmDetachId = null;
			await invalidateAll();
			notice = 'Repository detached from the project. The workspace and its files still exist.';
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			error = errorMessage(err, 'Could not remove the repository.');
		} finally {
			detachingId = null;
		}
	}
</script>

<svelte:head><title>Repositories · {data.project.name} · Coding</title></svelte:head>

{#if notice}
	<div role="status" aria-live="polite" data-testid="repo-notice">
		<div class="callout info"><strong>Done</strong><span>{notice}</span></div>
	</div>
{/if}
{#if error}
	<div role="alert" aria-live="assertive" data-testid="repo-error">
		<Callout kind="err" title="Repository action failed">{error}</Callout>
	</div>
{/if}
{#if progress}
	<div role="status" aria-live="polite" class="progress" data-testid="repo-progress">{progress}</div>
{/if}

<Card title="Repositories" sub={REMOVE_REPO_NOTE} cls="flush">
	{#snippet actions()}
		<a class="btn sm" href={overviewHref}>Project overview</a>
	{/snippet}
	{#if repos.length === 0}
		<p class="empty pad" data-testid="repos-empty">
			No repositories are attached to this project yet. Add one below.
		</p>
	{:else}
		<div class="tbl-wrap">
			<table class="tbl">
				<thead>
					<tr>
						<th>Repository</th>
						<th>Workspace</th>
						<th>Source</th>
						<th class="r">Revision</th>
						<th class="r">Files</th>
						<th class="r">Bytes</th>
						<th class="r">Actions</th>
					</tr>
				</thead>
				<tbody>
					{#each repos as repo (repo.workspace_id)}
						<tr>
							<td>
								<span class="cell-title">{repo.name}</span>
								<span class="cell-sub">position {repo.position + 1}</span>
							</td>
							<td class="mono">{repo.workspace_id}</td>
							<td>{repoSourceLabel(repo)}</td>
							<td class="r">r{repo.revision}</td>
							<td class="r">{repo.files.toLocaleString('en-GB')}</td>
							<td class="r">{formatBytes(repo.bytes)}</td>
							<td class="r">
								{#if confirmDetachId === repo.workspace_id}
									<div class="row actions-cell">
										<button
											class="btn sm danger"
											type="button"
											disabled={detachingId === repo.workspace_id}
											onclick={() => void detach(repo.workspace_id)}
										>
											{detachingId === repo.workspace_id ? 'Removing…' : 'Confirm remove'}
										</button>
										<button class="btn sm" type="button" onclick={() => (confirmDetachId = null)}>
											Cancel
										</button>
									</div>
								{:else}
									<button
										class="btn sm danger"
										type="button"
										onclick={() => {
											confirmDetachId = repo.workspace_id;
											error = null;
											notice = null;
										}}
									>
										Remove
									</button>
								{/if}
							</td>
						</tr>
						{#if confirmDetachId === repo.workspace_id}
							<tr>
								<td colspan="7">
									<Callout kind="gap" title={`Remove ${repo.name} from the project?`}>
										<span>{REMOVE_REPO_NOTE}</span>
										<span class="mono">Workspace {repo.workspace_id} stays intact.</span>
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

<Card
	title="Add repository"
	sub="Create a workspace from an uploaded archive, a GitHub clone or an empty tree, then attach it to this project."
>
	{#if data.capabilitiesMessage}
		<Callout kind="gap" title="Capabilities unavailable">
			{data.capabilitiesMessage} Showing fallback source limits; git cloning is treated as unavailable.
		</Callout>
	{/if}
	{#if atCap}
		<Callout kind="gap" title="Repository limit reached">
			A project may hold at most {MAX_PROJECT_REPOS} repositories. Remove one before adding another.
		</Callout>
	{/if}

	<div class="stack add-stack">
		<div class="seg" role="group" aria-label="Repository source">
			<button
				type="button"
				class="tab"
				class:on={mode === 'upload'}
				aria-pressed={mode === 'upload'}
				onclick={() => switchMode('upload')}
			>
				Upload archive
			</button>
			<button
				type="button"
				class="tab"
				class:on={mode === 'git'}
				aria-pressed={mode === 'git'}
				onclick={() => switchMode('git')}
			>
				GitHub clone
			</button>
			<button
				type="button"
				class="tab"
				class:on={mode === 'empty'}
				aria-pressed={mode === 'empty'}
				onclick={() => switchMode('empty')}
			>
				Empty workspace
			</button>
		</div>

		<div class="field">
			<label for="repo-name">Repository name</label>
			<input
				id="repo-name"
				class="input"
				bind:value={repoName}
				maxlength="200"
				placeholder="e.g. coding-api"
				autocomplete="off"
				aria-describedby="repo-name-hint"
			/>
			<p id="repo-name-hint" class="muted hint">
				1–200 characters. Used as the workspace name and the repository name in this project.
			</p>
		</div>

		{#if mode === 'upload'}
			<div class="stack source-panel">
				<div class="field">
					<label for="repo-archive">
						Source archive (.tar.gz, max {formatBytes(sources.upload.maxCompressedBytes)} compressed)
					</label>
					<input
						id="repo-archive"
						class="input"
						type="file"
						accept=".tar.gz,.tgz,application/gzip"
						bind:this={archiveInput}
						onchange={onArchivePicked}
						aria-describedby="repo-archive-hint"
					/>
					<p id="repo-archive-hint" class="muted hint">
						Uploaded as raw application/gzip to POST /api/sources, turned into a workspace with POST
						/api/workspaces, then attached with POST /api/projects/add_repo.
					</p>
				</div>
				<p class="muted limit-line" data-testid="upload-limits">
					Visible limits: {formatBytes(sources.upload.maxCompressedBytes)} compressed ·
					{formatBytes(sources.upload.maxExpandedBytes)} expanded ·
					{fmt.n(sources.upload.maxEntries)} entries · {formatBytes(sources.upload.maxFileBytes)} per file.
				</p>
				{#if archiveError}
					<div role="alert" aria-live="assertive" data-testid="archive-error">
						<Callout kind="err" title="Archive problem">{archiveError}</Callout>
					</div>
				{/if}
				{#if archiveFile && !archiveError}
					<p class="muted selected-file">
						Selected {archiveFile.name} ({formatBytes(archiveFile.size)}).
					</p>
				{/if}
				<div class="row">
					<ActionButton primary disabledReason={uploadProblem} onclick={() => void addFromArchive()}>
						Upload archive and add repository
					</ActionButton>
				</div>
			</div>
		{:else if mode === 'git'}
			<div class="stack source-panel">
				{#if !sources.git.enabled}
					<Callout kind="gap" title="GitHub clone unavailable">
						Git workspace import is not enabled on this service (the GitHub App or allowlist is not
						configured). Upload an archive or create an empty workspace instead.
					</Callout>
				{/if}
				<div class="form-grid">
					<div class="field">
						<label for="repo-git-owner">Repository (owner/repo)</label>
						<input
							id="repo-git-owner"
							class="input"
							bind:value={gitRepo}
							placeholder="nonagenticai/coding"
							spellcheck="false"
						/>
					</div>
					<div class="field">
						<label for="repo-git-ref">Git ref (branch, tag or commit)</label>
						<input
							id="repo-git-ref"
							class="input"
							bind:value={gitRef}
							placeholder="main"
							spellcheck="false"
						/>
					</div>
				</div>
				<p class="note">
					Cloned shallow (depth 1) from {sources.git.host} through the server's GitHub App. Only repositories on
					the server's allowlist can be cloned; other repositories must be uploaded as an archive.
				</p>
				{#if gitBuild.errors.length > 0 && gitRepo.trim() !== ''}
					<ul class="hint-errors" data-testid="git-errors">
						{#each gitBuild.errors as problem (problem)}
							<li>{problem}</li>
						{/each}
					</ul>
				{/if}
				<div class="row">
					<ActionButton primary disabledReason={gitProblem} onclick={() => void addFromGit()}>
						Clone repository and add
					</ActionButton>
				</div>
			</div>
		{:else}
			<div class="stack source-panel">
				<p class="muted note-block">
					Creates a new empty workspace with POST /api/workspaces (<code>from.kind = "empty"</code>) and
					attaches it to this project as a repository. Files can be added to the workspace later.
				</p>
				<div class="row">
					<ActionButton primary disabledReason={emptyProblem} onclick={() => void addFromEmpty()}>
						Create empty repository
					</ActionButton>
				</div>
			</div>
		{/if}
	</div>
</Card>

<style>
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
	.add-stack {
		gap: 12px;
	}
	.source-panel {
		border-top: 1px solid var(--line-2);
		padding-top: 12px;
	}
	.hint {
		margin: 0;
		font-size: 12px;
	}
	.limit-line,
	.selected-file {
		margin: 0;
		font-size: 12.5px;
	}
	.hint-errors {
		margin: 0;
		padding-left: 18px;
		font-size: 12px;
		color: var(--err);
	}
	.note-block {
		margin: 0;
	}
	.progress {
		font-size: 12.5px;
		color: var(--muted);
		overflow-wrap: anywhere;
	}
</style>
