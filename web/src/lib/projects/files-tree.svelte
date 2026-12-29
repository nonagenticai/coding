<script lang="ts">
	import { untrack } from 'svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import { formatBytes } from '$lib/helpers';
	import { errorMessage } from '$lib/projects/model';
	import { workspaceSearch } from './files-api';
	import { buildSearchRequest, treeRows, type SearchResponse, type TreeEntry } from './files-model';
	import { ApiError } from '$lib/api/errors';
	import type { ProjectRepo } from '$lib/api/types';

	let {
		repos,
		workspaceId,
		entries,
		truncated,
		loading,
		error,
		selectedPath,
		onSelectWorkspace,
		onOpenFile,
		onRefresh,
	}: {
		repos: ProjectRepo[];
		workspaceId: string | null;
		entries: TreeEntry[];
		truncated: boolean;
		loading: boolean;
		error: string | null;
		selectedPath: string | null;
		onSelectWorkspace: (id: string) => void;
		onOpenFile: (path: string, line?: number) => void;
		onRefresh: () => void;
	} = $props();

	let expanded = $state<Set<string>>(new Set());
	let pathFilter = $state('');
	let pattern = $state('');
	let regex = $state(false);
	let caseSensitive = $state(true);
	let pathPrefix = $state('');
	let searchLoading = $state(false);
	let searchError = $state<string | null>(null);
	let searchResult = $state<SearchResponse | null>(null);
	let searchToken = 0;

	// Reset tree/search UI when the selected workspace changes (not on tree refresh).
	$effect(() => {
		const id = workspaceId;
		untrack(() => {
			void id;
			expanded = new Set();
			pathFilter = '';
			pattern = '';
			regex = false;
			caseSensitive = true;
			pathPrefix = '';
			searchError = null;
			searchResult = null;
			searchLoading = false;
			searchToken += 1;
		});
	});

	const rows = $derived(treeRows(entries, expanded, pathFilter));
	const filtering = $derived(pathFilter.trim() !== '');
	const selectedRepo = $derived(repos.find((repo) => repo.workspace_id === workspaceId) ?? null);

	function toggleDir(path: string) {
		const next = new Set(expanded);
		if (next.has(path)) next.delete(path);
		else next.add(path);
		expanded = next;
	}

	function onWorkspaceChange(event: Event) {
		const id = (event.currentTarget as HTMLSelectElement).value;
		if (id) onSelectWorkspace(id);
	}

	async function submitSearch(event: Event) {
		event.preventDefault();
		if (!workspaceId) return;
		if (pattern.length === 0) {
			searchError = 'Enter text to search for.';
			searchResult = null;
			return;
		}
		const token = (searchToken += 1);
		searchLoading = true;
		searchError = null;
		try {
			const response = await workspaceSearch(
				buildSearchRequest(workspaceId, pattern, {
					regex,
					caseSensitive,
					pathPrefix: pathPrefix.trim() || undefined,
				}),
			);
			if (token !== searchToken) return;
			searchResult = response;
		} catch (err) {
			if (token !== searchToken) return;
			if (err instanceof ApiError && err.status === 401) return;
			searchResult = null;
			searchError = errorMessage(err, 'Search failed.');
		} finally {
			if (token === searchToken) searchLoading = false;
		}
	}
</script>

<Card
	title="Files"
	sub={selectedRepo
		? `${selectedRepo.name} · workspace ${selectedRepo.workspace_id}`
		: 'Choose a repository to browse its workspace tree.'}
>
	{#snippet actions()}
		<button class="btn sm" type="button" disabled={loading || !workspaceId} onclick={onRefresh}>
			{loading ? 'Loading…' : 'Refresh'}
		</button>
	{/snippet}

	<div class="stack">
		<div class="field">
			<label for="files-workspace">Repository / workspace</label>
			<select id="files-workspace" class="input" value={workspaceId ?? ''} onchange={onWorkspaceChange}>
				{#each repos as repo (repo.workspace_id)}
					<option value={repo.workspace_id}>
						{repo.name} — {repo.workspace_id}
					</option>
				{/each}
			</select>
		</div>

		<div class="field">
			<label for="files-path-filter">Filter paths</label>
			<input
				id="files-path-filter"
				class="input"
				bind:value={pathFilter}
				placeholder="e.g. src/lib"
				spellcheck="false"
				autocomplete="off"
			/>
		</div>

		<form class="stack search-form" onsubmit={submitSearch}>
			<div class="field">
				<label for="files-content-search">Search file contents</label>
				<div class="row search-row">
					<input
						id="files-content-search"
						class="input"
						bind:value={pattern}
						placeholder="literal text or regex"
						spellcheck="false"
						autocomplete="off"
					/>
					<button class="btn sm" type="submit" disabled={searchLoading || !workspaceId}>
						{searchLoading ? 'Searching…' : 'Search'}
					</button>
				</div>
			</div>
			<div class="field">
				<label for="files-search-prefix">Path prefix (optional)</label>
				<input
					id="files-search-prefix"
					class="input"
					bind:value={pathPrefix}
					placeholder="e.g. src/lib"
					spellcheck="false"
					autocomplete="off"
				/>
			</div>
			<div class="row search-options">
				<label class="check">
					<input type="checkbox" bind:checked={regex} /> Treat as regular expression
				</label>
				<label class="check">
					<input type="checkbox" bind:checked={caseSensitive} /> Case sensitive
				</label>
			</div>
			<p class="note">
				Search runs on the service over the workspace's text files (POST /api/workspaces/search); binary and
				symlink entries are skipped, and the response reports files searched and truncation.
			</p>
		</form>

		{#if searchError}
			<Callout kind="err" title="Search failed">{searchError}</Callout>
		{/if}
		{#if searchResult}
			<div class="search-results" data-testid="files-search-results">
				<p class="muted search-meta">
					{searchResult.hits.length} hit{searchResult.hits.length === 1 ? '' : 's'} · {searchResult.files_searched}
					files · {formatBytes(searchResult.bytes_searched)} searched{#if searchResult.truncated}{' '}
						· incomplete{searchResult.files_remaining
							? `: ${searchResult.files_remaining} files not finished`
							: ''}, narrow the search{/if}
				</p>
				{#if searchResult.hits.length === 0}
					<p class="empty">No matches.</p>
				{:else}
					<ul class="hits">
						{#each searchResult.hits as hit, index (index)}
							<li>
								<button
									type="button"
									class="hit"
									title={`Open ${hit.path}`}
									onclick={() => onOpenFile(hit.path, hit.line)}
								>
									<span class="mono hit-loc">{hit.path}:{hit.line}:{hit.column}</span>
									<span class="mono hit-text">{hit.text}</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		{/if}

		{#if error}
			<Callout kind="err" title="Could not load the tree">{error}</Callout>
		{/if}
		{#if truncated}
			<Callout kind="gap" title="Tree listing truncated">
				The service capped the tree listing; not all files are shown. Use the path filter or search for a
				specific file.
			</Callout>
		{/if}

		<div class="tree" data-testid="files-tree">
			{#if loading}
				<p class="empty">Loading tree…</p>
			{:else if entries.length === 0}
				<p class="empty">This workspace has no files yet.</p>
			{:else if rows.length === 0}
				<p class="empty">No file paths match “{pathFilter.trim()}”.</p>
			{:else}
				{#each rows as row (`${row.kind}:${row.path}`)}
					{#if row.kind === 'dir'}
						<button
							type="button"
							class="tree-row dir"
							style={`padding-left:${8 + row.depth * 14}px`}
							aria-expanded={expanded.has(row.path)}
							onclick={() => toggleDir(row.path)}
						>
							<span class="arrow" aria-hidden="true">{expanded.has(row.path) ? '▾' : '▸'}</span>
							<span class="name">{row.name}/</span>
							<span class="dir-count">{row.childCount ?? 0}</span>
						</button>
					{:else}
						<button
							type="button"
							class={['tree-row file', { on: selectedPath === row.path }]}
							style={`padding-left:${8 + row.depth * 14 + (filtering ? 0 : 16)}px`}
							title={row.path}
							aria-current={selectedPath === row.path ? 'true' : undefined}
							onclick={() => onOpenFile(row.path)}
						>
							<span class="name">{row.name}</span>
							{#if row.entry?.binary}<span class="tag">bin</span>{/if}
							{#if row.entry?.symlink}<span class="tag">link</span>{/if}
						</button>
					{/if}
				{/each}
			{/if}
		</div>
		<p class="note">
			{entries.length} file{entries.length === 1 ? '' : 's'} listed. Opening a file reads it with POST /api/workspaces/read.
		</p>
	</div>
</Card>

<style>
	.search-form {
		gap: 6px;
	}
	.search-row {
		flex-wrap: nowrap;
		align-items: stretch;
	}
	.search-row .input {
		flex: 1;
		min-width: 0;
	}
	.search-options {
		gap: 12px;
		flex-wrap: wrap;
	}
	.check {
		display: inline-flex;
		gap: 6px;
		align-items: center;
		font-size: 12.5px;
		color: var(--muted);
	}
	.search-results {
		border: 1px solid var(--line-2);
		border-radius: 6px;
		padding: 8px;
		display: grid;
		gap: 6px;
		max-height: 240px;
		overflow: auto;
	}
	.search-meta {
		margin: 0;
		font-size: 12px;
	}
	.hits {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 2px;
	}
	.hit {
		width: 100%;
		text-align: left;
		border: 0;
		background: none;
		padding: 4px 6px;
		border-radius: 4px;
		cursor: pointer;
		display: grid;
		gap: 1px;
		color: inherit;
	}
	.hit:hover {
		background: color-mix(in srgb, var(--accent) 8%, transparent);
	}
	.hit-loc {
		color: var(--accent);
		font-size: 12px;
	}
	.hit-text {
		color: var(--muted);
		font-size: 12px;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.tree {
		border: 1px solid var(--line-2);
		border-radius: 6px;
		padding: 4px;
		max-height: 520px;
		overflow: auto;
		display: grid;
		gap: 1px;
		align-content: start;
	}
	.tree-row {
		display: flex;
		align-items: center;
		gap: 6px;
		width: 100%;
		border: 0;
		background: none;
		color: inherit;
		text-align: left;
		padding: 5px 8px;
		border-radius: 4px;
		cursor: pointer;
		min-width: 0;
		font-size: 13px;
	}
	.tree-row:hover {
		background: color-mix(in srgb, var(--accent) 8%, transparent);
	}
	.tree-row.on {
		background: color-mix(in srgb, var(--accent) 14%, transparent);
		color: var(--fg);
	}
	.tree-row.dir {
		font-weight: 500;
	}
	.arrow {
		flex: none;
		width: 12px;
		color: var(--muted);
	}
	.name {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		min-width: 0;
	}
	.tree-row.file .name {
		font-family: var(--mono);
		font-size: 12.5px;
	}
	.dir-count {
		margin-left: auto;
		font: 500 11px var(--mono);
		color: var(--faint);
	}
	.tag {
		margin-left: auto;
		font: 500 10.5px var(--mono);
		padding: 1px 5px;
		border-radius: 999px;
		background: var(--sunk);
		color: var(--muted);
		flex: none;
	}
</style>
