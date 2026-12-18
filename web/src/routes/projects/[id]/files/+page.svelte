<script lang="ts">
	import { untrack } from 'svelte';
	import { replaceState } from '$app/navigation';
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Toast from '$lib/ui/Toast.svelte';
	import { toast } from '$lib/ui/toaster.svelte';
	import { errorMessage, projectPath, projectRepos } from '$lib/projects/model';
	import { formatBytes } from '$lib/helpers';
	import { ApiError } from '$lib/api/errors';
	import type { Capabilities, ProjectMeta, WorkspaceMeta } from '$lib/api/types';
	import FilesTree from '$lib/projects/files-tree.svelte';
	import FilesViewer from '$lib/projects/files-viewer.svelte';
	import FilesOps from '$lib/projects/files-ops.svelte';
	import FilesHistory from '$lib/projects/files-history.svelte';
	import FilesRevisionDiff from '$lib/projects/files-revision-diff.svelte';
	import FilesBlob from '$lib/projects/files-blob.svelte';
	import {
		loadWorkspaceTree,
		workspaceApply,
		workspaceRead,
		workspaceStatus,
		workspaceSymbols,
	} from '$lib/projects/files-api';
	import {
		buildApplyRequest,
		buildReadRequest,
		buildSymbolsRequest,
		describeApplyError,
		filesUrl,
		selectInitialWorkspace,
		type ApplyErrorInfo,
		type EditOp,
		type OutlineSymbol,
		type ReadFile,
		type TreeEntry,
	} from '$lib/projects/files-model';

	interface Data {
		project: ProjectMeta;
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
		workspace: string | null;
		path: string | null;
	}
	let { data }: { data: Data } = $props();

	const repos = $derived(projectRepos(data.project));

	let workspaceId = $state<string | null>(untrack(() => selectInitialWorkspace(repos, data.workspace)));
	let pendingPath = $state<string | null>(untrack(() => data.path));

	let meta = $state<WorkspaceMeta | null>(null);
	let revision = $state<number | null>(null);
	let entries = $state<TreeEntry[]>([]);
	let treeTruncated = $state(false);
	let loadingTree = $state(false);
	let treeError = $state<string | null>(null);

	let selectedPath = $state<string | null>(null);
	let file = $state<ReadFile | null>(null);
	let loadingFile = $state(false);
	let fileError = $state<string | null>(null);
	let symbols = $state<OutlineSymbol[]>([]);
	let symbolsNotice = $state<string | null>(null);
	let focusLine = $state<number | null>(null);

	let applying = $state(false);
	let applyError = $state<ApplyErrorInfo | null>(null);
	let notice = $state<string | null>(null);

	let workspaceToken = 0;
	let fileToken = 0;

	const workspaceLabel = $derived.by(() => {
		const repo = repos.find((entry) => entry.workspace_id === workspaceId);
		if (repo) return repo.name;
		return meta?.name ?? workspaceId ?? 'workspace';
	});

	// Keep ?workspace= and ?path= in the URL so other pages can deep-link to a file.
	$effect(() => {
		const url = filesUrl(data.project.id, workspaceId, selectedPath ?? pendingPath);
		if (typeof window === 'undefined') return;
		const current = window.location.pathname + window.location.search;
		if (current !== url) replaceState(url, {});
	});

	// Load the workspace tree and status whenever the selected repository changes.
	$effect(() => {
		const id = workspaceId;
		if (!id) return;
		untrack(() => void loadWorkspace(id));
	});

	async function loadWorkspace(id: string) {
		const token = (workspaceToken += 1);
		loadingTree = true;
		treeError = null;
		applyError = null;
		notice = null;
		try {
			const [tree, status] = await Promise.all([loadWorkspaceTree(id), workspaceStatus(id)]);
			if (token !== workspaceToken || workspaceId !== id) return;
			entries = tree.entries;
			treeTruncated = tree.truncated;
			meta = status;
			revision = status.revision;
			const target = pendingPath;
			pendingPath = null;
			if (target) {
				if (entries.some((entry) => entry.path === target) || tree.truncated) {
					await openFile(target, null, false);
				} else {
					selectedPath = null;
					file = null;
					fileError = `The linked path ${target} is not in this workspace's tree.`;
				}
			}
		} catch (err) {
			if (token !== workspaceToken || workspaceId !== id) return;
			if (err instanceof ApiError && err.status === 401) return;
			treeError = errorMessage(err, 'Could not load the workspace.');
			entries = [];
			treeTruncated = false;
			meta = null;
			revision = null;
		} finally {
			if (token === workspaceToken) loadingTree = false;
		}
	}

	async function refreshWorkspaceState(id: string, reloadCurrentFile: boolean) {
		const token = (workspaceToken += 1);
		try {
			const [tree, status] = await Promise.all([loadWorkspaceTree(id), workspaceStatus(id)]);
			if (token !== workspaceToken || workspaceId !== id) return;
			entries = tree.entries;
			treeTruncated = tree.truncated;
			meta = status;
			revision = status.revision;
			treeError = null;
			if (reloadCurrentFile && selectedPath) {
				const path = selectedPath;
				const stillThere = entries.some((entry) => entry.path === path) || tree.truncated;
				if (stillThere) {
					await openFile(path, null, false);
				} else {
					file = null;
					selectedPath = null;
					symbols = [];
					symbolsNotice = null;
					fileError = null;
					notice = `The previously open file ${path} is no longer in the workspace.`;
				}
			}
		} catch (err) {
			if (token !== workspaceToken || workspaceId !== id) return;
			if (err instanceof ApiError && err.status === 401) return;
			treeError = errorMessage(err, 'Could not reload the workspace.');
		}
	}

	async function openFile(path: string, line: number | null = null, syncRevision = true) {
		if (!workspaceId) return;
		const id = workspaceId;
		const token = (fileToken += 1);
		selectedPath = path;
		focusLine = line;
		loadingFile = true;
		fileError = null;
		applyError = null;
		symbols = [];
		symbolsNotice = null;
		try {
			const response = await workspaceRead(buildReadRequest(id, path));
			if (token !== fileToken || workspaceId !== id) return;
			const nextFile = Array.isArray(response.files) ? (response.files[0] ?? null) : null;
			if (!nextFile) {
				file = null;
				fileError = `The service returned no content for ${path}.`;
				return;
			}
			file = nextFile;
			loadingFile = false;
			if (syncRevision) {
				void workspaceStatus(id)
					.then((status) => {
						if (token === fileToken && workspaceId === id) {
							meta = status;
							revision = status.revision;
						}
					})
					.catch(() => {});
			}
			if (!nextFile.binary && !nextFile.symlink) {
				try {
					const outline = await workspaceSymbols(buildSymbolsRequest(id, path));
					if (token !== fileToken || workspaceId !== id) return;
					symbols = Array.isArray(outline.symbols) ? outline.symbols : [];
					const unsupported = outline.unsupported?.[0];
					if (symbols.length === 0 && unsupported) {
						symbolsNotice = `No symbol parser for ${unsupported.language}; symbol selection is unavailable for this file.`;
					} else if (outline.truncated) {
						symbolsNotice = 'The symbol outline was truncated by the service.';
					} else if (symbols.length === 0) {
						symbolsNotice = 'No symbols were found in this file.';
					} else {
						symbolsNotice = null;
					}
				} catch (err) {
					if (token !== fileToken || workspaceId !== id) return;
					if (err instanceof ApiError && err.status === 401) return;
					symbols = [];
					symbolsNotice = errorMessage(err, 'Symbol outline unavailable for this file.');
				}
			}
		} catch (err) {
			if (token !== fileToken || workspaceId !== id) return;
			if (err instanceof ApiError && err.status === 401) return;
			file = null;
			fileError = errorMessage(err, `Could not read ${path}.`);
		} finally {
			if (token === fileToken) loadingFile = false;
		}
	}

	function selectWorkspace(id: string) {
		if (id === workspaceId) return;
		workspaceId = id;
		pendingPath = null;
		selectedPath = null;
		file = null;
		fileError = null;
		symbols = [];
		symbolsNotice = null;
		focusLine = null;
		applyError = null;
		notice = null;
		fileToken += 1;
	}

	function openTreeFile(path: string, line?: number) {
		void openFile(path, line ?? null, true);
	}

	function reloadFile() {
		if (selectedPath) void openFile(selectedPath, null, true);
	}

	function refreshTree() {
		if (workspaceId) void refreshWorkspaceState(workspaceId, true);
	}

	async function reloadEverything() {
		applyError = null;
		if (workspaceId) await refreshWorkspaceState(workspaceId, true);
	}

	async function onApply(ops: EditOp[], message: string): Promise<boolean> {
		if (!workspaceId || applying) return false;
		const id = workspaceId;
		applying = true;
		applyError = null;
		notice = null;
		try {
			const response = await workspaceApply(buildApplyRequest(id, revision, ops));
			if (workspaceId !== id) return false;
			revision = response.revision;
			toast(`${message} · workspace revision r${response.revision}`);
			await refreshWorkspaceState(id, true);
			return true;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return false;
			applyError = describeApplyError(err, revision);
			return false;
		} finally {
			applying = false;
		}
	}

	async function onRestored() {
		if (!workspaceId) return;
		notice = 'Workspace restored from history.';
		await refreshWorkspaceState(workspaceId, true);
	}
</script>

<svelte:head><title>Files · {data.project.name} · Coding</title></svelte:head>

<Callout kind="info" title="Saving changes updates this workspace only">
	<span>
		Edits and file operations apply to this workspace through POST /api/workspaces/apply with an expected
		revision; they never write to GitHub or any remote repository. Publishing to GitHub is a separate,
		explicit action from the
		<a href={projectPath(data.project.id, 'actions')}>Actions</a> tab (repository setup lives on the
		<a href={projectPath(data.project.id, 'repositories')}>Repositories</a> tab).
	</span>
</Callout>

{#if notice}
	<div role="status" aria-live="polite" data-testid="files-notice">
		<Callout kind="info" title="Files">{notice}</Callout>
	</div>
{/if}

{#if applyError}
	<div role="alert" aria-live="assertive" data-testid="files-apply-error">
		<Callout kind="err" title={applyError.conflict ? 'Revision conflict' : 'Change not applied'}>
			<span class="error-detail">{applyError.message}</span>
			{#if applyError.currentRevision !== null}
				<span class="error-detail mono">
					Current workspace revision: r{applyError.currentRevision}
				</span>
			{/if}
			<span class="error-actions">
				<button class="btn sm" type="button" onclick={() => void reloadEverything()}>
					Reload workspace and file
				</button>
			</span>
		</Callout>
	</div>
{/if}

{#if repos.length === 0}
	<Card title="Files" sub="Browse and edit the files of the workspaces attached to this project.">
		<Callout kind="info" title="No repositories in this project">
			Attach a repository (workspace) from the
			<a href={projectPath(data.project.id, 'repositories')}>Repositories</a> tab first, then return here to browse
			and edit its files.
		</Callout>
	</Card>
{:else}
	{#if meta}
		<p class="muted workspace-meta" data-testid="files-workspace-meta">
			Workspace {meta.id} · revision r{meta.revision} · {meta.files.toLocaleString('en-GB')} files ·
			{formatBytes(meta.bytes)} · base {meta.base_kind}{#if meta.base_repo}{` ${meta.base_repo}${meta.base_ref ? `@${meta.base_ref}` : ''}`}{/if}
		</p>
	{/if}
	<div class="files-grid">
		<FilesTree
			{repos}
			{workspaceId}
			{entries}
			truncated={treeTruncated}
			loading={loadingTree}
			error={treeError}
			{selectedPath}
			onSelectWorkspace={selectWorkspace}
			onOpenFile={openTreeFile}
			onRefresh={refreshTree}
		/>
		<div class="stack">
			<FilesViewer
				{file}
				path={selectedPath}
				loading={loadingFile}
				error={fileError}
				{symbols}
				{symbolsNotice}
				{revision}
				{applying}
				{focusLine}
				{onApply}
				onReload={reloadFile}
			/>
			<FilesOps {workspaceId} {entries} currentPath={selectedPath} pending={applying} {onApply} />
		</div>
	</div>
	<FilesHistory
		{workspaceId}
		{workspaceLabel}
		currentRevision={revision}
		refreshKey={revision ?? 0}
		{onRestored}
	/>
	<FilesRevisionDiff {workspaceId} currentRevision={revision} refreshKey={revision ?? 0} />
	<FilesBlob
		{workspaceId}
		{entries}
		currentPath={selectedPath}
		currentRevision={revision}
		refreshKey={revision ?? 0}
	/>
{/if}

<Toast />

<style>
	.workspace-meta {
		margin: 0;
		font-size: 12.5px;
	}
	.files-grid {
		display: grid;
		grid-template-columns: minmax(260px, 340px) minmax(0, 1fr);
		gap: 16px;
		align-items: start;
	}
	.error-detail {
		display: block;
	}
	.error-actions {
		display: inline-flex;
		gap: 8px;
		margin-top: 8px;
	}
	@media (max-width: 980px) {
		.files-grid {
			grid-template-columns: minmax(0, 1fr);
		}
	}
</style>
