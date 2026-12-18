<script lang="ts">
	import { untrack } from 'svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { formatBytes, formatTime } from '$lib/helpers';
	import { errorMessage } from '$lib/projects/model';
	import { ApiError } from '$lib/api/errors';
	import { workspaceCheckpoint, workspaceDiff, workspaceRestore, workspaceRevisions } from './files-api';
	import FilesDiff from './files-diff.svelte';
	import {
		HISTORY_REVISION_PAGE_LIMIT,
		buildCheckpointRequest,
		buildDiffRequest,
		buildRestoreRequest,
		buildRevisionsRequest,
		latestRevisionsAfter,
		olderRevisionsAfter,
		validateCheckpointLabel,
		type DiffSummary,
		type WorkspaceRevision,
	} from './files-model';

	let {
		workspaceId,
		workspaceLabel,
		currentRevision,
		refreshKey,
		onRestored,
	}: {
		workspaceId: string | null;
		workspaceLabel: string;
		currentRevision: number | null;
		refreshKey: number;
		onRestored: () => Promise<void> | void;
	} = $props();

	let revisions = $state<WorkspaceRevision[]>([]);
	let loadingRevisions = $state(false);
	let revError = $state<string | null>(null);
	let loadToken = 0;
	let lastWorkspace: string | null | undefined = undefined;
	let lastRefresh: number | null = null;
	let lastCurrent: number | null | undefined = undefined;

	let checkpointLabel = $state('');
	let checkpointing = $state(false);
	let checkpointError = $state<string | null>(null);
	let checkpointNotice = $state<string | null>(null);

	let restoreConfirm = $state<number | null>(null);
	let restoring = $state(false);
	let restoreError = $state<string | null>(null);
	let restoreNotice = $state<string | null>(null);

	let diffSummary = $state<DiffSummary | null>(null);
	let diffLoading = $state(false);
	let diffError = $state<string | null>(null);

	const ordered = $derived([...revisions].reverse());
	const oldestRevision = $derived(
		revisions.length === 0 ? null : revisions.reduce((min, entry) => Math.min(min, entry.revision), Infinity),
	);
	const hasOlder = $derived(oldestRevision !== null && oldestRevision > 0);
	const labelIssue = $derived(validateCheckpointLabel(checkpointLabel));
	const checkpointProblem = $derived.by(() => {
		if (!workspaceId) return 'No workspace selected.';
		if (checkpointing) return 'Saving…';
		if (checkpointLabel.trim().length === 0) return 'Enter a checkpoint message.';
		if (labelIssue) return labelIssue;
		return null;
	});
	const restoreTarget = $derived(
		restoreConfirm === null ? null : (revisions.find((r) => r.revision === restoreConfirm) ?? null),
	);

	// Reload the newest revision page when the workspace, the applied mutation (refreshKey) or
	// the current revision changes. The initial load waits for a known current revision so it can
	// anchor the oldest-first API at the newest page instead of showing the oldest 50 revisions.
	$effect(() => {
		const id = workspaceId;
		const key = refreshKey;
		const current = currentRevision;
		untrack(() => {
			if (!id) {
				lastWorkspace = id;
				lastRefresh = key;
				lastCurrent = current;
				loadToken += 1;
				revisions = [];
				loadingRevisions = false;
				revError = null;
				return;
			}
			if (id !== lastWorkspace) {
				lastWorkspace = id;
				lastRefresh = key;
				lastCurrent = current;
				diffSummary = null;
				diffError = null;
				diffLoading = false;
				revisions = [];
				revError = null;
				loadingRevisions = current !== null;
				if (current !== null) void loadRevisions(id, true, current);
				return;
			}
			if (key !== lastRefresh || current !== lastCurrent) {
				lastRefresh = key;
				lastCurrent = current;
				diffSummary = null;
				diffError = null;
				diffLoading = false;
				if (current !== null) {
					void loadRevisions(id, true, current);
				} else {
					loadToken += 1;
					revisions = [];
					loadingRevisions = false;
					revError = null;
				}
			}
		});
	});

	// Clear per-workspace forms/notices when switching repository.
	$effect(() => {
		const id = workspaceId;
		untrack(() => {
			void id;
			checkpointLabel = '';
			checkpointError = null;
			checkpointNotice = null;
			restoreConfirm = null;
			restoreError = null;
			restoreNotice = null;
			diffSummary = null;
			diffError = null;
			diffLoading = false;
		});
	});

	function sortedUniqueRevisions(entries: WorkspaceRevision[]): WorkspaceRevision[] {
		const byRevision = new Map<number, WorkspaceRevision>();
		for (const entry of entries) {
			if (Number.isSafeInteger(entry.revision) && entry.revision >= 0) {
				byRevision.set(entry.revision, entry);
			}
		}
		return [...byRevision.values()].sort((left, right) => left.revision - right.revision);
	}

	async function loadRevisions(id: string, reset: boolean, current: number | null, olderThan?: number) {
		const token = (loadToken += 1);
		loadingRevisions = true;
		if (reset) revError = null;
		try {
			const opts: { limit: number; after?: number } = { limit: HISTORY_REVISION_PAGE_LIMIT };
			if (reset) {
				const after = latestRevisionsAfter(current, HISTORY_REVISION_PAGE_LIMIT);
				if (after !== undefined) opts.after = after;
			} else if (olderThan !== undefined) {
				const after = olderRevisionsAfter(olderThan, HISTORY_REVISION_PAGE_LIMIT);
				if (after !== undefined) opts.after = after;
			}
			const response = await workspaceRevisions(buildRevisionsRequest(id, opts));
			if (token !== loadToken || workspaceId !== id) return;
			const page = Array.isArray(response.revisions) ? response.revisions : [];
			if (reset) {
				revisions = sortedUniqueRevisions(page);
			} else {
				const older = olderThan === undefined ? page : page.filter((entry) => entry.revision < olderThan);
				revisions = sortedUniqueRevisions([...revisions, ...older]);
			}
		} catch (err) {
			if (token !== loadToken || workspaceId !== id) return;
			if (err instanceof ApiError && err.status === 401) return;
			revError = errorMessage(err, 'Could not load workspace revisions.');
			if (reset) revisions = [];
		} finally {
			if (token === loadToken) loadingRevisions = false;
		}
	}

	async function loadMore() {
		if (!workspaceId || loadingRevisions || oldestRevision === null || oldestRevision <= 0) return;
		await loadRevisions(workspaceId, false, currentRevision, oldestRevision);
	}

	async function saveCheckpoint(event: Event) {
		event.preventDefault();
		if (!workspaceId || checkpointProblem) return;
		const built = buildCheckpointRequest(workspaceId, checkpointLabel);
		if (!built.ok || !built.request) {
			checkpointError = built.errors.join(' ');
			return;
		}
		checkpointing = true;
		checkpointError = null;
		checkpointNotice = null;
		try {
			const response = await workspaceCheckpoint(built.request);
			checkpointNotice = `Labelled revision r${response.revision} as “${response.label}” (cause ${response.cause}). Labelling does not create a new revision.`;
			checkpointLabel = '';
			await loadRevisions(workspaceId, true, currentRevision);
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			checkpointError = errorMessage(err, 'Could not save the checkpoint label.');
		} finally {
			checkpointing = false;
		}
	}

	function askRestore(revision: number) {
		restoreConfirm = revision;
		restoreError = null;
		restoreNotice = null;
	}

	async function doRestore() {
		if (!workspaceId || restoreConfirm === null || restoring) return;
		const target = restoreConfirm;
		const built = buildRestoreRequest(workspaceId, {
			revision: target,
			expectedRevision: currentRevision ?? undefined,
		});
		if (!built.ok || !built.request) {
			restoreError = built.errors.join(' ');
			return;
		}
		restoring = true;
		restoreError = null;
		restoreNotice = null;
		try {
			const response = await workspaceRestore(built.request);
			restoreConfirm = null;
			restoreNotice = response.changed
				? `Restored the workspace to revision r${target}: ${response.restored} file(s) restored, ${response.deleted} deleted; the workspace is now revision r${response.revision}.`
				: `The workspace already matched revision r${target}; nothing changed (still revision r${response.revision}).`;
			await loadRevisions(workspaceId, true, response.revision);
			await onRestored();
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			if (err instanceof ApiError && err.code === 'revision_conflict') {
				restoreError = `${err.message}. Nothing was restored; reload the workspace before restoring again.`;
			} else if (err instanceof ApiError && err.code === 'revision_not_found') {
				restoreError = `Revision r${target} is not recorded for this workspace: ${err.message}. Reload the revision list.`;
			} else if (err instanceof ApiError && err.code === 'path_invalid') {
				restoreError = `Path rejected: ${err.message}.`;
			} else {
				restoreError = errorMessage(err, `Could not restore revision r${target}.`);
			}
		} finally {
			restoring = false;
		}
	}

	async function loadDiff() {
		if (!workspaceId || diffLoading) return;
		diffLoading = true;
		diffError = null;
		try {
			diffSummary = await workspaceDiff(buildDiffRequest(workspaceId));
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			diffError = errorMessage(err, 'Could not load the workspace diff.');
			diffSummary = null;
		} finally {
			diffLoading = false;
		}
	}
</script>

<Card
	title="History, checkpoints and restore"
	sub="Revisions are immutable snapshots recorded by POST /api/workspaces/revisions. Restoring replaces the workspace tree and records a new revision; it never writes to GitHub."
>
	<div class="stack">
		{#if revError}
			<Callout kind="err" title="Could not load revisions">{revError}</Callout>
		{/if}

		<div class="stack sync-block">
			<div class="row">
				<span class="label">Workspace changes</span>
				<button
					class="btn sm"
					type="button"
					disabled={!workspaceId || diffLoading}
					onclick={() => void loadDiff()}
				>
					{diffLoading ? 'Loading diff…' : 'Load changes vs base'}
				</button>
				<span class="muted small">
					POST /api/workspaces/diff compares the current tree with the base snapshot (revision 0).
				</span>
			</div>
			<p class="note">
				POST /api/workspaces/diff has no revision parameter: it always compares the current tree with the
				creation snapshot (revision 0). Compare any two recorded revisions in the Revision comparison card
				below (POST /api/git/diff with mode “revisions”).
			</p>
			{#if diffError}
				<Callout kind="err" title="Diff failed">{diffError}</Callout>
			{/if}
			{#if diffSummary}
				<div class="stack" data-testid="files-workspace-diff">
					<div class="row diff-stats">
						<Chip text={`${diffSummary.files_changed} files changed`} variant="accent" />
						<Chip text={`+${diffSummary.insertions} insertions`} variant="ok" />
						<Chip text={`-${diffSummary.deletions} deletions`} variant="err" />
						{#if diffSummary.added.length > 0}
							<Chip text={`${diffSummary.added.length} added`} variant="ok" />
						{/if}
						{#if diffSummary.modified.length > 0}
							<Chip text={`${diffSummary.modified.length} modified`} variant="work" />
						{/if}
						{#if diffSummary.removed.length > 0}
							<Chip text={`${diffSummary.removed.length} removed`} variant="err" />
						{/if}
					</div>
					{#if diffSummary.truncated}
						<Callout kind="gap" title="Diff truncated">
							The service capped the unified diff text (1 MiB); the file lists and counts are complete for the
							returned summary, but the text below is partial.
						</Callout>
					{/if}
					<FilesDiff diff={diffSummary.diff} empty="No changes versus the base snapshot." />
				</div>
			{/if}
		</div>

		<form class="stack checkpoint-form" onsubmit={saveCheckpoint}>
			<span class="label">Checkpoint</span>
			<div class="field">
				<label for="files-checkpoint-label">Checkpoint message (labels the current revision)</label>
				<input
					id="files-checkpoint-label"
					class="input"
					bind:value={checkpointLabel}
					maxlength="200"
					placeholder="e.g. before refactor"
					autocomplete="off"
				/>
			</div>
			<p class="note">
				Labels {currentRevision !== null
					? `the current revision r${currentRevision}`
					: 'the current revision'}
				without moving it (POST /api/workspaces/checkpoint). A revision snapshot is recorded by each mutation, not
				by labelling.
			</p>
			{#if checkpointError}
				<Callout kind="err" title="Checkpoint failed">{checkpointError}</Callout>
			{/if}
			{#if checkpointNotice}
				<Callout kind="info" title="Checkpoint saved">{checkpointNotice}</Callout>
			{/if}
			<div class="row">
				<button class="btn primary" type="submit" disabled={!!checkpointProblem || checkpointing}>
					{checkpointing ? 'Saving…' : 'Save checkpoint'}
				</button>
				{#if checkpointProblem && checkpointLabel.length > 0}
					<span class="muted small">{checkpointProblem}</span>
				{:else if checkpointLabel.trim().length === 0}
					<span class="muted small">Enter a checkpoint message.</span>
				{/if}
			</div>
		</form>

		{#if restoreError}
			<Callout kind="err" title="Restore failed">{restoreError}</Callout>
		{/if}
		{#if restoreNotice}
			<Callout kind="info" title="Workspace restored">{restoreNotice}</Callout>
		{/if}
		{#if restoreConfirm !== null}
			<Callout kind="gap" title={`Restore “${workspaceLabel}” to revision r${restoreConfirm}?`}>
				<span>
					Every file in the workspace is reset to the snapshot at r{restoreConfirm}
					{restoreTarget?.label ? ` (“${restoreTarget.label}”)` : ''}: files changed since then are
					overwritten and files added since then are deleted. The restore is recorded as a new revision. Exact
					target: workspace {workspaceId} → r{restoreConfirm}.
				</span>
				<span class="confirm-actions">
					<button class="btn sm danger" type="button" disabled={restoring} onclick={() => void doRestore()}>
						{restoring ? 'Restoring…' : `Confirm restore to r${restoreConfirm}`}
					</button>
					<button class="btn sm" type="button" disabled={restoring} onclick={() => (restoreConfirm = null)}>
						Cancel
					</button>
				</span>
			</Callout>
		{/if}

		<div class="stack revisions-block">
			<div class="row split-head">
				<span class="label">Revisions</span>
				<span class="muted small">
					{currentRevision !== null ? `Current revision r${currentRevision}` : 'Current revision unknown'}
				</span>
			</div>
			{#if !workspaceId}
				<p class="empty">Select a workspace to load its revisions.</p>
			{:else if currentRevision === null}
				<p class="empty">Waiting for the current workspace revision before loading revisions…</p>
			{:else if loadingRevisions && revisions.length === 0}
				<p class="empty">Loading revisions…</p>
			{:else if revisions.length === 0}
				<p class="empty">No revisions are recorded for this workspace yet.</p>
			{:else}
				<div class="tbl-wrap">
					<table class="tbl" data-testid="files-revisions">
						<thead>
							<tr>
								<th>Revision</th>
								<th>Cause</th>
								<th>Label</th>
								<th class="r">Files</th>
								<th class="r">Bytes</th>
								<th>Created</th>
								<th class="r">Actions</th>
							</tr>
						</thead>
						<tbody>
							{#each ordered as entry (entry.revision)}
								<tr>
									<td class="mono">r{entry.revision}</td>
									<td class="mono">{entry.cause}</td>
									<td>
										{#if entry.label}
											{entry.label}
										{:else}
											<span class="muted">—</span>
										{/if}
									</td>
									<td class="r">{entry.files.toLocaleString('en-GB')}</td>
									<td class="r">{formatBytes(entry.bytes)}</td>
									<td class="mono">{formatTime(entry.created_at)}</td>
									<td class="r">
										<button class="btn sm danger" type="button" onclick={() => askRestore(entry.revision)}>
											Restore r{entry.revision}…
										</button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
				{#if hasOlder}
					<div class="row">
						<button class="btn sm" type="button" disabled={loadingRevisions} onclick={() => void loadMore()}>
							{loadingRevisions ? 'Loading…' : 'Load older revisions'}
						</button>
					</div>
				{/if}
			{/if}
		</div>
	</div>
</Card>

<style>
	.sync-block,
	.revisions-block,
	.checkpoint-form {
		border-top: 1px solid var(--line-2);
		padding-top: 12px;
		gap: 8px;
	}
	.sync-block {
		border-top: 0;
		padding-top: 0;
	}
	.small {
		font-size: 12px;
	}
	.diff-stats {
		gap: 6px;
	}
	.split-head {
		gap: 8px;
	}
	.confirm-actions {
		display: flex;
		gap: 8px;
		align-items: center;
		flex-wrap: wrap;
		margin-top: 8px;
	}
</style>
