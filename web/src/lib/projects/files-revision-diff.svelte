<script lang="ts">
	import { untrack } from 'svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { errorMessage } from '$lib/projects/model';
	import { ApiError } from '$lib/api/errors';
	import { workspaceRevisionDiff, workspaceRevisions } from './files-api';
	import FilesDiff from './files-diff.svelte';
	import {
		MAX_REVISION_LIST_PAGES,
		REVISION_PAGE_LIMIT,
		buildRevisionDiffRequest,
		buildRevisionsRequest,
		defaultRevisionPair,
		describeRevisionDiffError,
		latestRevisionsAfter,
		splitPathList,
		type RevisionDiffResponse,
		type WorkspaceRevision,
		type WorkspaceRevisionsPage,
	} from './files-model';

	let {
		workspaceId,
		currentRevision,
		refreshKey,
	}: {
		workspaceId: string | null;
		currentRevision: number | null;
		refreshKey: number;
	} = $props();

	let revisions = $state<WorkspaceRevision[]>([]);
	let revisionsTruncated = $state(false);
	let revisionsNotice = $state<string | null>(null);
	let revisionsLoading = $state(false);
	let revisionsToken = 0;

	let fromInput = $state('');
	let toInput = $state('');
	let pathsInput = $state('');
	let edited = $state(false);

	let comparing = $state(false);
	let compareError = $state<string | null>(null);
	let buildErrors = $state<string[]>([]);
	let result = $state<RevisionDiffResponse | null>(null);
	let compareToken = 0;

	let lastWorkspace: string | null | undefined = undefined;
	let lastRefresh: number | null = null;
	let lastCurrent: number | null | undefined = undefined;

	const datalistId = $derived(
		`files-revision-options-${workspaceId ? workspaceId.replace(/[^a-zA-Z0-9_-]/g, '') : 'none'}`,
	);

	const orderedRevisions = $derived([...revisions].sort((a, b) => b.revision - a.revision));

	const fromMeta = $derived(revisions.find((entry) => String(entry.revision) === fromInput.trim()) ?? null);
	const toMeta = $derived(revisions.find((entry) => String(entry.revision) === toInput.trim()) ?? null);

	// Reset per-workspace state and reload revisions whenever the workspace, refreshKey or the
	// current revision changes. Defaults are applied only after the revision list for a known
	// current revision has loaded, so an early mount with currentRevision = null cannot compute
	// a wrong pair against an empty list.
	$effect(() => {
		const id = workspaceId;
		const current = currentRevision;
		const key = refreshKey;
		untrack(() => {
			if (id !== lastWorkspace) {
				lastWorkspace = id;
				lastRefresh = key;
				lastCurrent = current;
				revisions = [];
				revisionsTruncated = false;
				revisionsNotice = null;
				revisionsLoading = false;
				revisionsToken += 1;
				fromInput = '';
				toInput = '';
				pathsInput = '';
				edited = false;
				comparing = false;
				compareError = null;
				buildErrors = [];
				result = null;
				compareToken += 1;
				if (id) void loadRevisions(id, current);
			} else if (key !== lastRefresh || current !== lastCurrent) {
				lastRefresh = key;
				lastCurrent = current;
				result = null;
				compareError = null;
				buildErrors = [];
				compareToken += 1;
				if (!edited) {
					fromInput = '';
					toInput = '';
				}
				if (id) void loadRevisions(id, current);
			}
		});
	});

	function applyDefaults(id: string, current: number | null) {
		if (workspaceId !== id || currentRevision !== current || edited || current === null) return;
		const pair = defaultRevisionPair(revisions, current, { truncated: revisionsTruncated });
		fromInput = String(pair.from);
		toInput = String(pair.to);
	}

	/**
	 * Load the newest revisions the service can return within a bounded number of pages. The
	 * revisions route lists ascending, so the first request anchors just below `current` (when
	 * known) and any `next` cursor is followed from there; without a current revision it follows
	 * `next` from the base. A cap that is still followed by `next` is reported as truncated.
	 */
	async function loadRevisionPages(
		id: string,
		current: number | null,
	): Promise<{ revisions: WorkspaceRevision[]; truncated: boolean; requested: number }> {
		const byRevision = new Map<number, WorkspaceRevision>();
		let after = latestRevisionsAfter(current, REVISION_PAGE_LIMIT);
		let pages = 0;
		let truncated = false;
		for (let page = 0; page < MAX_REVISION_LIST_PAGES; page += 1) {
			const opts: { limit: number; after?: number } = { limit: REVISION_PAGE_LIMIT };
			if (after !== undefined) opts.after = after;
			const response: WorkspaceRevisionsPage = await workspaceRevisions(buildRevisionsRequest(id, opts));
			pages += 1;
			if (Array.isArray(response.revisions)) {
				for (const entry of response.revisions) byRevision.set(entry.revision, entry);
			}
			const next = typeof response.next === 'number' ? response.next : null;
			if (next === null) break;
			if (after !== undefined && next <= after) {
				truncated = true;
				break;
			}
			if (page === MAX_REVISION_LIST_PAGES - 1) {
				truncated = true;
				break;
			}
			after = next;
		}
		const loaded = [...byRevision.values()].sort((left, right) => left.revision - right.revision);
		return { revisions: loaded, truncated, requested: pages };
	}

	async function loadRevisions(id: string, current: number | null) {
		const token = (revisionsToken += 1);
		revisionsLoading = true;
		revisionsNotice = null;
		try {
			const result = await loadRevisionPages(id, current);
			if (token !== revisionsToken || workspaceId !== id) return;
			revisions = result.revisions;
			revisionsTruncated = result.truncated;
			if (revisionsTruncated) {
				const pair = defaultRevisionPair(revisions, current, { truncated: true });
				revisionsNotice =
					`Revision history was not fully loaded after ${result.requested} page${result.requested === 1 ? '' : 's'} of the oldest-first list (cap ${MAX_REVISION_LIST_PAGES} pages); newer revisions may be missing from the list. ` +
					`The default comparison uses r${pair.from} → r${pair.to}; type any revision number directly to compare it.`;
			}
			applyDefaults(id, current);
		} catch (err) {
			if (token !== revisionsToken || workspaceId !== id) return;
			if (err instanceof ApiError && err.status === 401) return;
			revisions = [];
			revisionsTruncated = false;
			revisionsNotice = `Revision list unavailable (${errorMessage(err, 'could not load revisions')}); type revision numbers directly.`;
		} finally {
			if (token === revisionsToken) revisionsLoading = false;
		}
	}

	function onRevisionInput(which: 'from' | 'to', value: string) {
		edited = true;
		if (which === 'from') fromInput = value;
		else toInput = value;
	}

	function swapSides() {
		edited = true;
		const from = fromInput;
		fromInput = toInput;
		toInput = from;
	}

	function useCurrent() {
		if (currentRevision === null) return;
		edited = true;
		toInput = String(currentRevision);
	}

	async function compare(event?: Event) {
		event?.preventDefault();
		if (!workspaceId || comparing) return;
		const paths = splitPathList(pathsInput);
		const built = buildRevisionDiffRequest(workspaceId, fromInput, toInput, paths);
		if (!built.ok || !built.request) {
			buildErrors = built.errors.length > 0 ? built.errors : ['Enter two revisions to compare.'];
			result = null;
			return;
		}
		buildErrors = [];
		compareError = null;
		compareToken += 1;
		const token = compareToken;
		const id = workspaceId;
		comparing = true;
		try {
			const response = await workspaceRevisionDiff(built.request);
			if (token !== compareToken || workspaceId !== id) return;
			result = response;
		} catch (err) {
			if (token !== compareToken || workspaceId !== id) return;
			if (err instanceof ApiError && err.status === 401) return;
			result = null;
			compareError = describeRevisionDiffError(err);
		} finally {
			if (token === compareToken) comparing = false;
		}
	}

	function revisionLabel(entry: WorkspaceRevision | null, fallback: string): string {
		if (!entry) return `r${fallback}`;
		return entry.label ? `r${entry.revision} (“${entry.label}”)` : `r${entry.revision}`;
	}
</script>

<Card
	title="Revision comparison"
	sub="Compare any two recorded workspace revisions (for example r2 against r5) through the read-only POST /api/git/diff with mode “revisions”. It never changes the workspace or writes to GitHub."
>
	<form class="stack" onsubmit={compare}>
		<div class="form-grid">
			<div class="field">
				<label for="files-rev-from">From revision (base side)</label>
				<input
					id="files-rev-from"
					class="input mono"
					type="number"
					min="0"
					step="1"
					list={datalistId}
					value={fromInput}
					oninput={(event) => onRevisionInput('from', event.currentTarget.value)}
					placeholder="e.g. 0"
					autocomplete="off"
				/>
				<span class="muted small">{revisionLabel(fromMeta, fromInput || '?')}</span>
			</div>
			<div class="field">
				<label for="files-rev-to">To revision (head side)</label>
				<input
					id="files-rev-to"
					class="input mono"
					type="number"
					min="0"
					step="1"
					list={datalistId}
					value={toInput}
					oninput={(event) => onRevisionInput('to', event.currentTarget.value)}
					placeholder="e.g. 5"
					autocomplete="off"
				/>
				<span class="muted small">{revisionLabel(toMeta, toInput || '?')}</span>
			</div>
		</div>
		<datalist id={datalistId}>
			{#each orderedRevisions as entry (entry.revision)}
				<option value={String(entry.revision)}>
					{revisionLabel(entry, String(entry.revision))} — {entry.cause}
				</option>
			{/each}
		</datalist>

		<div class="field">
			<label for="files-rev-paths">Exact path filter (optional, comma or newline separated)</label>
			<input
				id="files-rev-paths"
				class="input mono"
				bind:value={pathsInput}
				placeholder="e.g. src/lib/api.ts, README.md"
				spellcheck="false"
				autocomplete="off"
			/>
		</div>

		<div class="row actions">
			<button class="btn primary" type="submit" disabled={!workspaceId || comparing}>
				{comparing ? 'Comparing…' : 'Compare revisions'}
			</button>
			<button class="btn sm" type="button" disabled={!workspaceId} onclick={swapSides}> Swap sides </button>
			<button class="btn sm" type="button" disabled={currentRevision === null} onclick={useCurrent}>
				{currentRevision !== null ? `Use current r${currentRevision} as to` : 'Current revision unknown'}
			</button>
		</div>
	</form>

	{#if buildErrors.length > 0}
		<Callout kind="err" title="Comparison not started">
			{#each buildErrors as message, index (index)}
				<span class="error-detail">{message}</span>
			{/each}
		</Callout>
	{/if}
	{#if compareError}
		<Callout kind="err" title="Comparison failed">{compareError}</Callout>
	{/if}

	{#if revisionsNotice}
		<p class="note">{revisionsNotice}</p>
	{/if}
	{#if revisionsLoading}
		<p class="note">Loading recorded revisions…</p>
	{/if}

	{#if result}
		<div class="stack comparison" data-testid="files-revision-diff">
			<div class="row diff-stats">
				<Chip
					text={`r${result.from_revision ?? fromInput} → r${result.to_revision ?? toInput}`}
					variant="accent"
				/>
				<Chip text={`${result.summary.files_changed} files changed`} variant="accent" />
				<Chip text={`+${result.summary.insertions} insertions`} variant="ok" />
				<Chip text={`-${result.summary.deletions} deletions`} variant="err" />
				{#if result.summary.added.length > 0}
					<Chip text={`${result.summary.added.length} added`} variant="ok" />
				{/if}
				{#if result.summary.modified.length > 0}
					<Chip text={`${result.summary.modified.length} modified`} variant="work" />
				{/if}
				{#if result.summary.removed.length > 0}
					<Chip text={`${result.summary.removed.length} removed`} variant="err" />
				{/if}
				<span class="muted small">branch {result.branch} · mode {result.mode}</span>
			</div>

			{#if result.summary.added.length + result.summary.modified.length + result.summary.removed.length > 0}
				<div class="path-lists">
					{#if result.summary.added.length > 0}
						<p class="note">
							<strong>Added:</strong> <span class="mono">{result.summary.added.join(', ')}</span>
						</p>
					{/if}
					{#if result.summary.modified.length > 0}
						<p class="note">
							<strong>Modified:</strong> <span class="mono">{result.summary.modified.join(', ')}</span>
						</p>
					{/if}
					{#if result.summary.removed.length > 0}
						<p class="note">
							<strong>Removed:</strong> <span class="mono">{result.summary.removed.join(', ')}</span>
						</p>
					{/if}
				</div>
			{/if}

			{#if result.summary.truncated}
				<Callout kind="gap" title="Diff truncated">
					The service capped the unified diff text (1 MiB); the file lists and counts are complete for the
					returned summary, but the text below is partial.
				</Callout>
			{/if}
			<FilesDiff
				diff={result.summary.diff}
				empty={`No changes between r${result.from_revision ?? fromInput} and r${result.to_revision ?? toInput}.`}
			/>
		</div>
	{/if}

	<p class="note">
		POST /api/workspaces/diff accepts only <code class="mono">id</code> and <code class="mono">paths</code>
		(no revision fields) and always compares the current tree with revision 0. Revision pairs are compared with
		POST /api/git/diff (<code class="mono">mode: "revisions"</code>,
		<code class="mono">from_revision</code>, <code class="mono">to_revision</code>), which reads the recorded
		snapshots only.
	</p>
</Card>

<style>
	.form-grid {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 12px;
	}
	.actions {
		gap: 8px;
		flex-wrap: wrap;
	}
	.comparison {
		border-top: 1px solid var(--line-2);
		padding-top: 12px;
		gap: 8px;
	}
	.diff-stats {
		gap: 6px;
		flex-wrap: wrap;
	}
	.small {
		font-size: 12px;
	}
	.error-detail {
		display: block;
	}
	@media (max-width: 720px) {
		.form-grid {
			grid-template-columns: minmax(0, 1fr);
		}
	}
</style>
