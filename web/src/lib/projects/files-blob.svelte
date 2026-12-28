<script lang="ts">
	import { untrack } from 'svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { formatBytes } from '$lib/helpers';
	import { ApiError } from '$lib/api/errors';
	import { workspaceBlob } from './files-api';
	import {
		base64ToBytes,
		buildBlobRequest,
		concatBytes,
		describeBlobBytes,
		describeBlobError,
		parseNonNegativeInt,
		type BlobResponse,
		type TreeEntry,
	} from './files-model';

	let {
		workspaceId,
		entries,
		currentPath,
		currentRevision,
		refreshKey,
	}: {
		workspaceId: string | null;
		entries: TreeEntry[];
		currentPath: string | null;
		currentRevision: number | null;
		refreshKey: number;
	} = $props();

	let pathInput = $state('');
	let revisionInput = $state('');
	let revisionTouched = $state(false);
	let offsetInput = $state('0');
	let lengthInput = $state('');

	let loading = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let chunk = $state<BlobResponse | null>(null);
	let loadedBytes = $state<Uint8Array | null>(null);
	let loadedRevision = $state<number | null>(null);
	let token = 0;

	let lastWorkspace: string | null | undefined = undefined;
	let lastRefresh: number | null = null;

	const preview = $derived(loadedBytes ? describeBlobBytes(loadedBytes) : null);
	const pathsListId = $derived(
		`files-blob-paths-${workspaceId ? workspaceId.replace(/[^a-zA-Z0-9_-]/g, '') : 'none'}`,
	);

	// Reset per-workspace state; clear loaded bytes when the workspace revision advances so stale
	// bytes are never shown as current.
	$effect(() => {
		const id = workspaceId;
		const key = refreshKey;
		const current = currentRevision;
		untrack(() => {
			void key;
			void current;
			if (id !== lastWorkspace) {
				lastWorkspace = id;
				lastRefresh = key;
				token += 1;
				pathInput = currentPath ?? '';
				revisionInput = current !== null ? String(current) : '';
				revisionTouched = false;
				offsetInput = '0';
				lengthInput = '';
				loading = false;
				error = null;
				notice = null;
				chunk = null;
				loadedBytes = null;
				loadedRevision = null;
			} else {
				if (key !== lastRefresh) {
					lastRefresh = key;
					token += 1;
					loading = false;
					error = null;
					notice = null;
					chunk = null;
					loadedBytes = null;
					loadedRevision = null;
				}
				if (!revisionTouched && current !== null) revisionInput = String(current);
			}
		});
	});

	// Prefill the path from the currently open file.
	$effect(() => {
		const current = currentPath;
		if (!current) return;
		untrack(() => {
			pathInput = current;
		});
	});

	function onRevisionInput(value: string) {
		revisionTouched = true;
		revisionInput = value;
	}

	function useCurrentRevision() {
		if (currentRevision === null) return;
		revisionTouched = false;
		revisionInput = String(currentRevision);
	}

	function applyChunk(blob: BlobResponse, append: boolean, noticeText: string, revision: number) {
		const decoded = base64ToBytes(blob.data);
		if (decoded === null) {
			chunk = null;
			loadedBytes = null;
			error = 'The service returned invalid base64 data for the blob chunk.';
			return;
		}
		let base: Uint8Array = new Uint8Array(0);
		if (append && chunk !== null && loadedBytes !== null && chunk.next_offset === blob.offset) {
			base = loadedBytes;
		}
		chunk = blob;
		loadedBytes = concatBytes([base, decoded]);
		loadedRevision = revision;
		notice = noticeText;
		error = null;
	}

	interface LoadOptions {
		event?: Event;
		offset?: string | number;
		append?: boolean;
	}

	async function loadChunk({ event, offset, append = false }: LoadOptions = {}) {
		event?.preventDefault();
		if (!workspaceId || loading) return;
		const id = workspaceId;
		const path = pathInput.trim();
		const revision = parseNonNegativeInt(revisionInput);
		if (revision === null) {
			error = `Enter a non-negative whole revision number${currentRevision !== null ? ` (current revision is r${currentRevision})` : ''}.`;
			return;
		}
		const current = currentRevision;
		if (current === null) {
			error = 'Waiting for the workspace revision before resolving which revision to read.';
			return;
		}
		if (revision > current) {
			error = `Revision r${revision} is newer than the current workspace revision r${current}; choose a recorded revision at or below r${current}.`;
			chunk = null;
			loadedBytes = null;
			return;
		}
		const offsetValue = offset !== undefined ? String(offset) : offsetInput;
		const historical = revision !== current;
		const built = buildBlobRequest(id, path, {
			offset: offsetValue,
			length: lengthInput,
			revision: historical ? revision : undefined,
		});
		if (!built.ok || !built.request) {
			error = built.errors.join(' ') || 'Enter a valid path, offset and length.';
			return;
		}

		const myToken = (token += 1);
		loading = true;
		error = null;
		if (!append) notice = null;
		try {
			const blob = await workspaceBlob(built.request);
			if (myToken !== token || workspaceId !== id) return;
			applyChunk(
				blob,
				append,
				historical
					? `Read ${path} at revision r${revision}.`
					: `Read ${path} at the current revision r${current}.`,
				revision,
			);
			offsetInput = offsetValue;
		} catch (err) {
			if (myToken !== token || workspaceId !== id) return;
			if (err instanceof ApiError && err.status === 401) return;
			error = describeBlobError(err);
			if (!append) {
				chunk = null;
				loadedBytes = null;
				loadedRevision = null;
			}
		} finally {
			if (myToken === token) loading = false;
		}
	}

	function loadNextChunk() {
		if (!chunk || chunk.next_offset === undefined || chunk.next_offset === null) return;
		void loadChunk({ offset: chunk.next_offset, append: true });
	}

	function shortSha(sha: string): string {
		return sha.slice(0, 12);
	}
</script>

<Card
	title="Blob view"
	sub="Read raw file bytes as paged base64 chunks through POST /api/workspaces/blob. Pass revision to read a file as recorded at an earlier revision; omitted reads the current working tree."
>
	<form class="stack" onsubmit={(event) => void loadChunk({ event })}>
		<div class="field">
			<label for="files-blob-path">Path</label>
			<input
				id="files-blob-path"
				class="input mono"
				bind:value={pathInput}
				list={pathsListId}
				placeholder="e.g. assets/logo.png"
				spellcheck="false"
				autocomplete="off"
			/>
			<datalist id={pathsListId}>
				{#each entries as entry (entry.path)}
					<option value={entry.path}></option>
				{/each}
			</datalist>
		</div>
		<div class="form-grid">
			<div class="field">
				<label for="files-blob-revision">Revision</label>
				<div class="row revision-row">
					<input
						id="files-blob-revision"
						class="input mono"
						type="number"
						min="0"
						step="1"
						value={revisionInput}
						oninput={(event) => onRevisionInput(event.currentTarget.value)}
						placeholder="current revision"
						autocomplete="off"
					/>
					<button
						class="btn sm"
						type="button"
						disabled={currentRevision === null}
						onclick={useCurrentRevision}
					>
						{currentRevision !== null ? `Use current r${currentRevision}` : 'Current unknown'}
					</button>
				</div>
			</div>
			<div class="field">
				<label for="files-blob-offset">Byte offset</label>
				<input
					id="files-blob-offset"
					class="input mono"
					type="number"
					min="0"
					step="1"
					value={offsetInput}
					oninput={(event) => (offsetInput = event.currentTarget.value)}
					autocomplete="off"
				/>
			</div>
			<div class="field">
				<label for="files-blob-length">Chunk length (bytes, optional)</label>
				<input
					id="files-blob-length"
					class="input mono"
					type="number"
					min="1"
					step="1"
					value={lengthInput}
					oninput={(event) => (lengthInput = event.currentTarget.value)}
					placeholder="default 512 KiB (max 32 MiB)"
					autocomplete="off"
				/>
			</div>
		</div>
		<p class="note">
			POST /api/workspaces/blob fields: <code class="mono">id</code>, <code class="mono">path</code>, optional
			<code class="mono">revision</code>, <code class="mono">offset</code> and
			<code class="mono">length</code>. The service returns base64 for bytes
			<code class="mono">offset..offset+length</code>
			and <code class="mono">next_offset</code> when more bytes follow. With a revision below the current one the
			recorded revision's bytes are returned; the current revision reads the working tree.
		</p>
		<div class="row actions">
			<button class="btn primary" type="submit" disabled={!workspaceId || loading}>
				{loading ? 'Loading bytes…' : 'Load bytes'}
			</button>
			{#if chunk?.truncated && chunk.next_offset !== undefined && chunk.next_offset !== null}
				<button class="btn sm" type="button" disabled={loading} onclick={loadNextChunk}>
					{loading ? 'Loading…' : `Load next chunk from byte ${chunk.next_offset.toLocaleString('en-GB')}`}
				</button>
			{/if}
		</div>
	</form>

	{#if error}
		<Callout kind="err" title="Could not load bytes">
			{error}
		</Callout>
	{/if}
	{#if notice && !error}
		<Callout kind="info" title="Blob loaded">{notice}</Callout>
	{/if}

	{#if chunk && loadedBytes && preview}
		<div class="stack blob-result" data-testid="files-blob-result">
			<div class="row blob-meta">
				{#if loadedRevision !== null}
					<Chip text={`r${loadedRevision}`} variant="accent" />
				{/if}
				<Chip text={chunk.encoding} variant="muted" />
				{#if chunk.truncated}<Chip text="more bytes follow" variant="work" />{/if}
				<span class="muted small">
					{chunk.path} · size {formatBytes(chunk.size)} ({chunk.size.toLocaleString('en-GB')} bytes) · sha256
					{shortSha(chunk.sha256)}
				</span>
			</div>
			<p class="note">
				Last chunk: bytes {chunk.offset.toLocaleString('en-GB')}–{(
					chunk.offset +
					chunk.length -
					1
				).toLocaleString('en-GB')} of {chunk.size.toLocaleString('en-GB')} ({chunk.length.toLocaleString(
					'en-GB',
				)} bytes) · previewing
				{loadedBytes.length.toLocaleString('en-GB')} loaded bytes from offset 0.
			</p>
			{#if preview.kind === 'empty'}
				<p class="empty">This file is empty at the requested offset (0 bytes).</p>
			{:else if preview.kind === 'text'}
				<pre class="blob-preview" data-testid="files-blob-text">{preview.text}</pre>
			{:else}
				<Callout kind="info" title="Binary bytes">
					The loaded bytes are binary ({formatBytes(preview.bytes)}); shown as a hex preview of the first
					bytes.
				</Callout>
				<pre class="blob-preview" data-testid="files-blob-hex">{preview.hex}</pre>
			{/if}
		</div>
	{/if}

	<p class="note">
		Bytes are read-only. The blob view never writes to the workspace or to GitHub; use the operations card to
		replace or upload files.
	</p>
</Card>

<style>
	.form-grid {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		gap: 12px;
	}
	.revision-row {
		gap: 6px;
		flex-wrap: wrap;
	}
	.actions {
		gap: 8px;
		flex-wrap: wrap;
	}
	.blob-result {
		border-top: 1px solid var(--line-2);
		padding-top: 12px;
		gap: 8px;
	}
	.blob-meta {
		gap: 6px;
		flex-wrap: wrap;
	}
	.blob-preview {
		margin: 0;
		font: 12px/1.5 var(--mono);
		background: var(--sunk);
		border: 1px solid var(--line);
		border-radius: 6px;
		padding: 8px 10px;
		overflow: auto;
		max-height: 320px;
		white-space: pre;
		tab-size: 4;
	}
	.small {
		font-size: 12px;
	}
	@media (max-width: 720px) {
		.form-grid {
			grid-template-columns: minmax(0, 1fr);
		}
	}
</style>
