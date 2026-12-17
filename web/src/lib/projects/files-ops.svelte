<script lang="ts">
	import { untrack } from 'svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import ActionButton from '$lib/ui/ActionButton.svelte';
	import { formatBytes } from '$lib/helpers';
	import {
		MAX_WORKSPACE_FILE_BYTES,
		buildCopyOp,
		buildDeleteOp,
		buildMkdirOp,
		buildMoveOp,
		buildWriteTextOp,
		descendantCount,
		encodeUploadGzipOp,
		encodeUploadOp,
		findBlockingFileAncestor,
		isProbablyBinary,
		pathKind,
		validateWorkspacePath,
		type EditOp,
		type TreeEntry,
		type UploadEncoding,
	} from './files-model';

	type OpMode = 'write' | 'upload' | 'mkdir' | 'copy' | 'move' | 'delete';

	interface ConfirmRequest {
		op: EditOp;
		message: string;
		title: string;
		detail: string;
		successKey: OpMode;
	}

	let {
		workspaceId,
		entries,
		currentPath,
		pending,
		onApply,
	}: {
		workspaceId: string | null;
		entries: TreeEntry[];
		currentPath: string | null;
		pending: boolean;
		onApply: (ops: EditOp[], message: string) => Promise<boolean>;
	} = $props();

	let mode = $state<OpMode>('write');
	let writePath = $state('');
	let writeText = $state('');
	let writeExec = $state(false);
	let uploadPath = $state('');
	let uploadPickedName = $state<string | null>(null);
	let uploadInfo = $state<{ name: string; size: number; binary: boolean } | null>(null);
	let uploadReadError = $state<string | null>(null);
	let uploadInput = $state<HTMLInputElement | null>(null);
	let uploadBytes: Uint8Array | null = null;
	let uploadEncoding = $state<UploadEncoding>('auto');
	let uploadExec = $state(false);
	let compressing = $state(false);
	let uploadToken = 0;
	let dirPath = $state('');
	let copyFrom = $state('');
	let copyTo = $state('');
	let moveFrom = $state('');
	let moveTo = $state('');
	let deletePath = $state('');
	let confirm = $state<ConfirmRequest | null>(null);
	let formError = $state<string | null>(null);

	// Reset per-workspace operation state when the repository changes.
	$effect(() => {
		const id = workspaceId;
		untrack(() => {
			void id;
			writePath = '';
			writeText = '';
			writeExec = false;
			uploadPath = '';
			uploadPickedName = null;
			uploadInfo = null;
			uploadBytes = null;
			uploadReadError = null;
			uploadEncoding = 'auto';
			uploadExec = false;
			compressing = false;
			uploadToken += 1;
			if (uploadInput) uploadInput.value = '';
			dirPath = '';
			copyFrom = '';
			copyTo = '';
			moveFrom = '';
			moveTo = '';
			deletePath = '';
			confirm = null;
			formError = null;
		});
	});

	// Prefill the source/target inputs from the currently open file.
	$effect(() => {
		const current = currentPath;
		if (!current) return;
		untrack(() => {
			copyFrom = current;
			moveFrom = current;
			deletePath = current;
		});
	});

	function switchMode(next: OpMode) {
		if (mode === next) return;
		mode = next;
		confirm = null;
		formError = null;
	}

	function resetUpload() {
		uploadPath = '';
		uploadPickedName = null;
		uploadInfo = null;
		uploadBytes = null;
		uploadReadError = null;
		uploadToken += 1;
		if (uploadInput) uploadInput.value = '';
	}

	function afterSuccess(kind: OpMode) {
		confirm = null;
		formError = null;
		if (kind === 'write') {
			writePath = '';
			writeText = '';
			writeExec = false;
		} else if (kind === 'upload') {
			resetUpload();
			uploadEncoding = 'auto';
			uploadExec = false;
		} else if (kind === 'mkdir') {
			dirPath = '';
		} else if (kind === 'copy') {
			copyTo = '';
		} else if (kind === 'move') {
			moveFrom = '';
			moveTo = '';
		} else if (kind === 'delete') {
			deletePath = '';
		}
	}

	async function submit(ops: EditOp[], message: string): Promise<boolean> {
		if (!workspaceId || pending) return false;
		formError = null;
		return onApply(ops, message);
	}

	async function runConfirmed() {
		if (!confirm || pending) return;
		const request = confirm;
		const ok = await submit([request.op], request.message);
		if (ok) afterSuccess(request.successKey);
	}

	function askConfirm(request: ConfirmRequest) {
		formError = null;
		confirm = request;
	}

	// ── Write ──
	const wp = $derived(writePath.trim());
	const writeBuild = $derived(buildWriteTextOp(wp, writeText, writeExec));
	const writeKind = $derived(wp ? pathKind(entries, wp) : 'missing');
	const writeProblem = $derived.by(() => {
		if (!workspaceId) return 'Select a repository first.';
		if (pending) return 'Applying…';
		if (writeBuild.errors.length > 0) return writeBuild.errors[0] ?? 'Enter a valid path.';
		if (writeKind === 'dir') return 'A directory already exists at that path.';
		return null;
	});

	async function writeSubmit() {
		const op = writeBuild.op;
		if (writeProblem || !op) return;
		const message = `Wrote ${wp}`;
		if (writeKind === 'file') {
			askConfirm({
				op,
				message,
				title: `Overwrite ${wp}?`,
				detail: `A file already exists at ${wp}. Writing replaces its entire contents. Exact target: ${wp}.`,
				successKey: 'write',
			});
			return;
		}
		const ok = await submit([op], message);
		if (ok) afterSuccess('write');
	}

	// ── Upload ──
	function onUploadPick(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const picked = input.files?.[0] ?? null;
		uploadToken += 1;
		const token = uploadToken;
		uploadInfo = null;
		uploadBytes = null;
		uploadReadError = null;
		formError = null;
		uploadPickedName = picked?.name ?? null;
		if (!picked) return;
		if (!uploadPath.trim()) uploadPath = picked.name;
		if (picked.size > MAX_WORKSPACE_FILE_BYTES) {
			uploadReadError = `File is ${picked.size.toLocaleString('en-GB')} bytes, over the ${MAX_WORKSPACE_FILE_BYTES.toLocaleString('en-GB')}-byte single-file cap.`;
			return;
		}
		void picked
			.arrayBuffer()
			.then((buffer) => {
				if (token !== uploadToken) return;
				const bytes = new Uint8Array(buffer);
				uploadBytes = bytes;
				uploadInfo = { name: picked.name, size: bytes.length, binary: isProbablyBinary(bytes) };
			})
			.catch(() => {
				if (token !== uploadToken) return;
				uploadReadError = 'Could not read the selected file; choose it again.';
			});
	}

	const up = $derived(uploadPath.trim());
	const uploadPathError = $derived(up ? validateWorkspacePath(up) : 'Path is required.');
	const uploadKind = $derived(up ? pathKind(entries, up) : 'missing');
	const uploadProblem = $derived.by(() => {
		if (!workspaceId) return 'Select a repository first.';
		if (pending) return 'Applying…';
		if (compressing) return 'Compressing…';
		if (uploadReadError) return uploadReadError;
		if (!uploadPickedName) return 'Choose a file to upload.';
		if (!uploadInfo) return 'Reading the selected file…';
		if (uploadPathError) return uploadPathError;
		if (uploadKind === 'dir') return 'A directory already exists at that path.';
		return null;
	});

	const uploadEncodingLabel = $derived.by(() => {
		if (uploadEncoding === 'gzip+base64') return 'gzip+base64';
		if (uploadEncoding === 'base64') return 'base64 bytes';
		return uploadInfo?.binary ? 'base64 bytes' : 'UTF-8 text';
	});

	async function uploadSubmit() {
		if (uploadProblem || !uploadInfo || !uploadBytes) return;
		formError = null;
		let built;
		if (uploadEncoding === 'gzip+base64') {
			compressing = true;
			try {
				built = await encodeUploadGzipOp(up, uploadBytes, {
					executable: uploadExec || undefined,
				});
			} finally {
				compressing = false;
			}
		} else {
			built = encodeUploadOp(up, uploadBytes, {
				encoding: uploadEncoding === 'base64' ? 'base64' : 'auto',
				executable: uploadExec || undefined,
			});
		}
		if (!built.ok || !built.op) {
			formError = built.errors.join(' ');
			return;
		}
		const op = built.op;
		const message = `Uploaded ${uploadInfo.name} to ${up} as ${uploadEncodingLabel}`;
		if (uploadKind === 'file') {
			askConfirm({
				op,
				message,
				title: `Overwrite ${up}?`,
				detail: `A file already exists at ${up}. Uploading replaces its entire contents. Exact target: ${up}.`,
				successKey: 'upload',
			});
			return;
		}
		const ok = await submit([op], message);
		if (ok) {
			resetUpload();
			uploadEncoding = 'auto';
			uploadExec = false;
		}
	}

	// ── Create directory ──
	const dir = $derived(dirPath.trim());
	const dirBuild = $derived(buildMkdirOp(dir));
	const dirKind = $derived(dir ? pathKind(entries, dir) : 'missing');
	const dirAncestor = $derived(dir ? findBlockingFileAncestor(entries, dir) : null);
	const mkdirProblem = $derived.by(() => {
		if (!workspaceId) return 'Select a repository first.';
		if (pending) return 'Applying…';
		if (compressing) return 'Compressing…';
		if (dir.length === 0) return 'Enter a directory path.';
		if (dirBuild.errors.length > 0) return dirBuild.errors[0] ?? 'Enter a valid directory path.';
		if (dirKind === 'file') return `A file already exists at ${dir}.`;
		if (dirKind === 'dir') return `Directory ${dir} already exists; directories are implicit in file paths.`;
		if (dirAncestor) return `Ancestor ${dirAncestor} is a file; a directory cannot live beneath a file.`;
		return null;
	});

	async function mkdirSubmit() {
		const op = dirBuild.op;
		if (mkdirProblem || !op) return;
		const message = `Validated directory path ${dir} (stored implicitly when a file is written beneath it)`;
		const ok = await submit([op], message);
		if (ok) afterSuccess('mkdir');
	}

	// ── Copy ──
	const cpFrom = $derived(copyFrom.trim());
	const cpTo = $derived(copyTo.trim());
	const copyBuild = $derived(buildCopyOp(cpFrom, cpTo));
	const copyFromKind = $derived(cpFrom ? pathKind(entries, cpFrom) : 'missing');
	const copyProblem = $derived.by(() => {
		if (!workspaceId) return 'Select a repository first.';
		if (pending) return 'Applying…';
		if (copyBuild.errors.length > 0) return copyBuild.errors[0] ?? 'Enter source and destination paths.';
		if (copyFromKind === 'missing') return `Source ${cpFrom} is not in the workspace.`;
		if (pathKind(entries, cpTo) !== 'missing') {
			return `Destination ${cpTo} already exists; copy refuses to overwrite.`;
		}
		return null;
	});

	async function copySubmit() {
		const op = copyBuild.op;
		if (copyProblem || !op) return;
		const message = `Copied ${cpFrom} to ${cpTo}`;
		const ok = await submit([op], message);
		if (ok) afterSuccess('copy');
	}

	// ── Move ──
	const mvFrom = $derived(moveFrom.trim());
	const mvTo = $derived(moveTo.trim());
	const moveBuild = $derived(buildMoveOp(mvFrom, mvTo));
	const moveFromKind = $derived(mvFrom ? pathKind(entries, mvFrom) : 'missing');
	const moveProblem = $derived.by(() => {
		if (!workspaceId) return 'Select a repository first.';
		if (pending) return 'Applying…';
		if (moveBuild.errors.length > 0) return moveBuild.errors[0] ?? 'Enter source and destination paths.';
		if (moveFromKind === 'missing') return `Source ${mvFrom} is not in the workspace.`;
		if (pathKind(entries, mvTo) !== 'missing') {
			return `Destination ${mvTo} already exists; move refuses to overwrite.`;
		}
		if (mvTo.startsWith(`${mvFrom}/`)) return 'The destination cannot be inside the moved directory.';
		return null;
	});

	function moveSubmit() {
		const op = moveBuild.op;
		if (moveProblem || !op) return;
		let detail = `The source ${mvFrom} will be removed and written at ${mvTo}.`;
		if (moveFromKind === 'dir') {
			const count = descendantCount(entries, mvFrom);
			detail = `The source directory ${mvFrom} and ${count} file${count === 1 ? '' : 's'} beneath it will be moved to ${mvTo}.`;
		}
		askConfirm({
			op,
			message: `Moved ${mvFrom} to ${mvTo}`,
			title: `Move ${mvFrom} to ${mvTo}?`,
			detail: `${detail} Exact destination: ${mvTo}.`,
			successKey: 'move',
		});
	}

	// ── Delete ──
	const del = $derived(deletePath.trim());
	const delPathError = $derived(del ? validateWorkspacePath(del) : 'Path is required.');
	const delKind = $derived(del ? pathKind(entries, del) : 'missing');
	const delCount = $derived(delKind === 'dir' ? descendantCount(entries, del) : 0);
	const deleteProblem = $derived.by(() => {
		if (!workspaceId) return 'Select a repository first.';
		if (pending) return 'Applying…';
		if (delPathError) return delPathError;
		if (delKind === 'missing') return `Path ${del} is not in the workspace.`;
		return null;
	});

	function deleteSubmit() {
		if (deleteProblem) return;
		const built = buildDeleteOp(del);
		if (!built.ok || !built.op) {
			formError = built.errors.join(' ');
			return;
		}
		const isDir = delKind === 'dir';
		askConfirm({
			op: built.op,
			message: isDir ? `Deleted ${del} and ${delCount} file(s) beneath it` : `Deleted ${del}`,
			title: isDir ? `Delete directory ${del}?` : `Delete ${del}?`,
			detail: isDir
				? `Deletes every file beneath ${del}/ (${delCount} file${delCount === 1 ? '' : 's'}). This cannot be undone except by restoring the workspace to an earlier revision. Exact target: ${del}/`
				: `Deletes the file at ${del}. This cannot be undone except by restoring the workspace to an earlier revision. Exact target: ${del}.`,
			successKey: 'delete',
		});
	}

	const confirmVerb = $derived.by(() => {
		if (!confirm) return 'Confirm';
		if (confirm.op.op === 'delete') return 'Confirm delete';
		if (confirm.op.op === 'move') return 'Confirm move';
		return 'Confirm overwrite';
	});

	function onConfirmClick() {
		void runConfirmed();
	}
</script>

<Card
	title="Whole-file operations"
	sub="Create or overwrite a text file, upload a file, copy, move or delete paths. Each runs POST /api/workspaces/apply atomically in this workspace only."
>
	<div class="stack">
		<div class="seg" role="group" aria-label="File operation">
			<button
				type="button"
				class="tab"
				class:on={mode === 'write'}
				aria-pressed={mode === 'write'}
				onclick={() => switchMode('write')}
			>
				Write text
			</button>
			<button
				type="button"
				class="tab"
				class:on={mode === 'upload'}
				aria-pressed={mode === 'upload'}
				onclick={() => switchMode('upload')}
			>
				Upload file
			</button>
			<button
				type="button"
				class="tab"
				class:on={mode === 'mkdir'}
				aria-pressed={mode === 'mkdir'}
				onclick={() => switchMode('mkdir')}
			>
				Create directory
			</button>
			<button
				type="button"
				class="tab"
				class:on={mode === 'copy'}
				aria-pressed={mode === 'copy'}
				onclick={() => switchMode('copy')}
			>
				Copy
			</button>
			<button
				type="button"
				class="tab"
				class:on={mode === 'move'}
				aria-pressed={mode === 'move'}
				onclick={() => switchMode('move')}
			>
				Move
			</button>
			<button
				type="button"
				class="tab"
				class:on={mode === 'delete'}
				aria-pressed={mode === 'delete'}
				onclick={() => switchMode('delete')}
			>
				Delete
			</button>
		</div>

		{#if formError}
			<Callout kind="err" title="Operation not started">{formError}</Callout>
		{/if}

		{#if mode === 'write'}
			<div class="stack op-panel">
				<div class="field">
					<label for="ops-write-path">Target path</label>
					<input
						id="ops-write-path"
						class="input"
						bind:value={writePath}
						placeholder="e.g. src/new_file.ts"
						spellcheck="false"
						autocomplete="off"
					/>
				</div>
				<div class="field">
					<label for="ops-write-text">File text (UTF-8, written as-is)</label>
					<textarea
						id="ops-write-text"
						class="input file-text"
						rows="8"
						bind:value={writeText}
						spellcheck="false"></textarea>
				</div>
				<label class="check">
					<input type="checkbox" bind:checked={writeExec} /> Mark file executable (mode 100755)
				</label>
				<p class="note">
					Exact target: <code class="mono">{wp || '(no path yet)'}</code>
					{#if writeKind === 'file'}
						· existing file (overwrite asks for confirmation)
					{:else if writeKind === 'dir'}
						· directory prefix exists
					{:else if wp}
						· new file
					{/if}
				</p>
				<div class="row">
					<ActionButton primary disabledReason={writeProblem} onclick={() => void writeSubmit()}>
						{pending ? 'Applying…' : writeKind === 'file' ? 'Overwrite file…' : 'Write file'}
					</ActionButton>
				</div>
			</div>
		{:else if mode === 'upload'}
			<div class="stack op-panel">
				<div class="field">
					<label for="ops-upload-file">
						File to upload (max {formatBytes(MAX_WORKSPACE_FILE_BYTES)} per file)
					</label>
					<input
						id="ops-upload-file"
						class="input"
						type="file"
						bind:this={uploadInput}
						onchange={onUploadPick}
					/>
				</div>
				<div class="field">
					<label for="ops-upload-path">Target path</label>
					<input
						id="ops-upload-path"
						class="input"
						bind:value={uploadPath}
						placeholder="e.g. assets/logo.png"
						spellcheck="false"
						autocomplete="off"
					/>
				</div>
				{#if uploadReadError}
					<Callout kind="err" title="Upload problem">{uploadReadError}</Callout>
				{/if}
				<div class="field">
					<label for="ops-upload-encoding">Encoding</label>
					<select id="ops-upload-encoding" class="input" bind:value={uploadEncoding}>
						<option value="auto">Auto (UTF-8 text when valid, else base64)</option>
						<option value="base64">base64 (raw bytes)</option>
						<option value="gzip+base64">gzip+base64 (compressed, as job result files use)</option>
					</select>
				</div>
				<label class="check">
					<input type="checkbox" bind:checked={uploadExec} /> Mark file executable (mode 100755)
				</label>
				{#if uploadInfo}
					<p class="note">
						Selected <strong>{uploadInfo.name}</strong> ({formatBytes(uploadInfo.size)}) — will be stored as
						{uploadEncodingLabel}.
					</p>
				{/if}
				<p class="note">
					Exact target: <code class="mono">{up || '(no path yet)'}</code>
					{#if uploadKind === 'file'}
						· existing file (overwrite asks for confirmation)
					{:else if uploadKind === 'dir'}
						· directory prefix exists
					{:else if up}
						· new file
					{/if}
					· the shared single-file cap applies (8 MiB, mirrored from the service).
				</p>
				<div class="row">
					<ActionButton primary disabledReason={uploadProblem} onclick={() => void uploadSubmit()}>
						{compressing
							? 'Compressing…'
							: pending
								? 'Applying…'
								: uploadKind === 'file'
									? 'Overwrite file…'
									: 'Upload file'}
					</ActionButton>
				</div>
			</div>
		{:else if mode === 'mkdir'}
			<div class="stack op-panel">
				<div class="field">
					<label for="ops-mkdir-path">Directory path</label>
					<input
						id="ops-mkdir-path"
						class="input"
						bind:value={dirPath}
						placeholder="e.g. src/components"
						spellcheck="false"
						autocomplete="off"
					/>
				</div>
				<p class="note">
					Directories in a workspace are implicit in file paths, so <code class="mono">mkdir</code> creates no
					entry of its own: the service validates the path and refuses a path that is an existing file or
					beneath one. After it succeeds, write or upload a file beneath the directory. Exact target:
					<code class="mono">{dir || '(no path yet)'}</code>
				</p>
				<div class="row">
					<ActionButton primary disabledReason={mkdirProblem} onclick={() => void mkdirSubmit()}>
						{pending ? 'Applying…' : 'Create directory…'}
					</ActionButton>
				</div>
			</div>
		{:else if mode === 'copy'}
			<div class="stack op-panel">
				<div class="form-grid">
					<div class="field">
						<label for="ops-copy-from">Source path (file or directory prefix)</label>
						<input
							id="ops-copy-from"
							class="input"
							bind:value={copyFrom}
							placeholder="src/old.ts"
							spellcheck="false"
						/>
					</div>
					<div class="field">
						<label for="ops-copy-to">Destination path (must not exist)</label>
						<input
							id="ops-copy-to"
							class="input"
							bind:value={copyTo}
							placeholder="src/copy.ts"
							spellcheck="false"
						/>
					</div>
				</div>
				<p class="note">
					Exact target: <code class="mono">{cpTo || '(no destination yet)'}</code>
					{#if cpFrom && copyFromKind === 'dir'}
						· copies {descendantCount(entries, cpFrom)} file(s) beneath {cpFrom}/
					{/if}
				</p>
				<div class="row">
					<ActionButton primary disabledReason={copyProblem} onclick={() => void copySubmit()}>
						{pending ? 'Applying…' : 'Copy'}
					</ActionButton>
				</div>
			</div>
		{:else if mode === 'move'}
			<div class="stack op-panel">
				<div class="form-grid">
					<div class="field">
						<label for="ops-move-from">Source path (file or directory prefix)</label>
						<input
							id="ops-move-from"
							class="input"
							bind:value={moveFrom}
							placeholder="src/old.ts"
							spellcheck="false"
						/>
					</div>
					<div class="field">
						<label for="ops-move-to">Destination path (must not exist)</label>
						<input
							id="ops-move-to"
							class="input"
							bind:value={moveTo}
							placeholder="src/renamed.ts"
							spellcheck="false"
						/>
					</div>
				</div>
				<p class="note">
					Moves {moveFrom || '(no source yet)'} to <code class="mono">{mvTo || '(no destination yet)'}</code>.
					The source path is removed; confirmation names both paths.
				</p>
				<div class="row">
					<ActionButton primary disabledReason={moveProblem} onclick={moveSubmit}>
						{pending ? 'Applying…' : 'Move…'}
					</ActionButton>
				</div>
			</div>
		{:else}
			<div class="stack op-panel">
				<div class="field">
					<label for="ops-delete-path">Path to delete (file or directory prefix)</label>
					<input
						id="ops-delete-path"
						class="input"
						bind:value={deletePath}
						placeholder="src/obsolete.ts"
						spellcheck="false"
					/>
				</div>
				{#if del && delKind === 'dir'}
					<p class="note">
						Directory prefix with {delCount} file{delCount === 1 ? '' : 's'} beneath it. Exact target:
						<code class="mono">{del}/</code>
					</p>
				{:else if del}
					<p class="note">
						{#if delKind === 'file'}File.
						{/if}Exact target: <code class="mono">{del}</code>
					</p>
				{/if}
				<div class="row">
					<ActionButton primary disabledReason={deleteProblem} onclick={deleteSubmit}>
						{pending ? 'Applying…' : 'Delete…'}
					</ActionButton>
				</div>
			</div>
		{/if}

		{#if confirm}
			<Callout kind="gap" title={confirm.title}>
				<span>{confirm.detail}</span>
				<span class="confirm-actions">
					<button class="btn sm danger" type="button" disabled={pending} onclick={onConfirmClick}>
						{pending ? 'Applying…' : confirmVerb}
					</button>
					<button class="btn sm" type="button" disabled={pending} onclick={() => (confirm = null)}>
						Cancel
					</button>
				</span>
			</Callout>
		{/if}
		<p class="note">
			Operations go through POST /api/workspaces/apply with expected_revision; nothing is sent to GitHub.
		</p>
	</div>
</Card>

<style>
	.op-panel {
		border-top: 1px solid var(--line-2);
		padding-top: 12px;
	}
	.check {
		display: inline-flex;
		gap: 6px;
		align-items: center;
		font-size: 12.5px;
		color: var(--muted);
	}
	.file-text {
		min-height: 150px;
		font: 12.5px/1.5 var(--mono);
	}
	.confirm-actions {
		display: flex;
		gap: 8px;
		align-items: center;
		flex-wrap: wrap;
		margin-top: 8px;
	}
</style>
