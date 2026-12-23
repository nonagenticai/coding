<script lang="ts">
	import { untrack } from 'svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import ActionButton from '$lib/ui/ActionButton.svelte';
	import FilesDiff from './files-diff.svelte';
	import { formatBytes } from '$lib/helpers';
	import {
		buildSelectionEdit,
		splitTextLines,
		validateLineRange,
		type EditOp,
		type OutlineSymbol,
		type ReadFile,
		type SelectionEditMode,
	} from './files-model';

	let {
		file,
		path,
		loading,
		error,
		symbols,
		symbolsNotice,
		revision,
		applying,
		focusLine,
		onApply,
		onReload,
	}: {
		file: ReadFile | null;
		path: string | null;
		loading: boolean;
		error: string | null;
		symbols: OutlineSymbol[];
		symbolsNotice: string | null;
		revision: number | null;
		applying: boolean;
		focusLine: number | null;
		onApply: (ops: EditOp[], message: string) => Promise<boolean>;
		onReload: () => void;
	} = $props();

	let startLine = $state<number | null>(null);
	let endLine = $state<number | null>(null);
	let anchorLine = $state<number | null>(null);
	let replacement = $state('');
	let mode = $state<SelectionEditMode>('auto');

	const textLines = $derived.by(() => {
		if (!file || file.binary || file.symlink) return [];
		return splitTextLines(file.text ?? '').lines;
	});

	// Reset the selection when a different file (or a new revision of it) arrives, or when a
	// search hit supplies a focus line.
	$effect(() => {
		const sha = file?.sha256 ?? '';
		const filePath = file?.path ?? '';
		const focus = focusLine;
		const text = file?.text ?? '';
		const usable = !!file && !file.binary && !file.symlink && !file.truncated;
		untrack(() => {
			void sha;
			void filePath;
			startLine = null;
			endLine = null;
			anchorLine = null;
			replacement = '';
			mode = 'auto';
			if (usable && focus !== null && focus >= 1) {
				const total = splitTextLines(text).lines.length;
				if (total > 0) {
					const line = Math.min(focus, total);
					startLine = line;
					endLine = line;
					anchorLine = line;
				}
			}
		});
	});

	// Selecting a range or symbol seeds the replacement box with the selected lines; editing the
	// box afterwards does not retrigger this effect (it does not read `replacement`).
	$effect(() => {
		const text = file?.text ?? '';
		const s = startLine;
		const e = endLine;
		if (s === null || e === null) return;
		const lines = splitTextLines(text).lines;
		if (validateLineRange(lines.length, s, e) !== null) return;
		replacement = lines.slice(s - 1, e).join('\n');
	});

	const build = $derived.by(() => {
		if (!file || !path || startLine === null || endLine === null) return null;
		if (file.binary || file.symlink || file.truncated) return null;
		return buildSelectionEdit({
			path,
			originalText: file.text ?? '',
			startLine,
			endLine,
			replacementText: replacement,
			mode,
		});
	});

	const applyProblem = $derived.by(() => {
		if (applying) return 'Applying…';
		if (!file || !path) return 'Open a file first.';
		if (file.binary || file.encoding === 'base64') {
			return 'Binary files cannot be edited as text.';
		}
		if (file.symlink) {
			return 'Symlinks are not edited in place; use write, move or delete instead.';
		}
		if (file.truncated) {
			return 'The read was truncated by the service; editing is disabled so the full file is not overwritten.';
		}
		if (revision === null) return 'Waiting for the workspace revision…';
		if (startLine === null || endLine === null) return 'Select a line range or a symbol first.';
		if (!build) return 'Selection is not ready.';
		if (build.errors.length > 0) return build.errors[0] ?? 'Selection cannot be applied.';
		if (!build.op) return 'Nothing to apply.';
		return null;
	});

	function selectLine(line: number, event: MouseEvent) {
		if (event.shiftKey && anchorLine !== null) {
			startLine = Math.min(anchorLine, line);
			endLine = Math.max(anchorLine, line);
		} else {
			anchorLine = line;
			startLine = line;
			endLine = line;
		}
	}

	function setStart(value: string) {
		const parsed = Number.parseInt(value, 10);
		if (!Number.isFinite(parsed) || textLines.length === 0) return;
		const line = Math.min(Math.max(1, parsed), textLines.length);
		startLine = line;
		if (endLine === null || endLine < line) endLine = line;
		anchorLine = line;
	}

	function setEnd(value: string) {
		const parsed = Number.parseInt(value, 10);
		if (!Number.isFinite(parsed) || textLines.length === 0) return;
		const line = Math.min(Math.max(1, parsed), textLines.length);
		endLine = line;
		if (startLine === null || startLine > line) startLine = line;
		if (anchorLine === null) anchorLine = startLine;
	}

	function clearSelection() {
		startLine = null;
		endLine = null;
		anchorLine = null;
		replacement = '';
	}

	function selectSymbol(symbol: OutlineSymbol) {
		if (textLines.length === 0) return;
		const start = Math.min(Math.max(1, symbol.start_line), textLines.length);
		const end = Math.min(Math.max(start, symbol.end_line), textLines.length);
		anchorLine = start;
		startLine = start;
		endLine = end;
	}

	async function applySelection() {
		if (!build?.ok || !build.op) return;
		const label = build.modeUsed === 'edit' ? 'edit anchor' : 'patch';
		const range = startLine !== null && endLine !== null ? ` (lines ${startLine}–${endLine})` : '';
		await onApply([build.op], `Applied ${label} to ${path ?? 'file'}${range}`);
	}

	function shortSha(sha: string): string {
		return sha.slice(0, 12);
	}
</script>

<Card
	title={path ?? 'File viewer'}
	sub={file
		? `${formatBytes(file.size)} · ${file.line_count ?? textLines.length} line${(file.line_count ?? textLines.length) === 1 ? '' : 's'} · sha256 ${shortSha(file.sha256)}${file.encoding ? ` · ${file.encoding}` : ''}`
		: 'Select a file in the tree or search results to view it.'}
>
	{#snippet actions()}
		<button class="btn sm" type="button" disabled={loading || !path} onclick={onReload}>
			{loading ? 'Loading…' : 'Reload file'}
		</button>
	{/snippet}

	<div class="stack">
		{#if error}
			<Callout kind="err" title="Could not read the file">{error}</Callout>
		{/if}
		{#if loading && !file}
			<p class="empty">Loading file…</p>
		{/if}

		{#if file}
			<div class="row chips-row">
				{#if file.binary}<Chip text="binary" variant="work" />{/if}
				{#if file.symlink}<Chip text="symlink" variant="tool" />{/if}
				{#if file.executable}<Chip text="executable" variant="accent" />{/if}
				{#if file.truncated}<Chip text="truncated read" variant="warn" />{/if}
				{#if revision !== null}<Chip text={`workspace r${revision}`} variant="muted" />{/if}
				<span class="mono muted">{file.path}</span>
			</div>

			{#if file.binary || file.encoding === 'base64'}
				<Callout kind="info" title="Binary file">
					This file is binary ({formatBytes(file.size)}) and is not rendered as text. File editing is
					disabled; use POST /api/workspaces/blob for byte ranges, or replace it with an upload/write
					operation.
					{#if file.truncated}
						<span>
							Only the first {formatBytes(file.size > 0 ? Math.min(file.size, 512 * 1024) : 0)} were included in
							the response.
						</span>
					{/if}
				</Callout>
			{:else if file.symlink}
				<Callout kind="info" title="Symlink">
					Target: <code>{file.text ?? ''}</code>. Symlinks are not edited in place; use write, move or delete.
				</Callout>
			{:else}
				{#if file.truncated}
					<Callout kind="gap" title="Read truncated">
						The service returned the first {formatBytes((file.text ?? '').length)} of {formatBytes(file.size)}
						(the read cap is 512 KiB). Editing is disabled so the full file is not overwritten; use a smaller line
						range or the blob endpoint instead.
					</Callout>
				{/if}

				{#if textLines.length === 0}
					<p class="empty">
						This file is empty (0 bytes). Write content to it with a whole-file write operation.
					</p>
				{:else}
					<div class="code-view" data-testid="files-code-view">
						{#each textLines as line, index (index)}
							{const number = $derived(index + 1)}
							<button
								type="button"
								class={[
									'code-line',
									{ sel: startLine !== null && endLine !== null && number >= startLine && number <= endLine },
								]}
								title={`Line ${number} — click to select, shift-click to extend`}
								onclick={(event) => selectLine(number, event)}
							>
								<span class="ln">{number}</span>
								<span class="src">{line}</span>
							</button>
						{/each}
					</div>
				{/if}

				{#if !file.truncated}
					<div class="stack edit-panel">
						<div class="range-row">
							<div class="field">
								<label for="files-start-line">Start line</label>
								<input
									id="files-start-line"
									class="input line-input"
									type="number"
									min="1"
									max={textLines.length}
									value={startLine ?? ''}
									oninput={(event) => setStart(event.currentTarget.value)}
								/>
							</div>
							<div class="field">
								<label for="files-end-line">End line</label>
								<input
									id="files-end-line"
									class="input line-input"
									type="number"
									min="1"
									max={textLines.length}
									value={endLine ?? ''}
									oninput={(event) => setEnd(event.currentTarget.value)}
								/>
							</div>
							<button class="btn sm clear-btn" type="button" onclick={clearSelection}>
								Clear selection
							</button>
						</div>

						{#if symbols.length > 0}
							<div class="stack symbols-panel">
								<span class="label">Symbols ({symbols.length}) — select a definition</span>
								<div class="symbols">
									{#each symbols as symbol, index (index)}
										<button
											type="button"
											class="btn sm sym"
											title={symbol.signature}
											onclick={() => selectSymbol(symbol)}
										>
											<span class="mono sym-kind">{symbol.kind}</span>
											{symbol.name}
											<span class="muted mono">L{symbol.start_line}–{symbol.end_line}</span>
										</button>
									{/each}
								</div>
							</div>
						{:else if symbolsNotice}
							<p class="note">{symbolsNotice}</p>
						{/if}

						<div class="field">
							<label for="files-replacement">Replacement text for the selected lines</label>
							<textarea
								id="files-replacement"
								class="input replacement"
								rows="6"
								bind:value={replacement}
								spellcheck="false"></textarea>
						</div>

						<div class="seg" role="group" aria-label="Edit operation type">
							<button
								type="button"
								class={['tab', { on: mode === 'auto' }]}
								aria-pressed={mode === 'auto'}
								onclick={() => (mode = 'auto')}
							>
								Auto
							</button>
							<button
								type="button"
								class={['tab', { on: mode === 'edit' }]}
								aria-pressed={mode === 'edit'}
								onclick={() => (mode = 'edit')}
							>
								Edit anchor
							</button>
							<button
								type="button"
								class={['tab', { on: mode === 'patch' }]}
								aria-pressed={mode === 'patch'}
								onclick={() => (mode = 'patch')}
							>
								Patch
							</button>
						</div>
						<p class="note">
							<strong>Edit anchor</strong> replaces an exact text match that must occur exactly once;
							<strong>Patch</strong> applies a strict unified diff. Auto uses the anchor when the selected text
							is unique and a patch otherwise.
						</p>

						{#if startLine !== null && endLine !== null && build && build.errors.length > 0}
							<Callout kind="gap" title="Selection cannot be applied">
								{build.errors.join(' ')}
							</Callout>
						{/if}

						{#if build?.ok && build.op}
							<div class="stack preview">
								<div class="row preview-head">
									<Chip text={build.modeUsed === 'edit' ? 'edit anchor' : 'patch'} variant="accent" />
									<span class="mono">{path}:{startLine}–{endLine}</span>
									<span class="muted">preview only — not saved until applied</span>
								</div>
								<FilesDiff diff={build.diff} />
								<details>
									<summary class="muted">Operation payload</summary>
									<pre class="code">{JSON.stringify(build.op, null, 2)}</pre>
								</details>
							</div>
						{/if}

						<div class="row apply-row">
							<ActionButton primary disabledReason={applyProblem} onclick={() => void applySelection()}>
								{applying ? 'Applying…' : 'Apply to workspace'}
							</ActionButton>
							<span class="note inline-note">
								Writes to this workspace only (POST /api/workspaces/apply with expected_revision
								{revision !== null ? ` r${revision}` : ' from workspace status'}). It never writes to GitHub.
							</span>
						</div>
					</div>
				{/if}
			{/if}
		{/if}
	</div>
</Card>

<style>
	.chips-row {
		gap: 8px;
	}
	.code-view {
		border: 1px solid var(--line);
		border-radius: 6px;
		background: var(--sunk);
		max-height: 520px;
		overflow: auto;
		font: 12.5px/1.55 var(--mono);
	}
	.code-line {
		display: flex;
		align-items: flex-start;
		width: 100%;
		min-width: max-content;
		border: 0;
		background: none;
		color: inherit;
		text-align: left;
		padding: 0;
		cursor: pointer;
		font: inherit;
	}
	.code-line:hover {
		background: color-mix(in srgb, var(--accent) 7%, transparent);
	}
	.code-line.sel {
		background: color-mix(in srgb, var(--accent) 20%, transparent);
	}
	.ln {
		flex: none;
		width: 4.5em;
		padding: 0 10px 0 6px;
		text-align: right;
		color: var(--faint);
		user-select: none;
		font-variant-numeric: tabular-nums;
		border-right: 1px solid var(--line-2);
	}
	.src {
		flex: 1;
		padding: 0 12px 0 10px;
		white-space: pre;
		tab-size: 4;
	}
	.edit-panel {
		border-top: 1px solid var(--line-2);
		padding-top: 12px;
		gap: 10px;
	}
	.range-row {
		display: flex;
		gap: 10px;
		align-items: flex-end;
		flex-wrap: wrap;
	}
	.line-input {
		width: 110px;
	}
	.clear-btn {
		margin-bottom: 1px;
	}
	.symbols {
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
		max-height: 180px;
		overflow: auto;
	}
	.sym {
		gap: 6px;
	}
	.sym-kind {
		color: var(--tool);
	}
	.replacement {
		min-height: 110px;
		font: 12.5px/1.5 var(--mono);
	}
	.preview {
		gap: 8px;
	}
	.preview-head {
		gap: 8px;
		font-size: 12.5px;
	}
	.apply-row {
		align-items: flex-start;
	}
	.inline-note {
		margin: 0;
		flex: 1;
		min-width: 200px;
	}
	pre.code {
		margin: 6px 0 0;
	}
</style>
