<script lang="ts">
	import type { ProjectRepo } from '$lib/api/types';
	import {
		fieldLimitsText,
		isKnownFieldKind,
		isSupportedListItemKind,
		type FieldDescriptor,
	} from './catalog';
	import {
		emptySourceState,
		isSourceFormState,
		projectGitRepos,
		sourceModeChoices,
		workspaceChoiceLabel,
		type FieldState,
		type InlineFileDraft,
		type SourceFormState,
		type SourceMode,
	} from './form';

	interface Props {
		field: FieldDescriptor;
		value: FieldState | undefined;
		error?: string | null;
		idPrefix: string;
		repos: ProjectRepo[];
		/** Owning action id, used to restrict source kinds to those its builder accepts. */
		actionId?: string;
		workspaceHint?: string | null;
		onchange: (value: FieldState) => void;
	}

	let {
		field,
		value,
		error = null,
		idPrefix,
		repos,
		actionId,
		workspaceHint = null,
		onchange,
	}: Props = $props();

	const fieldId = $derived(`${idPrefix}-${field.name}`);
	const label = $derived(field.title || field.name);
	const limitsText = $derived(fieldLimitsText(field));
	const describedBy = $derived(
		[
			field.description ? `${fieldId}-desc` : '',
			limitsText ? `${fieldId}-limits` : '',
			error ? `${fieldId}-error` : '',
		]
			.filter(Boolean)
			.join(' ') || undefined,
	);

	const source = $derived<SourceFormState>(
		isSourceFormState(value) ? value : emptySourceState(field.required ? 'workspace' : 'none'),
	);
	const sourceModes = $derived<SourceMode[]>(sourceModeChoices(actionId, field));
	const activeSourceMode = $derived<SourceMode>(
		sourceModes.includes(source.mode) ? source.mode : (sourceModes[0] ?? 'none'),
	);
	const sourceModeLabels: Record<SourceMode, string> = {
		none: 'No source (omit)',
		workspace: 'Workspace',
		upload: 'Uploaded archive id',
		git: 'Git repository',
		inline: 'Inline files',
	};

	const listRows = $derived<string[]>(
		Array.isArray(value) ? value.map((item) => (typeof item === 'string' ? item : String(item ?? ''))) : [],
	);
	const itemKind = $derived(field.item_kind ?? 'string');
	const itemSupported = $derived(isSupportedListItemKind(itemKind));
	const itemEnumValues = $derived(field.enum_values ?? []);
	const itemCap = $derived(field.limits?.max_items);
	const atItemCap = $derived(itemCap !== undefined && listRows.length >= itemCap);
	const gitRepos = $derived(projectGitRepos(repos));

	function textValue(): string {
		return typeof value === 'string' ? value : '';
	}
	function boolValue(): boolean {
		return value === true;
	}

	function setString(next: string): void {
		onchange(next);
	}

	function patchSource(patch: Partial<SourceFormState>): void {
		onchange({ ...source, ...patch });
	}

	function setSourceMode(event: Event): void {
		const next = (event.currentTarget as HTMLSelectElement).value as SourceMode;
		const patch: Partial<SourceFormState> = { mode: next };
		if (next === 'git' && !source.gitRef.trim()) patch.gitRef = 'main';
		patchSource(patch);
	}

	function setInlineFile(index: number, patch: Partial<InlineFileDraft>): void {
		const inlineFiles = source.inlineFiles.map((row, rowIndex) =>
			rowIndex === index ? { ...row, ...patch } : row,
		);
		patchSource({ inlineFiles });
	}
	function addInlineFile(): void {
		patchSource({ inlineFiles: [...source.inlineFiles, { path: '', text: '' }] });
	}
	function removeInlineFile(index: number): void {
		patchSource({ inlineFiles: source.inlineFiles.filter((_, rowIndex) => rowIndex !== index) });
	}

	function setListItem(index: number, next: string): void {
		const rows = [...listRows];
		rows[index] = next;
		onchange(rows);
	}
	function addListItem(): void {
		if (atItemCap) return;
		onchange([...listRows, '']);
	}
	function removeListItem(index: number): void {
		onchange(listRows.filter((_, rowIndex) => rowIndex !== index));
	}

	const editsPlaceholder = `[
  { "op": "write", "path": "src/example.rs", "text": "..." },
  { "op": "edit", "path": "src/lib.rs", "old_text": "...", "new_text": "..." }
]`;
	const namedSourcesPlaceholder = `[
  { "name": "target", "profile": "rust", "source": { "kind": "workspace", "id": "ws-..." } }
]`;
	const testCasesPlaceholder = `[
  { "name": "suite::passes", "status": "passed", "duration_ms": 12 },
  { "name": "suite::fails", "status": "failed", "message": "boom" }
]`;
</script>

<div
	class="field"
	data-testid={`field-${field.name}`}
	data-kind={field.kind}
	data-unsupported={isKnownFieldKind(field.kind) ? undefined : 'true'}
>
	{#if field.kind === 'boolean'}
		<label class="check-label" for={fieldId}>
			<input
				id={fieldId}
				type="checkbox"
				checked={boolValue()}
				aria-describedby={describedBy}
				onchange={(event) => onchange((event.currentTarget as HTMLInputElement).checked)}
			/>
			<span>
				{label}
				{#if field.required}<span class="req" aria-hidden="true">*</span>{/if}
			</span>
		</label>
	{:else if field.kind === 'list'}
		<span class="field-title" id={`${fieldId}-label`}>
			{label}
			{#if field.required}<span class="req" aria-hidden="true">*</span>{/if}
		</span>
	{:else}
		<label for={field.kind === 'source' ? `${fieldId}-mode` : fieldId}>
			{label}
			{#if field.required}<span class="req" aria-hidden="true">*</span>{/if}
		</label>
	{/if}

	{#if field.description}
		<p class="hint" id={`${fieldId}-desc`}>{field.description}</p>
	{/if}

	{#if field.kind === 'boolean'}
		<!-- the checkbox is rendered inside the label in the header block above -->
	{:else if field.kind === 'source'}
		<div class="source-widget" role="group" aria-labelledby={`${fieldId}-mode`}>
			<select
				id={`${fieldId}-mode`}
				class="input"
				value={activeSourceMode}
				aria-describedby={describedBy}
				onchange={setSourceMode}
			>
				{#each sourceModes as mode (mode)}
					<option value={mode}>{sourceModeLabels[mode]}</option>
				{/each}
			</select>

			{#if activeSourceMode === 'none'}
				<p class="muted hint">No source is sent for this optional field.</p>
			{:else if activeSourceMode === 'workspace'}
				{#if repos.length > 0}
					<div class="sub-field">
						<label for={`${fieldId}-workspace-select`}>Project workspace</label>
						<select
							id={`${fieldId}-workspace-select`}
							class="input"
							value={source.workspaceId}
							onchange={(event) =>
								patchSource({ workspaceId: (event.currentTarget as HTMLSelectElement).value })}
						>
							<option value="">Choose a project workspace…</option>
							{#each repos as repo (repo.workspace_id)}
								<option value={repo.workspace_id}>{workspaceChoiceLabel(repo)}</option>
							{/each}
						</select>
					</div>
				{/if}
				<div class="sub-field">
					<label for={`${fieldId}-workspace-id`}>Workspace id</label>
					<input
						id={`${fieldId}-workspace-id`}
						class="input"
						value={source.workspaceId}
						placeholder="ws-..."
						spellcheck="false"
						oninput={(event) => patchSource({ workspaceId: (event.currentTarget as HTMLInputElement).value })}
					/>
				</div>
			{:else if activeSourceMode === 'upload'}
				<div class="sub-field">
					<label for={`${fieldId}-upload-id`}>Upload id</label>
					<input
						id={`${fieldId}-upload-id`}
						class="input"
						value={source.uploadId}
						placeholder="upload id from POST /api/sources"
						spellcheck="false"
						oninput={(event) => patchSource({ uploadId: (event.currentTarget as HTMLInputElement).value })}
					/>
				</div>
				<p class="muted hint">Uploads are created from the Repositories page; paste the source id here.</p>
			{:else if activeSourceMode === 'git'}
				<div class="form-grid">
					<div class="sub-field">
						<label for={`${fieldId}-git-url`}>Repository URL or owner/repo</label>
						<input
							id={`${fieldId}-git-url`}
							class="input"
							value={source.gitUrl}
							placeholder="https://github.com/org/repo"
							spellcheck="false"
							oninput={(event) => patchSource({ gitUrl: (event.currentTarget as HTMLInputElement).value })}
						/>
					</div>
					<div class="sub-field">
						<label for={`${fieldId}-git-ref`}>Git ref</label>
						<input
							id={`${fieldId}-git-ref`}
							class="input"
							value={source.gitRef}
							placeholder="main"
							spellcheck="false"
							oninput={(event) => patchSource({ gitRef: (event.currentTarget as HTMLInputElement).value })}
						/>
					</div>
				</div>
			{:else if activeSourceMode === 'inline'}
				<div class="inline-files">
					{#each source.inlineFiles as file, index (index)}
						<div class="inline-file">
							<div class="sub-field">
								<label for={`${fieldId}-inline-${index}-path`}>File {index + 1} path</label>
								<input
									id={`${fieldId}-inline-${index}-path`}
									class="input"
									value={file.path}
									placeholder="src/example.rs"
									spellcheck="false"
									oninput={(event) =>
										setInlineFile(index, {
											path: (event.currentTarget as HTMLInputElement).value,
										})}
								/>
							</div>
							<div class="sub-field">
								<label for={`${fieldId}-inline-${index}-text`}>File {index + 1} text</label>
								<textarea
									id={`${fieldId}-inline-${index}-text`}
									class="input"
									rows="3"
									spellcheck="false"
									value={file.text}
									oninput={(event) =>
										setInlineFile(index, {
											text: (event.currentTarget as HTMLTextAreaElement).value,
										})}></textarea>
							</div>
							<div class="row">
								<button type="button" class="btn sm" onclick={() => removeInlineFile(index)}>
									Remove file
								</button>
							</div>
						</div>
					{/each}
					<div class="row">
						<button type="button" class="btn sm" onclick={addInlineFile}>Add inline file</button>
					</div>
				</div>
			{/if}
		</div>
	{:else if field.kind === 'enum'}
		<select
			id={fieldId}
			class="input"
			value={textValue()}
			aria-required={field.required}
			aria-describedby={describedBy}
			onchange={(event) => setString((event.currentTarget as HTMLSelectElement).value)}
		>
			<option value="">Select…</option>
			{#each field.enum_values ?? [] as option (option)}
				<option value={option}>{option}</option>
			{/each}
		</select>
	{:else if field.kind === 'integer'}
		<input
			id={fieldId}
			class="input"
			type="number"
			step="1"
			min={field.limits?.min}
			max={field.limits?.max}
			value={textValue()}
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLInputElement).value)}
		/>
	{:else if field.kind === 'text' || field.kind === 'snippet'}
		<textarea
			id={fieldId}
			class="input"
			rows={field.kind === 'snippet' ? 5 : 3}
			spellcheck="false"
			value={textValue()}
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLTextAreaElement).value)}></textarea>
	{:else if field.kind === 'edits'}
		<textarea
			id={fieldId}
			class="input"
			rows="8"
			spellcheck="false"
			placeholder={editsPlaceholder}
			value={textValue()}
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLTextAreaElement).value)}></textarea>
	{:else if field.kind === 'named_sources'}
		<textarea
			id={fieldId}
			class="input"
			rows="8"
			spellcheck="false"
			placeholder={namedSourcesPlaceholder}
			value={textValue()}
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLTextAreaElement).value)}></textarea>
	{:else if field.kind === 'test_cases'}
		<textarea
			id={fieldId}
			class="input"
			rows="8"
			spellcheck="false"
			placeholder={testCasesPlaceholder}
			value={textValue()}
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLTextAreaElement).value)}></textarea>
	{:else if field.kind === 'list'}
		{#if !itemSupported}
			<div class="unsupported" role="alert" data-testid={`field-unsupported-${field.name}`}>
				Unsupported list item type <code>{itemKind}</code>. This form cannot render or submit this field.
			</div>
		{:else}
			<div class="list-widget" role="group" aria-labelledby={`${fieldId}-label`}>
				{#if listRows.length === 0}
					<p class="muted hint">No items yet.</p>
				{/if}
				{#each listRows as row, index (index)}
					<div class="list-row">
						{#if itemKind === 'enum' && itemEnumValues.length > 0}
							<select
								id={`${fieldId}-${index}`}
								class="input"
								value={row}
								aria-label={`${label} item ${index + 1}`}
								aria-describedby={describedBy}
								onchange={(event) => setListItem(index, (event.currentTarget as HTMLSelectElement).value)}
							>
								<option value="">Select…</option>
								{#each itemEnumValues as option (option)}
									<option value={option}>{option}</option>
								{/each}
							</select>
						{:else if itemKind === 'integer'}
							<input
								id={`${fieldId}-${index}`}
								class="input"
								type="number"
								step="1"
								min={field.limits?.min}
								max={field.limits?.max}
								value={row}
								aria-label={`${label} item ${index + 1}`}
								aria-describedby={describedBy}
								oninput={(event) => setListItem(index, (event.currentTarget as HTMLInputElement).value)}
							/>
						{:else}
							<input
								id={`${fieldId}-${index}`}
								class="input"
								value={row}
								aria-label={`${label} item ${index + 1}`}
								aria-describedby={describedBy}
								spellcheck="false"
								oninput={(event) => setListItem(index, (event.currentTarget as HTMLInputElement).value)}
							/>
						{/if}
						<button
							type="button"
							class="btn sm"
							aria-label={`Remove ${label} item ${index + 1}`}
							onclick={() => removeListItem(index)}
						>
							Remove
						</button>
					</div>
				{/each}
				<div class="row">
					<button type="button" class="btn sm" disabled={atItemCap} onclick={addListItem}> Add item </button>
					{#if atItemCap}
						<span class="muted hint">At most {itemCap} items.</span>
					{/if}
				</div>
			</div>
		{/if}
	{:else if field.kind === 'repo'}
		<input
			id={fieldId}
			class="input"
			value={textValue()}
			list={`${fieldId}-repos`}
			placeholder="owner/name"
			spellcheck="false"
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLInputElement).value)}
		/>
		{#if gitRepos.length > 0}
			<datalist id={`${fieldId}-repos`}>
				{#each gitRepos as repo (repo)}
					<option value={repo}></option>
				{/each}
			</datalist>
			<p class="muted hint">Known project repositories: {gitRepos.join(', ')}.</p>
		{/if}
	{:else if field.kind === 'path' || field.kind === 'file' || field.kind === 'symbol'}
		<input
			id={fieldId}
			class="input"
			value={textValue()}
			placeholder={field.kind === 'file'
				? 'src/lib.rs'
				: field.kind === 'symbol'
					? 'module::Symbol'
					: 'src/...'}
			spellcheck="false"
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLInputElement).value)}
		/>
		<p class="muted hint" data-testid={`workspace-hint-${field.name}`}>
			{workspaceHint
				? `Scoped to ${workspaceHint}.`
				: 'No workspace source selected; paths are relative to the action source tree.'}
		</p>
	{:else if field.kind === 'ref'}
		<input
			id={fieldId}
			class="input"
			value={textValue()}
			placeholder="main"
			spellcheck="false"
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLInputElement).value)}
		/>
	{:else if field.kind === 'string'}
		<input
			id={fieldId}
			class="input"
			value={textValue()}
			spellcheck="false"
			aria-required={field.required}
			aria-describedby={describedBy}
			oninput={(event) => setString((event.currentTarget as HTMLInputElement).value)}
		/>
	{:else}
		<div class="unsupported" role="alert" data-testid={`field-unsupported-${field.name}`}>
			Unsupported field type <code>{field.kind}</code>. This form cannot render or submit this field.
		</div>
	{/if}

	{#if limitsText}
		<p class="hint limits" id={`${fieldId}-limits`}>{limitsText}</p>
	{/if}
	{#if error}
		<p class="field-error" id={`${fieldId}-error`} role="alert" data-testid={`field-error-${field.name}`}>
			{error}
		</p>
	{/if}
</div>

<style>
	.field {
		min-width: 0;
	}
	.field-title {
		font-size: 12px;
		color: var(--muted);
		font-weight: 500;
	}
	.req {
		color: var(--err);
		margin-left: 3px;
	}
	.hint {
		margin: 0;
		font-size: 12px;
		line-height: 1.4;
	}
	.limits {
		color: var(--faint);
	}
	.check-label {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		font-size: 13px;
		font-weight: 500;
		cursor: pointer;
	}
	.check-label input {
		width: 16px;
		height: 16px;
		accent-color: var(--accent);
	}
	.source-widget,
	.list-widget,
	.inline-files {
		display: grid;
		gap: 8px;
		min-width: 0;
	}
	.sub-field {
		display: grid;
		gap: 4px;
		min-width: 0;
	}
	.sub-field label {
		font-size: 12px;
		color: var(--muted);
		font-weight: 500;
	}
	.list-row {
		display: flex;
		gap: 6px;
		align-items: center;
		min-width: 0;
	}
	.inline-file {
		display: grid;
		gap: 6px;
		padding: 8px;
		border: 1px solid var(--line-2);
		border-radius: 6px;
		min-width: 0;
	}
	.field-error {
		margin: 0;
		font-size: 12px;
		color: var(--err);
	}
	.unsupported {
		padding: 8px 10px;
		border: 1px solid color-mix(in srgb, var(--err) 45%, var(--line));
		border-radius: 6px;
		background: color-mix(in srgb, var(--err) 6%, var(--panel));
		color: var(--err);
		font-size: 12.5px;
	}
</style>
