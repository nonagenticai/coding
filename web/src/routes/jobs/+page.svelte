<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Status from '$lib/ui/Status.svelte';
	import JsonView from '$lib/ui/JsonView.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import ActionButton from '$lib/ui/ActionButton.svelte';
	import { fmt } from '$lib/format';
	import { JOB_STATUSES, formatBytes, formatDurationMs, formatTime, jobsHref, shortId } from '$lib/helpers';
	import { apiPost, apiPostGzip } from '$lib/api/client';
	import { ApiError } from '$lib/api/errors';
	import type { AnalyzeFamilyCapability, Capabilities, Job, SourceUpload } from '$lib/api/types';
	import {
		DEFAULT_FOLDER_EXCLUSIONS,
		allowedSourceModes,
		analyzeFamilies,
		buildPresets,
		defaultPresetId,
		defaultProfile,
		defaultSourceMode,
		duplicationExclusions,
		findAnalyzeFamily,
		kindOptions,
		kindRequiresSource,
		languageLabel,
		normalizeSources,
		profileOptions,
		scanChecks,
		type SourceMode,
	} from '$lib/jobs/capabilities';
	import {
		DEFAULT_TIMEOUT_SECONDS,
		buildJobPayload,
		describeSubmitError,
		describeUploadError,
		newIdempotencyKey,
		payloadFingerprint,
		resolveSelection,
		validateComposer,
		type ComposerDraft,
		type MappedError,
	} from '$lib/jobs/request';
	import {
		SourceError,
		folderSelectionSummary,
		inlineTotalBytes,
		isExcludedPath,
		packFolder,
		parseExclusions,
		resolveGitSource,
		stripCommonRoot,
		validateArchiveBytes,
		validateArchivePrefix,
	} from '$lib/jobs/source-pack';

	interface Data {
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
		jobs: Job[];
		next: string | null;
		after: string | null;
		trail: string[];
		filters: { kind: string; status: string };
		listError: string | null;
	}

	type FormState = { submitMessage?: string | null } | null;

	let { data, form }: { data: Data; form?: FormState } = $props();

	const caps = $derived(data.capabilities);
	const presets = $derived(buildPresets(caps));
	const kindList = $derived(kindOptions(caps));
	const sourcesCfg = $derived(normalizeSources(caps));
	const analyzeFamilyList = $derived(analyzeFamilies(caps));
	const scanCheckList = $derived(scanChecks(caps));
	const kinds = $derived(caps?.job_kinds?.map((k) => k.name) ?? []);

	function initialMode(value: Capabilities | null): 'preset' | 'raw' {
		return buildPresets(value).length > 0 ? 'preset' : 'raw';
	}

	function initialKind(value: Capabilities | null): string {
		const list = buildPresets(value);
		const id = defaultPresetId(value);
		return list.find((p) => p.id === id)?.kind ?? '';
	}

	// ── Composer state (the draft survives API errors; only success navigates away) ─────────
	let mode = $state<'preset' | 'raw'>(untrack(() => initialMode(data.capabilities)));
	let presetId = $state(untrack(() => defaultPresetId(data.capabilities)));
	let rawKind = $state('');
	let rawFamilies = $state<string[]>([]);
	let showAdvanced = $state(false);
	let profile = $state(untrack(() => defaultProfile(data.capabilities)));
	let sourceMode = $state<SourceMode>(
		untrack(() => defaultSourceMode(initialKind(data.capabilities), data.capabilities)),
	);

	let archiveFile = $state<File | null>(null);
	let archiveError = $state<string | null>(null);
	let archiveUpload = $state<SourceUpload | null>(null);
	let uploadPending = $state(false);

	let folderFiles = $state<{ path: string; size: number; file: File }[]>([]);
	let folderError = $state<string | null>(null);
	let folderUpload = $state<SourceUpload | null>(null);
	let folderPacked = $state<{ files: number; expandedBytes: number; excluded: number } | null>(null);
	let packPending = $state(false);
	let exclusionsText = $state(DEFAULT_FOLDER_EXCLUSIONS.join(', '));

	let gitOwnerRepo = $state('');
	let gitRef = $state('');
	let inlineFiles = $state<{ path: string; text: string }[]>([{ path: '', text: '' }]);
	let workspaceId = $state('');
	let timeoutSeconds = $state<number | undefined>(DEFAULT_TIMEOUT_SECONDS);
	let optionsJson = $state('');
	let uploadError = $state<MappedError | null>(null);
	let uploadStatus = $state('');

	let idempotencyKey = $state(newIdempotencyKey());
	let submitting = $state(false);
	let submitError = $state<MappedError | null>(null);
	let errorSummary = $state<HTMLDivElement | undefined>();
	let lastFingerprint: string | null = null;

	// List filters (kept from the original jobs table).
	let filterKind = $state(untrack(() => data.filters.kind));
	let filterStatus = $state(untrack(() => data.filters.status));

	const activeUpload = $derived(
		sourceMode === 'upload' ? archiveUpload : sourceMode === 'folder' ? folderUpload : null,
	);
	const exclusions = $derived(parseExclusions(exclusionsText));
	const folderSummary = $derived(
		folderSelectionSummary(
			folderFiles.map((item) => ({ path: item.path, size: item.size })),
			exclusions,
		),
	);
	const inlineRows = $derived(inlineFiles.filter((row) => row.path.trim() !== '' || row.text !== ''));
	const inlineBytes = $derived(inlineTotalBytes(inlineRows));

	const draft = $derived<ComposerDraft>({
		mode,
		presetId,
		rawKind,
		rawFamilies,
		profile,
		sourceMode,
		uploaded: activeUpload,
		gitOwnerRepo,
		gitRef,
		inlineFiles: inlineFiles.map((row) => ({ path: row.path, text: row.text })),
		workspaceId,
		timeoutSeconds,
		optionsJson,
	});

	const selection = $derived(resolveSelection(draft, caps));
	const kind = $derived(selection.kind);
	const selectedPreset = $derived(selection.preset);
	const allowedModes = $derived(allowedSourceModes(kind, caps, sourcesCfg));
	const requiresSource = $derived(!!kind && kindRequiresSource(kind, caps));
	const profileChoices = $derived.by(() => {
		const all = profileOptions(caps);
		const allowed = selectedPreset?.profiles ?? [];
		return allowed.length > 0 ? all.filter((option) => allowed.includes(option.name)) : all;
	});
	const defaultProfileName = $derived(
		profileChoices.find((option) => option.name === 'rust')?.name ?? profileChoices[0]?.name ?? '',
	);
	const effectiveProfile = $derived(profile.trim() || defaultProfileName);
	const selectedProfileLabel = $derived(
		profileChoices.find((option) => option.name === effectiveProfile)?.label ?? effectiveProfile,
	);
	const showProfile = $derived(!!kind && kind !== 'analyze' && kind !== 'scan' && profileChoices.length > 0);
	const selectedKindOption = $derived(kindList.find((k) => k.name === kind) ?? null);
	const fingerprint = $derived(payloadFingerprint(draft, caps));
	const validation = $derived(
		validateComposer(draft, caps, {
			uploading: (sourceMode === 'upload' && uploadPending) || (sourceMode === 'folder' && packPending),
		}),
	);
	const previewPayload = $derived(buildJobPayload(draft, caps, idempotencyKey));

	// Rotate the idempotency key whenever the request payload changes; a retry after an API
	// error leaves the draft untouched, so it reuses the same key.
	$effect(() => {
		const current = fingerprint;
		if (lastFingerprint === null) {
			lastFingerprint = current;
			return;
		}
		if (current !== lastFingerprint) {
			lastFingerprint = current;
			idempotencyKey = newIdempotencyKey();
		}
	});

	// Keep the source mode valid when the chosen task does not accept it.
	$effect(() => {
		const modes = allowedModes;
		if (modes.length > 0 && !modes.includes(sourceMode)) {
			sourceMode = modes[0] ?? 'upload';
		}
	});

	// Keep the chosen toolchain profile valid for the selected task; default to rust or the
	// first offered profile instead of leaving the backend's implicit Rust default in play.
	$effect(() => {
		if (!showProfile) return;
		const names = profileChoices.map((option) => option.name);
		if (names.length > 0 && !names.includes(profile)) {
			profile = defaultProfileName;
		}
	});

	const sourceModeOptions: { mode: SourceMode; label: string }[] = [
		{ mode: 'upload', label: 'Upload archive' },
		{ mode: 'folder', label: 'Pack a folder' },
		{ mode: 'git', label: 'Git repository' },
		{ mode: 'inline', label: 'Inline file' },
		{ mode: 'workspace', label: 'Workspace' },
	];

	function setSourceMode(next: SourceMode) {
		if (sourceMode === next) return;
		sourceMode = next;
		uploadError = null;
		uploadStatus = '';
	}

	function toggleAdvanced() {
		showAdvanced = !showAdvanced;
		if (showAdvanced) {
			mode = 'raw';
		} else {
			mode = 'preset';
			if (!presetId) presetId = defaultPresetId(caps);
		}
	}

	function choosePreset(id: string) {
		presetId = id;
		mode = 'preset';
		showAdvanced = false;
	}

	async function onArchivePicked(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const chosen = input.files?.[0] ?? null;
		archiveFile = chosen;
		archiveError = null;
		archiveUpload = null;
		uploadError = null;
		uploadStatus = '';
		if (!chosen) return;
		try {
			const prefix = new Uint8Array(await chosen.slice(0, 3).arrayBuffer());
			validateArchivePrefix(prefix, chosen.size, sourcesCfg.upload);
		} catch (err) {
			archiveError =
				err instanceof SourceError
					? err.message
					: 'Could not read the selected archive; choose the file again.';
		}
	}

	async function uploadArchive() {
		if (!archiveFile || uploadPending) return;
		uploadPending = true;
		archiveError = null;
		uploadError = null;
		uploadStatus = 'Reading archive…';
		try {
			const bytes = new Uint8Array(await archiveFile.arrayBuffer());
			validateArchiveBytes(bytes, sourcesCfg.upload);
			uploadStatus = 'Uploading archive…';
			const res = await apiPostGzip<SourceUpload>('/api/sources', bytes);
			archiveUpload = res;
			uploadStatus = `Uploaded ${res.id}: ${fmt.n(res.files)} files, ${formatBytes(res.bytes)}.`;
		} catch (err) {
			if (err instanceof SourceError) {
				archiveError = err.message;
			} else if (err instanceof ApiError) {
				uploadError = describeUploadError(err, sourcesCfg);
			} else {
				archiveError = err instanceof Error ? err.message : 'Archive upload failed.';
			}
			uploadStatus = '';
		} finally {
			uploadPending = false;
		}
	}

	function onFolderPicked(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const list = Array.from(input.files ?? []);
		folderFiles = list.map((file) => ({
			path: file.webkitRelativePath || file.name,
			size: file.size,
			file,
		}));
		folderError = null;
		folderUpload = null;
		folderPacked = null;
		uploadError = null;
		uploadStatus = '';
	}

	function onExclusionsInput(event: Event) {
		exclusionsText = (event.currentTarget as HTMLInputElement).value;
		// The packed archive no longer matches the visible rules.
		folderUpload = null;
		folderPacked = null;
		folderError = null;
		uploadError = null;
		uploadStatus = '';
	}

	async function packAndUploadFolder() {
		if (folderFiles.length === 0 || packPending) return;
		packPending = true;
		folderError = null;
		uploadError = null;
		uploadStatus = 'Packing folder…';
		try {
			const rules = parseExclusions(exclusionsText);
			const rawPaths = folderFiles.map((item) => item.path);
			const stripped = stripCommonRoot(rawPaths);
			const kept = folderFiles.filter((item, index) => !isExcludedPath(stripped[index] ?? item.path, rules));
			if (kept.length === 0) {
				throw new SourceError(
					'empty',
					'No files remain after applying exclusions. Remove an exclusion or choose another folder.',
				);
			}
			const byteFiles = await Promise.all(
				kept.map(async (item) => ({
					path: item.path,
					bytes: new Uint8Array(await item.file.arrayBuffer()),
				})),
			);
			const packed = await packFolder(byteFiles, { exclusions: [], limits: sourcesCfg.upload });
			uploadStatus = 'Uploading packed folder…';
			const res = await apiPostGzip<SourceUpload>('/api/sources', packed.bytes);
			folderUpload = res;
			folderPacked = {
				files: packed.files,
				expandedBytes: packed.expandedBytes,
				excluded: folderSummary.excluded,
			};
			uploadStatus = `Packed ${fmt.n(packed.files)} files (${formatBytes(packed.expandedBytes)}) and uploaded ${res.id}.`;
		} catch (err) {
			if (err instanceof SourceError) {
				folderError = err.message;
			} else if (err instanceof ApiError) {
				uploadError = describeUploadError(err, sourcesCfg);
			} else {
				folderError = err instanceof Error ? err.message : 'Folder packing failed.';
			}
			uploadStatus = '';
		} finally {
			packPending = false;
		}
	}

	function addInlineFile() {
		inlineFiles = [...inlineFiles, { path: '', text: '' }];
	}

	function removeInlineFile(index: number) {
		inlineFiles = inlineFiles.filter((_, idx) => idx !== index);
		if (inlineFiles.length === 0) inlineFiles = [{ path: '', text: '' }];
	}

	async function submitJob(event: SubmitEvent) {
		event.preventDefault();
		if (!validation.valid || submitting) return;
		submitting = true;
		submitError = null;
		try {
			const job = await apiPost<Job>('/api/jobs', buildJobPayload(draft, caps, idempotencyKey));
			await goto(`/jobs/${encodeURIComponent(job.id)}`);
		} catch (err) {
			if (err instanceof ApiError) {
				if (err.status === 401) return; // the API client is redirecting to /login
				submitError = describeSubmitError(err, sourcesCfg);
			} else {
				submitError = {
					status: 0,
					code: 'network',
					title: 'Job not accepted',
					message: err instanceof Error ? err.message : 'Network request failed.',
					nextStep: 'Your draft is preserved. Check your connection and submit again.',
					retryable: true,
				};
			}
			await tick();
			errorSummary?.focus();
		} finally {
			submitting = false;
		}
	}

	const archiveProblem = $derived.by(() => {
		if (uploadPending) return 'Uploading…';
		if (!archiveFile) return 'Choose a .tar.gz archive first.';
		if (archiveError) return 'Fix the archive problem above.';
		return null;
	});
	const folderProblem = $derived.by(() => {
		if (packPending) return 'Packing and uploading…';
		if (folderFiles.length === 0) return 'Choose a folder first.';
		if (folderError) return 'Fix the folder problem above.';
		if (folderSummary.kept === 0) return 'Every selected file is excluded.';
		return null;
	});

	const sourceSummary = $derived.by(() => {
		switch (sourceMode) {
			case 'upload': {
				if (archiveUpload) {
					return `Archive ${archiveUpload.id} — ${fmt.n(archiveUpload.files)} files, ${formatBytes(archiveUpload.bytes)}, sha256 ${archiveUpload.sha256}.`;
				}
				if (archiveFile) {
					return `Selected ${archiveFile.name} (${formatBytes(archiveFile.size)}) — not uploaded yet.`;
				}
				return 'No archive uploaded yet.';
			}
			case 'folder': {
				if (folderUpload) {
					const packed = folderPacked
						? ` Packed ${fmt.n(folderPacked.files)} files (${formatBytes(folderPacked.expandedBytes)}), ${fmt.n(folderPacked.excluded)} excluded.`
						: '';
					return `Packed folder uploaded as ${folderUpload.id} — ${fmt.n(folderUpload.files)} files, ${formatBytes(folderUpload.bytes)}, sha256 ${folderUpload.sha256}.${packed}`;
				}
				if (folderFiles.length > 0) {
					return `${fmt.n(folderSummary.kept)} of ${fmt.n(folderFiles.length)} selected files will be packed (${formatBytes(folderSummary.keptBytes)}); ${fmt.n(folderSummary.excluded)} excluded by the rules — not uploaded yet.`;
				}
				return 'No folder selected yet.';
			}
			case 'git': {
				const resolved = resolveGitSource(draft.gitOwnerRepo, draft.gitRef, sourcesCfg.git.host);
				return resolved.source
					? `${resolved.source.url} at ref ${resolved.source.ref} (depth ${resolved.source.depth}).`
					: 'Enter owner/repo and a git ref.';
			}
			case 'inline': {
				if (inlineRows.length === 0) return 'No inline files yet.';
				return `${fmt.n(inlineRows.length)} inline file${inlineRows.length === 1 ? '' : 's'} (${formatBytes(inlineBytes)}): ${inlineRows
					.map((row) => row.path.trim() || '(no path)')
					.join(', ')}.`;
			}
			case 'workspace': {
				const id = draft.workspaceId.trim();
				return id ? `Workspace ${id}.` : 'Enter a workspace id.';
			}
		}
	});

	const analyzerFamilies = $derived.by((): AnalyzeFamilyCapability[] => {
		if (kind !== 'analyze') return [];
		if (selection.families.length === 0) return analyzeFamilyList;
		return selection.families.map(
			(name) =>
				findAnalyzeFamily(caps, name) ?? {
					name,
					description: 'Details are not published by this service.',
					supported_ecosystems: [],
					thresholds: [],
					caps: [],
				},
		);
	});

	const olderHref = $derived(
		data.next
			? jobsHref({
					kind: data.filters.kind,
					status: data.filters.status,
					after: data.next,
					trail: [...data.trail, data.after ?? ''],
				})
			: null,
	);
	const newerHref = $derived.by(() => {
		if (data.trail.length === 0) return null;
		const previous = data.trail[data.trail.length - 1] ?? '';
		return jobsHref({
			kind: data.filters.kind,
			status: data.filters.status,
			after: previous || undefined,
			trail: data.trail.slice(0, -1),
		});
	});
</script>

<svelte:head><title>Jobs · Coding</title></svelte:head>

<PageHead title="Jobs" sub="Run a scan or analysis on your code, then read the results in plain language." />

{#if form?.submitMessage}
	<div role="alert" tabindex="-1" class="focus-target">
		<Callout kind="err" title="Job not accepted">{form.submitMessage}</Callout>
	</div>
{/if}

<div class="composer-grid">
	<div class="composer-main stack">
		<Card
			title="What do you want to do?"
			sub="Pick a task. It sets the job kind and options for you — the request preview shows the exact payload."
		>
			{#if data.capabilitiesMessage}
				<div role="alert" class="focus-target">
					<Callout kind="gap" title="Capabilities unavailable">{data.capabilitiesMessage}</Callout>
				</div>
			{/if}

			{#if presets.length > 0}
				<fieldset class="preset-set" aria-describedby="preset-hint">
					<legend>Task</legend>
					<p id="preset-hint" class="muted hint">
						Each card explains what will be scanned or run. Unsupported tasks are disabled with the reason
						shown.
					</p>
					<div class="preset-grid">
						{#each presets as preset (preset.id)}
							<label
								class="preset-card"
								class:selected={mode === 'preset' && presetId === preset.id}
								class:unavailable={!preset.available}
							>
								<input
									type="radio"
									name="preset"
									value={preset.id}
									checked={mode === 'preset' && presetId === preset.id}
									disabled={!preset.available}
									aria-describedby={`preset-${preset.id}-desc${
										!preset.available ? ` preset-${preset.id}-reason` : ''
									}`}
									onchange={() => choosePreset(preset.id)}
								/>
								<span class="preset-body">
									<span class="preset-title">{preset.title}</span>
									<span class="preset-desc" id={`preset-${preset.id}-desc`}>
										{preset.description}
									</span>
									{#if preset.available}
										<span class="preset-scans">{preset.scanSummary}</span>
									{:else}
										<span class="preset-reason" id={`preset-${preset.id}-reason`}>
											{preset.unavailableReason ?? 'Not available on this server.'}
										</span>
									{/if}
								</span>
							</label>
						{/each}
					</div>
				</fieldset>
			{/if}

			<div class="advanced">
				<button
					type="button"
					class="btn sm"
					id="advanced-toggle"
					aria-expanded={showAdvanced}
					aria-controls="advanced-kind-panel"
					onclick={toggleAdvanced}
				>
					{showAdvanced ? 'Hide other job kinds' : 'Other job kind'}
				</button>
				{#if showAdvanced}
					<div id="advanced-kind-panel" class="advanced-panel stack">
						<div class="field">
							<label for="job-kind">Job kind</label>
							<select id="job-kind" class="input" bind:value={rawKind} aria-describedby="job-kind-hint">
								<option value="">Choose…</option>
								{#each kindList as option (option.name)}
									<option value={option.name} disabled={option.unsupported}>
										{option.name}{option.title ? ` — ${option.title}` : ''}{option.unsupported
											? ' (unsupported)'
											: ''}
									</option>
								{/each}
							</select>
							<p id="job-kind-hint" class="muted hint">
								Raw job kinds come from /api/capabilities. Unsupported kinds are disabled.
							</p>
						</div>

						{#if rawKind === 'analyze' && analyzeFamilyList.length > 0}
							<fieldset class="family-options" aria-describedby="raw-families-hint">
								<legend>Analyze families</legend>
								<p id="raw-families-hint" class="muted hint">
									Leave all unchecked to run every family the detected ecosystem supports.
								</p>
								<div class="check-list">
									{#each analyzeFamilyList as family (family.name)}
										<label class="check">
											<input type="checkbox" value={family.name} bind:group={rawFamilies} />
											<span>
												<b>{family.name}</b>{#if family.description}
													<span class="muted"> — {family.description}</span>
												{/if}
											</span>
										</label>
									{/each}
								</div>
							</fieldset>
						{/if}

						<div class="field">
							<label for="job-options">Advanced options JSON (optional)</label>
							<textarea
								id="job-options"
								class="input"
								rows="3"
								spellcheck="false"
								bind:value={optionsJson}
								placeholder={'{"coverage": true}'}></textarea>
							<p class="muted hint">
								Merged into input.options for the chosen raw job kind; must be a JSON object.
							</p>
						</div>
					</div>
				{/if}
			</div>
		</Card>

		<Card
			title="Where is the code?"
			sub="Upload a .tar.gz archive, pack a local folder in your browser, use an allowlisted git repo, or paste files inline."
		>
			<fieldset class="source-modes" aria-describedby="source-modes-hint">
				<legend>Source type</legend>
				<p id="source-modes-hint" class="muted hint">
					{#if requiresSource}
						This task needs source code.
					{:else if kind}
						Source is optional for this job kind, but you can still attach one.
					{/if}
				</p>
				<div class="source-options">
					{#each sourceModeOptions as option (option.mode)}
						{#if allowedModes.includes(option.mode)}
							<label class="source-option" class:selected={sourceMode === option.mode}>
								<input
									type="radio"
									name="source-mode"
									value={option.mode}
									checked={sourceMode === option.mode}
									onchange={() => setSourceMode(option.mode)}
								/>
								<span>{option.label}</span>
							</label>
						{/if}
					{/each}
				</div>
				{#if !sourcesCfg.git.enabled}
					<p class="note">
						Git sources are not enabled on this server; upload an archive or pack a folder instead.
					</p>
				{/if}
			</fieldset>

			{#if uploadError}
				<div role="alert" aria-live="assertive" class="focus-target" data-testid="upload-error">
					<Callout
						kind="err"
						title={uploadError.status
							? `${uploadError.title} (HTTP ${uploadError.status})`
							: uploadError.title}
					>
						<span>{uploadError.message}</span>
						<span class="next-step">{uploadError.nextStep}</span>
					</Callout>
				</div>
			{/if}
			{#if uploadStatus}
				<div role="status" aria-live="polite" class="status-line" data-testid="upload-status">
					{uploadStatus}
				</div>
			{/if}

			{#if sourceMode === 'upload'}
				<div class="source-panel stack">
					<div class="field">
						<label for="source-file">
							Source archive (.tar.gz, max {formatBytes(sourcesCfg.upload.maxCompressedBytes)})
						</label>
						<input
							id="source-file"
							class="input"
							type="file"
							accept=".tar.gz,.tgz,application/gzip"
							onchange={onArchivePicked}
							aria-describedby="source-file-hint"
						/>
						<p id="source-file-hint" class="muted hint">
							Sent as raw application/gzip to POST /api/sources. The browser checks the gzip magic bytes (1f
							8b) and size before uploading.
						</p>
					</div>
					{#if archiveError}
						<div role="alert" aria-live="assertive" data-testid="archive-error">
							<Callout kind="err" title="Archive problem">{archiveError}</Callout>
						</div>
					{/if}
					<div class="row">
						<ActionButton primary disabledReason={archiveProblem} onclick={() => void uploadArchive()}>
							Upload archive
						</ActionButton>
					</div>
					{#if archiveUpload}
						<Callout kind="info" title="Source uploaded">
							Id <span class="mono" data-testid="uploaded-id">{archiveUpload.id}</span> ·
							{fmt.n(archiveUpload.files)} files · {formatBytes(archiveUpload.bytes)} · sha256
							<span class="mono" data-testid="uploaded-sha">{archiveUpload.sha256}</span>
						</Callout>
					{/if}
				</div>
			{:else if sourceMode === 'folder'}
				<div class="source-panel stack">
					<div class="field">
						<label for="folder-input">Folder to pack</label>
						<input
							id="folder-input"
							class="input"
							type="file"
							webkitdirectory
							multiple
							onchange={onFolderPicked}
							aria-describedby="folder-input-hint"
						/>
						<p id="folder-input-hint" class="muted hint">
							Your browser packs the folder into a deterministic sorted .tar.gz (mtime and owner zeroed) and
							uploads it to POST /api/sources. Nothing leaves your machine before you press “Pack &amp; upload
							folder”.
						</p>
					</div>
					<div class="field">
						<label for="folder-exclusions">Excluded folders and files</label>
						<input
							id="folder-exclusions"
							class="input"
							value={exclusionsText}
							oninput={onExclusionsInput}
							spellcheck="false"
							aria-describedby="folder-exclusions-hint"
						/>
						<p id="folder-exclusions-hint" class="muted hint">
							Comma or space separated path segments or globs. Defaults: {DEFAULT_FOLDER_EXCLUSIONS.join(
								', ',
							)}.
						</p>
					</div>
					{#if folderFiles.length > 0}
						<p class="muted" data-testid="folder-selection">
							{fmt.n(folderFiles.length)} files selected · {fmt.n(folderSummary.kept)} will be packed ({formatBytes(
								folderSummary.keptBytes,
							)}) · {fmt.n(folderSummary.excluded)} excluded by the rules above.
						</p>
					{/if}
					{#if folderError}
						<div role="alert" aria-live="assertive" data-testid="folder-error">
							<Callout kind="err" title="Folder problem">{folderError}</Callout>
						</div>
					{/if}
					<div class="row">
						<ActionButton primary disabledReason={folderProblem} onclick={() => void packAndUploadFolder()}>
							Pack &amp; upload folder
						</ActionButton>
					</div>
					{#if folderUpload}
						<Callout kind="info" title="Source uploaded">
							Id <span class="mono" data-testid="uploaded-id">{folderUpload.id}</span> ·
							{fmt.n(folderUpload.files)} files · {formatBytes(folderUpload.bytes)} · sha256
							<span class="mono" data-testid="uploaded-sha">{folderUpload.sha256}</span>
							{#if folderPacked}
								<span class="muted">
									· packed {fmt.n(folderPacked.files)} files ({formatBytes(folderPacked.expandedBytes)}), {fmt.n(
										folderPacked.excluded,
									)} excluded
								</span>
							{/if}
						</Callout>
					{/if}
				</div>
			{:else if sourceMode === 'git'}
				<div class="source-panel stack">
					<div class="form-grid">
						<div class="field">
							<label for="git-repo">Repository (owner/repo)</label>
							<input
								id="git-repo"
								class="input"
								bind:value={gitOwnerRepo}
								placeholder="nonagenticai/coding"
								spellcheck="false"
							/>
						</div>
						<div class="field">
							<label for="git-ref">Git ref (branch, tag or commit)</label>
							<input id="git-ref" class="input" bind:value={gitRef} placeholder="main" spellcheck="false" />
						</div>
					</div>
					<p class="note">
						Cloned shallow (depth 1) from {sourcesCfg.git.host} as
						<code>https://{sourcesCfg.git.host}/owner/repo</code> at the ref above. Only repositories on the server's
						allowlist can be cloned through the GitHub App; other repositories — including private NetCare-B-V repos
						— must be uploaded as an archive or packed as a folder instead.
					</p>
				</div>
			{:else if sourceMode === 'inline'}
				<div class="source-panel stack">
					{#each inlineFiles as row, index (index)}
						<div class="inline-row">
							<div class="field">
								<label for={`inline-path-${index}`}>File path {index + 1}</label>
								<input
									id={`inline-path-${index}`}
									class="input"
									bind:value={row.path}
									placeholder="src/example.ts"
									spellcheck="false"
								/>
							</div>
							<div class="field">
								<label for={`inline-text-${index}`}>File contents {index + 1}</label>
								<textarea
									id={`inline-text-${index}`}
									class="input"
									rows="4"
									spellcheck="false"
									bind:value={row.text}></textarea>
							</div>
							{#if inlineFiles.length > 1}
								<button type="button" class="btn sm" onclick={() => removeInlineFile(index)}>
									Remove file {index + 1}
								</button>
							{/if}
						</div>
					{/each}
					<p class="muted" data-testid="inline-size">
						Inline size: {formatBytes(inlineBytes)} of {formatBytes(sourcesCfg.inline.maxBytes)} cap.
					</p>
					<div class="row">
						<button type="button" class="btn sm" onclick={addInlineFile}>Add file</button>
					</div>
				</div>
			{:else if sourceMode === 'workspace'}
				<div class="source-panel stack">
					<div class="field">
						<label for="workspace-id">Workspace id</label>
						<input
							id="workspace-id"
							class="input"
							bind:value={workspaceId}
							placeholder="ws-…"
							spellcheck="false"
						/>
						<p class="muted hint">
							A durable workspace created with POST /api/workspaces. The job snapshots its current tree.
						</p>
					</div>
				</div>
			{/if}
		</Card>
	</div>

	<aside class="composer-side" aria-label="What will be scanned">
		<Card title="What will be scanned" sub="Updates live with the task and source you choose.">
			<div class="summary" data-testid="scan-summary">
				<section class="summary-block">
					<h3 class="label">Task</h3>
					{#if selectedPreset}
						<p class="summary-title">
							{selectedPreset.title}
							<Chip text={selectedPreset.kind} variant="tool" />
						</p>
						{#if selectedPreset.families.length > 0}
							<p class="muted">
								Analyze families: {selectedPreset.families.join(', ')}
							</p>
						{:else if selectedPreset.kind === 'analyze'}
							<p class="muted">Analyze families: all applicable to the detected ecosystem.</p>
						{/if}
					{:else if draft.mode === 'raw' && rawKind}
						<p class="summary-title">
							{rawKind}
							<Chip text="raw kind" variant="muted" />
						</p>
						{#if rawKind === 'analyze'}
							<p class="muted">
								Analyze families: {rawFamilies.length > 0
									? rawFamilies.join(', ')
									: 'all applicable (none selected)'}
							</p>
						{/if}
					{:else}
						<p class="muted">No task chosen yet.</p>
					{/if}
					{#if showProfile}
						<p class="muted">Toolchain profile: {selectedProfileLabel}</p>
					{/if}
				</section>

				<section class="summary-block">
					<h3 class="label">Source</h3>
					<p class="summary-source">{sourceSummary}</p>
					{#if sourceMode === 'folder'}
						<p class="muted">
							Excluding: {exclusions.length > 0 ? exclusions.join(', ') : 'nothing'}
						</p>
					{/if}
				</section>

				<section class="summary-block">
					<h3 class="label">Analyzer</h3>
					{#if kind === 'analyze'}
						{#if analyzerFamilies.length === 0}
							<p class="muted">No analyze families are published by capabilities.</p>
						{:else}
							{#each analyzerFamilies as family (family.name)}
								<div class="family-info" data-testid="family-info">
									<p class="family-name">
										<b>{family.name}</b>{#if family.description}
											<span class="muted"> — {family.description}</span>{/if}
									</p>
									{#if Array.isArray(family.supported_ecosystems) && family.supported_ecosystems.length > 0}
										<p class="muted">
											Languages:
											{family.supported_ecosystems.map((eco) => languageLabel(eco)).join(', ')}
										</p>
									{/if}
									{#if family.name === 'duplication'}
										<p class="muted">
											Fixed exclusions: {duplicationExclusions(caps).join('; ')}.
										</p>
									{/if}
									{#if Array.isArray(family.thresholds) && family.thresholds.length > 0}
										<div class="fixed-list">
											<span class="muted">Fixed thresholds (not editable):</span>
											<ul>
												{#each family.thresholds as threshold (threshold.name)}
													<li>
														<code>{threshold.name}</code> = {fmt.n(threshold.value)}
														{threshold.unit}{#if threshold.description}
															<span class="muted"> — {threshold.description}</span>{/if}
													</li>
												{/each}
											</ul>
										</div>
									{/if}
									{#if Array.isArray(family.caps) && family.caps.length > 0}
										<div class="fixed-list">
											<span class="muted">Limits and caps:</span>
											<ul>
												{#each family.caps as cap (cap.name)}
													<li>
														<code>{cap.name}</code> = {fmt.n(cap.value)}
														{cap.unit}{#if cap.description}
															<span class="muted"> — {cap.description}</span>{/if}
													</li>
												{/each}
											</ul>
										</div>
									{/if}
								</div>
							{/each}
						{/if}
					{:else if kind === 'scan'}
						{#if scanCheckList.length === 0}
							<p class="muted">Secret, dependency and IaC checks run over the source tree.</p>
						{:else}
							<ul class="scan-checks">
								{#each scanCheckList as check (check.name)}
									<li>
										<code>{check.name}</code>{#if check.description}
											<span class="muted"> — {check.description}</span>{/if}
									</li>
								{/each}
							</ul>
						{/if}
					{:else if kind}
						<p>
							{selectedKindOption?.description ?? `Runs the ${kind} job kind over the chosen source.`}
						</p>
						<p class="muted">
							Runs in a sandboxed pod{selectedKindOption?.execution
								? ` (${selectedKindOption.execution})`
								: ''} using profile {selectedProfileLabel}.
						</p>
					{:else}
						<p class="muted">Choose a task to see what will be analysed.</p>
					{/if}
				</section>

				<section class="summary-block">
					<h3 class="label">Source limits</h3>
					<p class="muted">
						Upload: {formatBytes(sourcesCfg.upload.maxCompressedBytes)} compressed ·
						{formatBytes(sourcesCfg.upload.maxExpandedBytes)} expanded ·
						{fmt.n(sourcesCfg.upload.maxEntries)} entries ·
						{formatBytes(sourcesCfg.upload.maxFileBytes)} per file. Inline:
						{formatBytes(sourcesCfg.inline.maxBytes)}.
						{#if sourcesCfg.git.enabled}
							Git: {sourcesCfg.git.host} (allowlist only).
						{:else}
							Git: disabled.
						{/if}
					</p>
				</section>
			</div>
		</Card>
	</aside>

	<div class="composer-options">
		<Card title="Options & submit" sub="Timeout, idempotency key and a live request preview.">
			<form class="stack" onsubmit={submitJob} novalidate>
				<div class="form-grid">
					{#if showProfile}
						<div class="field">
							<label for="job-profile">Toolchain profile</label>
							<select id="job-profile" class="input" bind:value={profile}>
								{#each profileChoices as option (option.name)}
									<option value={option.name}>{option.label}</option>
								{/each}
							</select>
							<p class="muted hint">
								Must match the repository: the runner checks the marker files shown in each option and reports
								a mismatch as unsupported. Analyze and scan detect the ecosystem themselves and ignore this
								profile.
							</p>
						</div>
					{/if}
					<div class="field">
						<label for="timeout-seconds">Timeout (seconds)</label>
						<input
							id="timeout-seconds"
							class="input"
							type="number"
							min="1"
							max="86400"
							step="1"
							bind:value={timeoutSeconds}
							aria-describedby="timeout-hint"
						/>
						<p id="timeout-hint" class="muted hint">
							Job deadline, default {DEFAULT_TIMEOUT_SECONDS} seconds (whole number 1–86400).
						</p>
					</div>
				</div>

				<p class="muted idem">
					Idempotency key <code data-testid="idempotency-key">{idempotencyKey}</code> — rotates when the request
					changes and is reused when you retry the same request.
				</p>

				{#if submitError}
					<div
						role="alert"
						tabindex="-1"
						aria-live="assertive"
						bind:this={errorSummary}
						class="focus-target"
						data-testid="submit-error"
					>
						<Callout
							kind="err"
							title={submitError.status
								? `${submitError.title} (HTTP ${submitError.status})`
								: submitError.title}
						>
							<span>{submitError.message}</span>
							<span class="next-step">{submitError.nextStep}</span>
						</Callout>
					</div>
				{/if}

				{#if validation.reasons.length > 0}
					<div id="submit-reasons" class="reasons" role="status" aria-live="polite">
						<p class="reasons-title">To submit, fix:</p>
						<ul>
							{#each validation.reasons as reason (reason)}
								<li>{reason}</li>
							{/each}
						</ul>
					</div>
				{/if}

				<div class="row">
					<button
						class="btn primary"
						type="submit"
						disabled={!validation.valid || submitting}
						aria-describedby={validation.reasons.length > 0 ? 'submit-reasons' : undefined}
					>
						{submitting ? 'Submitting…' : 'Submit job'}
					</button>
					{#if !requiresSource && kind}
						<span class="muted">No source is required for this job kind.</span>
					{/if}
				</div>

				<details class="request-preview" data-testid="request-preview-details">
					<summary>Request preview (live JSON)</summary>
					<div data-testid="request-preview">
						<JsonView value={previewPayload} />
					</div>
				</details>
			</form>
		</Card>
	</div>
</div>

<Card title="Jobs" sub="Filter by kind or status; pages follow the API's `after` cursor." cls="flush">
	{#snippet actions()}
		<form class="row" method="GET" action="/jobs">
			<div class="field">
				<label for="filter-kind">Kind</label>
				<select id="filter-kind" class="input" name="kind" bind:value={filterKind}>
					<option value="">All</option>
					{#each kinds as kindName (kindName)}
						<option value={kindName}>{kindName}</option>
					{/each}
				</select>
			</div>
			<div class="field">
				<label for="filter-status">Status</label>
				<select id="filter-status" class="input" name="status" bind:value={filterStatus}>
					<option value="">All</option>
					{#each JOB_STATUSES as statusName (statusName)}
						<option value={statusName}>{statusName}</option>
					{/each}
				</select>
			</div>
			<button class="btn sm" type="submit">Apply</button>
			{#if data.filters.kind || data.filters.status}
				<a class="btn sm" href="/jobs">Clear</a>
			{/if}
		</form>
	{/snippet}

	{#if data.listError}
		<div class="pad">
			<Unavailable reason={data.listError} />
		</div>
	{:else if data.jobs.length === 0}
		<p class="empty pad">No jobs match.</p>
	{:else}
		<div class="tbl-wrap">
			<table class="tbl">
				<thead>
					<tr>
						<th>Id</th>
						<th>Kind</th>
						<th>Status</th>
						<th>Queued</th>
						<th class="r">Duration</th>
					</tr>
				</thead>
				<tbody>
					{#each data.jobs as job (job.id)}
						<tr class="clickable">
							<td class="mono">
								<a href="/jobs/{encodeURIComponent(job.id)}" title={job.id}>{shortId(job.id, 12)}</a>
							</td>
							<td><Chip text={job.kind} variant="tool" /></td>
							<td>
								<Status word={job.status} />
								{#if job.cancel_requested}<Chip text="cancel requested" variant="warn" />{/if}
							</td>
							<td>{formatTime(job.timings?.queued_at)}</td>
							<td class="r">{formatDurationMs(job.timings?.duration_ms)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}

	<div class="pagination row pad">
		{#if newerHref}<a class="btn sm" href={newerHref}>← Newer</a>{/if}
		{#if olderHref}<a class="btn sm" href={olderHref}>Older →</a>{/if}
		{#if !newerHref && !olderHref}<span class="muted">No more jobs.</span>{/if}
	</div>
</Card>

<style>
	.composer-grid {
		display: grid;
		grid-template-columns: minmax(0, 1.6fr) minmax(0, 1fr);
		grid-template-areas:
			'main side'
			'options side';
		gap: 16px;
		align-items: start;
		min-width: 0;
	}
	.composer-main {
		grid-area: main;
		min-width: 0;
	}
	.composer-side {
		grid-area: side;
		min-width: 0;
	}
	.composer-options {
		grid-area: options;
		min-width: 0;
	}
	.preset-set,
	.source-modes,
	.family-options {
		border: 0;
		margin: 0;
		padding: 0;
		min-width: 0;
	}
	.preset-set legend,
	.source-modes legend,
	.family-options legend {
		font-size: 12px;
		font-weight: 600;
		color: var(--muted);
		padding: 0;
	}
	.hint {
		margin: 2px 0 0;
		font-size: 12px;
	}
	.preset-set .hint {
		margin-bottom: 8px;
	}
	.preset-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(230px, 100%), 1fr));
		gap: 10px;
		margin-top: 8px;
	}
	.preset-card {
		display: flex;
		align-items: flex-start;
		gap: 9px;
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 11px 12px;
		background: var(--panel);
		cursor: pointer;
		min-width: 0;
	}
	.preset-card:hover {
		border-color: var(--muted);
	}
	.preset-card.selected {
		border-color: var(--accent);
		box-shadow: 0 0 0 1px var(--accent);
		background: color-mix(in srgb, var(--accent) 5%, var(--panel));
	}
	.preset-card.unavailable {
		opacity: 0.62;
		cursor: not-allowed;
	}
	.preset-card input {
		margin-top: 3px;
		flex: none;
	}
	.preset-body {
		display: grid;
		gap: 3px;
		min-width: 0;
	}
	.preset-title {
		font-weight: 600;
	}
	.preset-desc {
		font-size: 12.5px;
		color: var(--muted);
		overflow-wrap: anywhere;
	}
	.preset-scans {
		font-size: 12px;
		color: var(--faint);
		overflow-wrap: anywhere;
	}
	.preset-reason {
		font-size: 12px;
		color: var(--err);
		overflow-wrap: anywhere;
	}
	.advanced {
		display: grid;
		gap: 10px;
		margin-top: 12px;
	}
	.advanced-panel {
		border-top: 1px solid var(--line-2);
		padding-top: 12px;
	}
	.check-list {
		display: grid;
		gap: 6px;
		margin-top: 6px;
	}
	.check {
		display: flex;
		gap: 8px;
		align-items: flex-start;
		font-size: 12.5px;
		min-width: 0;
	}
	.check input {
		margin-top: 3px;
		flex: none;
	}
	.source-options {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		margin-top: 8px;
	}
	.source-option {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		border: 1px solid var(--line);
		border-radius: 6px;
		padding: 6px 10px;
		cursor: pointer;
		background: var(--panel);
		font-size: 13px;
	}
	.source-option.selected {
		border-color: var(--accent);
		background: color-mix(in srgb, var(--accent) 7%, var(--panel));
	}
	.source-panel {
		margin-top: 12px;
		min-width: 0;
	}
	.inline-row {
		display: grid;
		gap: 8px;
		border: 1px solid var(--line-2);
		border-radius: 8px;
		padding: 10px;
		min-width: 0;
	}
	.inline-row .btn {
		justify-self: start;
	}
	.status-line {
		font-size: 12.5px;
		color: var(--muted);
		margin-top: 6px;
		overflow-wrap: anywhere;
	}
	.next-step {
		display: block;
		margin-top: 4px;
	}
	.focus-target:focus {
		outline: 2px solid var(--accent);
		outline-offset: 3px;
		border-radius: 6px;
	}
	.summary {
		display: grid;
		gap: 14px;
		min-width: 0;
	}
	.summary-block {
		display: grid;
		gap: 4px;
		min-width: 0;
	}
	.summary-block h3 {
		margin: 0;
	}
	.summary-block p {
		margin: 0;
		overflow-wrap: anywhere;
	}
	.summary-title {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px;
		font-weight: 600;
	}
	.summary-source {
		font-size: 13px;
	}
	.family-info {
		border-top: 1px solid var(--line-2);
		padding-top: 8px;
		display: grid;
		gap: 4px;
		min-width: 0;
	}
	.family-info:first-of-type {
		border-top: 0;
		padding-top: 0;
	}
	.family-name {
		font-size: 13px;
	}
	.fixed-list {
		font-size: 12px;
		min-width: 0;
	}
	.fixed-list ul,
	.scan-checks {
		margin: 4px 0 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.fixed-list code,
	.scan-checks code {
		font-family: var(--mono);
		font-size: 11.5px;
	}
	.reasons {
		border: 1px solid color-mix(in srgb, var(--warn) 45%, var(--line));
		background: color-mix(in srgb, var(--warn) 7%, var(--panel));
		border-radius: 6px;
		padding: 10px 12px;
		font-size: 12.5px;
	}
	.reasons-title {
		margin: 0 0 4px;
		font-weight: 600;
	}
	.reasons ul {
		margin: 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
	}
	.idem {
		margin: 0;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	.request-preview summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.request-preview[open] summary {
		margin-bottom: 6px;
	}
	.pad {
		padding: 8px 16px 16px;
	}
	.empty {
		margin: 0;
	}
	form.row {
		align-items: flex-end;
		gap: 8px;
	}
	@media (max-width: 1000px) {
		.composer-grid {
			grid-template-columns: minmax(0, 1fr);
			grid-template-areas:
				'main'
				'side'
				'options';
		}
	}
</style>
