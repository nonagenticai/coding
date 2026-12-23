<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { ApiError } from '$lib/api/errors';
	import type { Capabilities, ProjectMeta } from '$lib/api/types';
	import JobResult from '$lib/jobs/JobResult.svelte';
	import { resultKind } from '$lib/jobs/results';
	import { errorMessage, projectRepos } from '$lib/projects/model';
	import ActionButton from '$lib/ui/ActionButton.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import JsonView from '$lib/ui/JsonView.svelte';
	import ActionField from './ActionField.svelte';
	import { targetChipVariant, targetLabel, type ActionEntry } from './catalog';
	import {
		buildActionFields,
		initialFormState,
		selectedWorkspaceId,
		type ActionFormState,
		type FieldState,
	} from './form';
	import {
		actionSubmitBlocker,
		classifyJobTargetResponse,
		describeConfirmation,
		jobContextFromProject,
		runAction,
		type BuiltRequest,
	} from './run';

	interface Props {
		action: ActionEntry;
		project: ProjectMeta;
		capabilities?: Capabilities | null;
	}

	let { action, project, capabilities = null }: Props = $props();

	const repos = $derived(projectRepos(project));
	const initialState = untrack(() => initialFormState(action, projectRepos(project)));
	let formState = $state<ActionFormState>(initialState);

	const built = $derived(buildActionFields(action, formState));
	const workspaceId = $derived(selectedWorkspaceId(action, formState));
	const workspaceHint = $derived.by(() => {
		if (!workspaceId) return null;
		const repo = repos.find((entry) => entry.workspace_id === workspaceId);
		return repo ? `${repo.name} (workspace ${workspaceId})` : `workspace ${workspaceId}`;
	});

	let serverError = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let pending = $state('');
	let pendingConfirm = $state<BuiltRequest | null>(null);
	let resultReady = $state(false);
	let result = $state<unknown>(null);
	let lastBuilt = $state<BuiltRequest | null>(null);
	let confirmResolve: ((allow: boolean) => void) | null = null;

	const submitBlocker = $derived(actionSubmitBlocker(action));
	const submitProblem = $derived(
		pending
			? pending
			: pendingConfirm
				? 'Confirm or cancel the pending action first.'
				: submitBlocker
					? 'Direct submission is unavailable for this action.'
					: !built.valid
						? 'Fix the highlighted fields before submitting.'
						: null,
	);
	const submitLabel = $derived(action.destructive ? 'Review request' : 'Submit action');
	const confirmation = $derived(pendingConfirm ? describeConfirmation(action, pendingConfirm) : null);
	const showStructuredJobResult = $derived(resultReady && resultKind(result) !== 'generic');

	function updateField(name: string, value: FieldState): void {
		formState = { ...formState, [name]: value };
		serverError = null;
		notice = null;
		if (pendingConfirm) cancelConfirmation();
	}

	function waitForConfirmation(builtRequest: BuiltRequest): Promise<boolean> {
		return new Promise<boolean>((resolve) => {
			pending = '';
			pendingConfirm = builtRequest;
			confirmResolve = resolve;
		});
	}

	function allowConfirmation(): void {
		const resolve = confirmResolve;
		confirmResolve = null;
		pendingConfirm = null;
		pending = 'Sending…';
		resolve?.(true);
	}

	function cancelConfirmation(): void {
		const resolve = confirmResolve;
		confirmResolve = null;
		pendingConfirm = null;
		pending = '';
		resolve?.(false);
	}

	onDestroy(() => {
		const resolve = confirmResolve;
		confirmResolve = null;
		resolve?.(false);
	});

	async function submit(): Promise<void> {
		if (pending || pendingConfirm) return;
		if (submitBlocker) return;
		if (!built.valid) return;
		serverError = null;
		notice = null;
		resultReady = false;
		result = null;
		lastBuilt = null;
		pending = 'Building request…';
		try {
			const outcome = await runAction(
				action,
				built.fields,
				action.destructive ? waitForConfirmation : undefined,
				jobContextFromProject(project, action, formState),
			);
			if (outcome.status === 'cancelled') return;
			if (outcome.status === 'needs_confirmation') {
				pendingConfirm = outcome.built;
				return;
			}
			lastBuilt = outcome.built;
			if (action.target === 'job') {
				const classified = classifyJobTargetResponse(outcome.result);
				if (classified.kind === 'job') {
					notice = `Job ${classified.id} created; opening /jobs/${classified.id}…`;
					await goto(`/jobs/${encodeURIComponent(classified.id)}`);
					return;
				}
				if (classified.kind === 'jobs') {
					notice =
						classified.ids.length > 0
							? `${classified.ids.length} job${classified.ids.length === 1 ? '' : 's'} created.`
							: 'No jobs were created; see the response below.';
					result = outcome.result;
					resultReady = true;
					return;
				}
				if (classified.kind === 'bundle') {
					notice = classified.bundle
						? `Evidence bundle "${classified.bundle}" returned.`
						: 'Evidence bundle returned.';
					result = outcome.result;
					resultReady = true;
					return;
				}
				if (classified.kind === 'result') {
					result = outcome.result;
					resultReady = true;
					return;
				}
				serverError = 'The service returned a job response without an id.';
				result = outcome.result;
				resultReady = true;
				return;
			}
			result = outcome.result;
			resultReady = true;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			serverError = errorMessage(err, 'The action request failed.');
		} finally {
			pending = '';
		}
	}

	const wideKinds = new Set(['text', 'snippet', 'source', 'list', 'edits', 'named_sources', 'test_cases']);
</script>

<div class="action-form stack">
	<Card title={action.title} sub={action.description || action.id}>
		{#snippet actions()}
			<span class="chips" data-testid="action-badges">
				<Chip text={targetLabel(action.target)} variant={targetChipVariant(action.target)} />
				{#if action.destructive}
					<Chip text="destructive" variant="err" />
				{/if}
				{#if action.requires_repo}
					<Chip text="requires repo" variant="muted" />
				{/if}
				{#if action.requires_source}
					<Chip text="requires source" variant="muted" />
				{/if}
			</span>
		{/snippet}

		<div class="stack">
			<p class="meta">
				<span class="mono">{action.id}</span>
				· endpoint <span class="mono">{action.endpoint.method} {action.endpoint.path}</span>
			</p>

			{#if notice}
				<div role="status" aria-live="polite">
					<div class="callout info"><strong>Done</strong><span>{notice}</span></div>
				</div>
			{/if}
			{#if serverError}
				<div role="alert" aria-live="assertive" data-testid="action-error">
					<Callout kind="err" title="Action failed">{serverError}</Callout>
				</div>
			{/if}
			{#if submitBlocker}
				<div data-testid="action-submit-blocker">
					<Callout kind="gap" title="Cannot submit this action from the form">{submitBlocker}</Callout>
				</div>
			{/if}

			<form
				class="stack"
				onsubmit={(event) => {
					event.preventDefault();
					void submit();
				}}
			>
				{#if action.fields.length === 0}
					<p class="empty">This action takes no input fields.</p>
				{:else}
					<div class="form-grid">
						{#each action.fields as field (field.name)}
							<div class={['slot', { wide: wideKinds.has(field.kind) }]}>
								<ActionField
									{field}
									value={formState[field.name]}
									error={built.errors[field.name] ?? null}
									idPrefix={`action-${action.id}`}
									{repos}
									actionId={action.id}
									{workspaceHint}
									onchange={(next) => updateField(field.name, next)}
								/>
							</div>
						{/each}
					</div>
				{/if}
				<div class="row submit-row">
					<ActionButton primary disabledReason={submitProblem} onclick={() => void submit()}>
						{submitLabel}
					</ActionButton>
					{#if !built.valid && action.fields.length > 0}
						<span class="muted hint">Some fields need attention before the request is built.</span>
					{/if}
				</div>
			</form>

			{#if pendingConfirm && confirmation}
				<section class="confirm-stack" data-testid="destructive-confirm" aria-live="assertive">
					<Callout kind="gap" title={`Confirm destructive action: ${confirmation.actionTitle}`}>
						<span>
							Action <code>{confirmation.actionId}</code> will send
							<code>{confirmation.method} {confirmation.path}</code>. Review the action, endpoint and target
							values below before confirming.
						</span>
					</Callout>
					<dl class="kvs" data-testid="confirm-targets">
						{#each confirmation.targets as row, index (index)}
							<dt>{row.label}</dt>
							<dd>{row.value}</dd>
						{/each}
					</dl>
					<details class="built-body" data-testid="confirm-built-body">
						<summary>Built request body ({confirmation.endpoint})</summary>
						<JsonView value={pendingConfirm.body} />
					</details>
					<div class="row">
						<button class="btn danger" type="button" onclick={allowConfirmation}> Confirm and send </button>
						<button class="btn" type="button" onclick={cancelConfirmation}>Cancel</button>
					</div>
				</section>
			{/if}
		</div>
	</Card>

	{#if resultReady}
		<div data-testid="action-result">
			<Card title="Result" sub={lastBuilt ? `${lastBuilt.method} ${lastBuilt.path}` : undefined}>
				{#if showStructuredJobResult}
					<JobResult {result} {capabilities} />
				{:else}
					<JsonView value={result} />
				{/if}
			</Card>
		</div>
	{/if}
</div>

<style>
	.action-form {
		min-width: 0;
	}
	.meta {
		margin: 0;
		font-size: 12.5px;
		color: var(--muted);
		overflow-wrap: anywhere;
	}
	.slot {
		min-width: 0;
	}
	.slot.wide {
		grid-column: 1 / -1;
	}
	.submit-row {
		padding-top: 2px;
	}
	.hint {
		font-size: 12px;
		margin: 0;
	}
	.confirm-stack {
		display: grid;
		gap: 12px;
		padding: 12px;
		border: 1px solid color-mix(in srgb, var(--warn) 45%, var(--line));
		border-radius: 6px;
		background: color-mix(in srgb, var(--warn) 5%, var(--panel));
		min-width: 0;
	}
	.confirm-stack .kvs dd {
		white-space: pre-wrap;
	}
	.built-body summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.built-body[open] summary {
		margin-bottom: 8px;
	}
	.built-body {
		min-width: 0;
	}
</style>
