<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { invalidate } from '$app/navigation';
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Status from '$lib/ui/Status.svelte';
	import JsonView from '$lib/ui/JsonView.svelte';
	import JobResult from '$lib/jobs/JobResult.svelte';
	import HistoryContract from '$lib/jobs/history-contract.svelte';
	import { eventSummary } from '$lib/jobs/results';
	import { extractContractReports } from '$lib/jobs/history-contract';
	import { artifactDownloadHref, artifactFileName, jobArtifacts } from '$lib/jobs/history-artifacts';
	import { extractJobContext, projectActionsHref } from '$lib/jobs/history-model';
	import { apiGet } from '$lib/api/client';
	import { ApiError } from '$lib/api/errors';
	import { formatBytes, formatDurationMs, formatTime, isTerminalStatus, shortId } from '$lib/helpers';
	import type { Capabilities, Job, JobEvent, JobEventsPage } from '$lib/api/types';

	interface Data {
		job: Job;
		events: JobEvent[];
		next: number;
		eventsError: string | null;
		capabilities?: Capabilities | null;
	}

	let { data, form }: { data: Data; form?: { cancelMessage?: string | null } | null } = $props();

	const job = $derived(data.job);
	const terminal = $derived(isTerminalStatus(job.status));
	const capabilities = $derived(data.capabilities ?? null);
	const context = $derived(extractJobContext(job));
	const artifacts = $derived(jobArtifacts(job.result));
	const contractReports = $derived(extractContractReports(job.result));

	// Server load already fetched events after=0; polling appends new pages from data.next.
	let polledEvents = $state<JobEvent[]>([]);
	const events = $derived.by(() => {
		const merged = new Map<number, JobEvent>();
		for (const e of data.events) merged.set(e.seq, e);
		for (const e of polledEvents) merged.set(e.seq, e);
		return [...merged.values()].sort((a, b) => a.seq - b.seq);
	});
	let nextSeq = $state(untrack(() => data.next));
	let pollError = $state('');
	let stopped = false;
	let timer: ReturnType<typeof setTimeout> | undefined;

	function stopPolling() {
		stopped = true;
		if (timer !== undefined) {
			clearTimeout(timer);
			timer = undefined;
		}
	}

	$effect(() => {
		if (terminal) stopPolling();
	});

	onMount(() => {
		if (terminal) {
			stopPolling();
			return;
		}
		const jobId = data.job.id;
		const tick = async () => {
			if (stopped) return;
			try {
				const page = await apiGet<JobEventsPage>(
					`/api/jobs/${encodeURIComponent(jobId)}/events?after=${nextSeq}`,
				);
				if (stopped) return;
				if (Array.isArray(page.events) && page.events.length > 0) {
					const known = new Set([...data.events, ...polledEvents].map((e) => e.seq));
					const fresh = page.events.filter((e) => !known.has(e.seq));
					if (fresh.length > 0) polledEvents = [...polledEvents, ...fresh];
				}
				if (typeof page.next === 'number') nextSeq = Math.max(nextSeq, page.next);
				await invalidate('app:job');
			} catch (err) {
				if (err instanceof ApiError && err.status === 401) {
					stopPolling();
					return;
				}
				pollError = err instanceof Error ? err.message : 'Event polling failed';
			}
			if (!stopped && !isTerminalStatus(data.job.status)) {
				timer = setTimeout(tick, 1000);
			} else {
				stopPolling();
			}
		};
		timer = setTimeout(tick, 1000);
		return () => stopPolling();
	});

	const computedDuration = $derived.by(() => {
		const timings = job.timings;
		if (timings?.duration_ms != null) return timings.duration_ms;
		if (timings?.started_at && timings?.finished_at) {
			const ms = Date.parse(timings.finished_at) - Date.parse(timings.started_at);
			return Number.isFinite(ms) && ms >= 0 ? ms : null;
		}
		return null;
	});
</script>

<svelte:head><title>Job {job.id} · Coding</title></svelte:head>

<PageHead title="Job {job.id}" sub="Status, event log and readable result for one coding job.">
	{#snippet actions()}
		<a class="btn" href="/jobs">← Jobs</a>
		<form method="POST" action="?/cancel">
			<button
				class="btn danger"
				type="submit"
				disabled={terminal || !!job.cancel_requested}
				title={terminal
					? 'Job is already terminal'
					: job.cancel_requested
						? 'Cancellation already requested'
						: 'Request cancellation'}
			>
				Cancel job
			</button>
		</form>
	{/snippet}
</PageHead>

{#if form?.cancelMessage}
	<Callout kind="err" title="Cancel failed">{form.cancelMessage}</Callout>
{/if}

<Card title="Status" sub="GET /api/jobs/{job.id}">
	<div class="row detail-status">
		<Status word={job.status} />
		<Chip text={job.kind} variant="tool" />
		{#if job.cancel_requested}<Chip text="cancel requested" variant="warn" />{/if}
		{#if terminal}<span class="muted">Terminal state — polling stopped.</span>{/if}
	</div>
	{#if job.error}
		<Callout kind="err" title="Job error · {job.error.code}">
			{job.error.message}
			{#if job.error.retryable}<span> (retryable)</span>{/if}
		</Callout>
	{/if}
	<dl class="kvs">
		<dt>Id</dt>
		<dd class="mono">{job.id}</dd>
		<dt>Kind</dt>
		<dd>{job.kind}</dd>
		{#if context}
			{#if context.projectId || context.projectName}
				<dt>Project</dt>
				<dd>
					{#if context.projectId}
						<a href={projectActionsHref(context.projectId)} data-testid="job-context-project">
							{context.projectName ?? context.projectId}
						</a>
					{:else}
						{context.projectName}
					{/if}
				</dd>
			{/if}
			{#if context.repo}
				<dt>Repository</dt>
				<dd class="mono" data-testid="job-context-repo">{context.repo}</dd>
			{/if}
			{#if context.actionId || context.action}
				<dt>Action</dt>
				<dd data-testid="job-context-action">
					{context.actionId ??
						context.action}{#if context.actionId && context.action && context.action !== context.actionId}
						<span class="muted"> — {context.action}</span>
					{/if}
				</dd>
			{/if}
			{#if context.workspaceId}
				<dt>Workspace</dt>
				<dd class="mono">{context.workspaceId}</dd>
			{/if}
		{:else if job.workspace_id}
			<dt>Workspace</dt>
			<dd class="mono">{job.workspace_id}</dd>
		{/if}
		<dt>Queued</dt>
		<dd>{formatTime(job.timings?.queued_at)}</dd>
		<dt>Started</dt>
		<dd>{formatTime(job.timings?.started_at)}</dd>
		<dt>Finished</dt>
		<dd>{formatTime(job.timings?.finished_at)}</dd>
		<dt>Duration</dt>
		<dd>{formatDurationMs(computedDuration)}</dd>
		{#if job.workspace_id}
			<dt>Workspace</dt>
			<dd class="mono">{job.workspace_id}</dd>
		{/if}
	</dl>
</Card>

{#if job.result !== undefined && job.result !== null}
	<Card title="Result" sub="Readable view of the job result; raw JSON is available at the bottom.">
		{#if contractReports.length > 0}
			<div data-testid="contract-report-section">
				<HistoryContract reports={contractReports} />
			</div>
		{/if}
		<JobResult result={job.result} {capabilities} />
	</Card>
{/if}

<Card
	title="Artifacts"
	sub="Complete report artifacts stored for this job, fetched through POST /api/jobs/artifacts."
>
	{#if artifacts.length === 0}
		<p class="muted empty" data-testid="artifacts-empty">
			{#if !terminal}
				No artifacts yet — report artifacts appear after the job finishes and uploads them.
			{:else if job.status === 'succeeded' || job.status === 'failed'}
				This job result declares no stored report artifacts.
			{:else}
				This job ended in state “{job.status}” and declares no stored report artifacts.
			{/if}
		</p>
	{:else}
		<ul class="artifact-list" data-testid="artifact-list">
			{#each artifacts as artifact (artifact.key)}
				<li class="artifact" data-testid="artifact-item">
					<div class="artifact-head">
						<span class="mono artifact-name">{artifact.name}</span>
						{#if artifact.format}<Chip text={artifact.format} variant="tool" />{/if}
						{#if artifact.complete === true}
							<Chip text="complete" variant="ok" />
						{:else if artifact.complete === false}
							<Chip text="incomplete" variant="warn" />
						{/if}
					</div>
					<div class="artifact-meta muted">
						{#if artifact.detail}<span>{artifact.detail}</span>{/if}
						{#if artifact.uncompressedBytes !== null}
							<span>{formatBytes(artifact.uncompressedBytes)} uncompressed</span>
						{/if}
						{#if artifact.compressedBytes !== null}
							<span>{formatBytes(artifact.compressedBytes)} stored</span>
						{/if}
						{#if artifact.sha256}
							<span>
								sha256 <code title={artifact.sha256}>{shortId(artifact.sha256, 16)}</code>
							</span>
						{/if}
					</div>
					<div class="row">
						<a
							class="btn sm"
							href={artifactDownloadHref(job.id, artifact)}
							download={artifactFileName(job.id, artifact)}
							data-testid="artifact-download"
						>
							Download {artifact.name}
						</a>
					</div>
				</li>
			{/each}
		</ul>
		<p class="muted artifact-note">
			Downloads stream the stored JSON via POST /api/jobs/artifacts and keep the exact uploaded bytes (sha256
			preserved). A missing artifact answers 404 artifact_not_found; a failed verification answers 503
			artifact_unavailable, both shown as explicit errors from the download link.
		</p>
	{/if}
</Card>

<Card
	title="Events"
	sub="Events poll every second while the job is non-terminal ({events.length} shown)."
	cls="flush"
>
	{#if data.eventsError}
		<div class="pad"><Callout kind="gap" title="Events unavailable">{data.eventsError}</Callout></div>
	{/if}
	{#if pollError}
		<div class="pad"><Callout kind="gap" title="Event polling failed">{pollError}</Callout></div>
	{/if}
	{#if events.length === 0}
		<p class="empty pad">No events yet.</p>
	{:else}
		<ol class="timeline pad" aria-label="Job events" aria-live="polite">
			{#each events as event (event.seq)}
				{const summary = $derived(eventSummary(event))}
				<li class="event">
					<div class="event-head">
						<span class="mono seq">#{event.seq}</span>
						<Chip text={event.kind} variant="accent" />
						<time class="muted at" datetime={event.at}>{formatTime(event.at)}</time>
						{#if summary}<span class="event-summary">{summary}</span>{/if}
					</div>
					{#if event.payload !== undefined}
						<details class="event-payload">
							<summary>Show payload</summary>
							<JsonView value={event.payload} />
						</details>
					{/if}
				</li>
			{/each}
		</ol>
	{/if}
</Card>

<style>
	.detail-status {
		margin-bottom: 12px;
	}
	.pad {
		padding: 8px 16px 16px;
	}
	.empty {
		margin: 0;
	}
	.artifact-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 10px;
		min-width: 0;
	}
	.artifact {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 10px 12px;
		display: grid;
		gap: 6px;
		min-width: 0;
		background: var(--panel);
	}
	.artifact-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 10px;
		min-width: 0;
	}
	.artifact-name {
		font-weight: 600;
		overflow-wrap: anywhere;
	}
	.artifact-meta {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 12px;
		font-size: 12px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.artifact-meta code {
		font-family: var(--mono);
		font-size: 11.5px;
	}
	.artifact-note {
		margin: 10px 0 0;
		font-size: 12px;
	}
	.timeline {
		list-style: none;
		margin: 0;
		display: grid;
		gap: 0;
	}
	.event {
		padding: 10px 0;
		border-bottom: 1px solid var(--line-2);
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.event:last-child {
		border-bottom: 0;
	}
	.event-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 10px;
		min-width: 0;
	}
	.seq {
		color: var(--muted);
	}
	.at {
		font-size: 12px;
	}
	.event-summary {
		font-size: 12.5px;
		color: var(--muted);
		overflow-wrap: anywhere;
	}
	.event-payload summary {
		cursor: pointer;
		font-size: 12px;
		color: var(--accent);
	}
	.event-payload[open] summary {
		margin-bottom: 6px;
	}
</style>
