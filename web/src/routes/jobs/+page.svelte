<script lang="ts">
	import { untrack } from 'svelte';
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Status from '$lib/ui/Status.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import { formatDurationMs, formatTime, jobsHref, shortId } from '$lib/helpers';
	import {
		extractJobContext,
		jobContextSummary,
		jobKindChoices,
		jobStatusChoices,
		projectActionsHref,
	} from '$lib/jobs/history-model';
	import type { Capabilities, Job, ProjectMeta } from '$lib/api/types';

	interface Data {
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
		jobs: Job[];
		next: string | null;
		after: string | null;
		trail: string[];
		filters: { kind: string; status: string };
		listError: string | null;
		projects?: ProjectMeta[];
		projectsMessage?: string | null;
	}

	type FormState = { submitMessage?: string | null } | null;

	let { data }: { data: Data; form?: FormState } = $props();

	const projects = $derived(data.projects ?? []);
	const capabilitiesKinds = $derived(
		(data.capabilities?.job_kinds ?? [])
			.map((kind) => kind.name)
			.filter((name): name is string => typeof name === 'string' && name.length > 0),
	);
	const kindChoices = $derived(jobKindChoices(capabilitiesKinds, data.jobs, data.filters.kind));
	const statusChoices = $derived(jobStatusChoices(data.jobs, data.filters.status));

	let filterKind = $state(untrack(() => data.filters.kind));
	let filterStatus = $state(untrack(() => data.filters.status));

	// Keep the selects in step with the URL after a filter navigation reuses this component.
	$effect(() => {
		filterKind = data.filters.kind;
		filterStatus = data.filters.status;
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

	const presetMap: { preset: string; action: string; title: string }[] = [
		{ preset: 'find_duplicate_code', action: 'analyze.duplication', title: 'Find duplicate code' },
		{ preset: 'full_static_analysis', action: 'job.analyze', title: 'Full static analysis' },
		{
			preset: 'security_dependency_scan',
			action: 'job.scan',
			title: 'Security & dependency scan',
		},
		{ preset: 'run_tests', action: 'job.test', title: 'Run tests' },
		{ preset: 'lint', action: 'job.lint', title: 'Lint' },
		{ preset: 'build', action: 'job.build', title: 'Build' },
		{ preset: 'check', action: 'job.check', title: 'Check' },
	];
</script>

<svelte:head><title>Jobs · Coding</title></svelte:head>

<PageHead title="Jobs" sub="History of coding runs. Start new runs from a project's Actions page.">
	{#snippet actions()}
		<a class="btn primary" href="/projects" data-testid="new-run-link">New run → Projects → Actions</a>
	{/snippet}
</PageHead>

<Card
	title="Start a new run"
	sub="Projects → Actions is where every run is created now: typed actions from GET /api/actions, submitted per project repository."
	cls="new-run-card"
>
	<div class="stack" data-testid="jobs-new-run">
		<p class="muted note">
			The preset composer that used to live here is retired. Every former task preset is an Actions catalogue
			entry reachable on each project's Actions page:
		</p>
		<ul class="preset-map" aria-label="Former presets and their Actions entries">
			{#each presetMap as entry (entry.preset)}
				<li>
					<span class="preset-title">{entry.title}</span>
					<span class="muted"> → </span>
					<code>{entry.action}</code>
				</li>
			{/each}
		</ul>
		<div class="row new-run-actions">
			<a class="btn primary" href="/projects">Open Projects</a>
			{#each projects as project (project.id)}
				<a class="btn sm" href={projectActionsHref(project.id)} data-testid={`project-actions-${project.id}`}>
					{project.name} Actions
				</a>
			{/each}
		</div>
		{#if data.projectsMessage}
			<Callout kind="gap" title="Projects unavailable">
				{data.projectsMessage}. You can still open <a href="/projects">Projects</a> to pick a project.
			</Callout>
		{:else if projects.length === 0}
			<p class="muted note">
				No projects yet — create a project and add a repository under <a href="/projects">Projects</a>, then
				open its Actions page.
			</p>
		{/if}
	</div>
</Card>

<Card
	title="Run history"
	sub="Runs from POST /api/jobs/list. Filter by status or kind; pages follow the API's `after` cursor."
	cls="flush"
>
	{#snippet actions()}
		<form class="row filters" method="GET" action="/jobs">
			<div class="field">
				<label for="filter-kind">Kind</label>
				<select id="filter-kind" class="input" name="kind" bind:value={filterKind}>
					<option value="">All</option>
					{#each kindChoices as kindName (kindName)}
						<option value={kindName}>{kindName}</option>
					{/each}
				</select>
			</div>
			<div class="field">
				<label for="filter-status">Status</label>
				<select id="filter-status" class="input" name="status" bind:value={filterStatus}>
					<option value="">All</option>
					{#each statusChoices as statusName (statusName)}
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

	{#if data.capabilitiesMessage}
		<div class="pad">
			<Callout kind="gap" title="Capabilities unavailable">
				{data.capabilitiesMessage}. The kind filter lists the kinds seen on this page's jobs.
			</Callout>
		</div>
	{/if}

	{#if data.listError}
		<div class="pad">
			<Unavailable reason={data.listError} />
		</div>
	{:else if data.jobs.length === 0}
		<div class="pad" data-testid="jobs-empty">
			<p class="empty">No jobs match. Start a new run from a project's Actions page.</p>
		</div>
	{:else}
		<div class="tbl-wrap">
			<table class="tbl" data-testid="jobs-table">
				<thead>
					<tr>
						<th>Id</th>
						<th>Kind</th>
						<th>Context</th>
						<th>Status</th>
						<th>Queued</th>
						<th class="r">Duration</th>
					</tr>
				</thead>
				<tbody>
					{#each data.jobs as job (job.id)}
						{const ctx = $derived(extractJobContext(job))}
						<tr class="clickable" data-testid={`job-row-${job.id}`}>
							<td class="mono">
								<a href="/jobs/{encodeURIComponent(job.id)}" title={job.id}>{shortId(job.id, 12)}</a>
							</td>
							<td><Chip text={job.kind} variant="tool" /></td>
							<td class="context">
								{#if ctx}
									{#if ctx.projectId}
										<a href={projectActionsHref(ctx.projectId)}>{jobContextSummary(ctx)}</a>
									{:else}
										{jobContextSummary(ctx)}
									{/if}
								{:else}
									<span class="muted">—</span>
								{/if}
							</td>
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
	.note {
		margin: 0;
		font-size: 13px;
	}
	.preset-map {
		margin: 0;
		padding-left: 18px;
		display: flex;
		flex-wrap: wrap;
		gap: 4px 18px;
		font-size: 12.5px;
		list-style: disc;
	}
	.preset-map li {
		overflow-wrap: anywhere;
	}
	.preset-map code {
		font-family: var(--mono);
		font-size: 11.5px;
	}
	.preset-title {
		font-weight: 500;
	}
	.new-run-actions {
		flex-wrap: wrap;
		gap: 8px;
	}
	.pad {
		padding: 8px 16px 16px;
	}
	.empty {
		margin: 0;
	}
	.context {
		font-size: 12.5px;
		max-width: 340px;
		overflow-wrap: anywhere;
	}
	form.row {
		align-items: flex-end;
		gap: 8px;
		flex-wrap: wrap;
	}
</style>
