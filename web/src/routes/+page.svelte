<script lang="ts">
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Kpi from '$lib/ui/Kpi.svelte';
	import Status from '$lib/ui/Status.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import { formatTime, shortId } from '$lib/helpers';
	import type { Capabilities, Job } from '$lib/api/types';

	interface Data {
		health: { ok: boolean; status: string; message: string | null };
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
		jobs: Job[];
		jobsMessage: string | null;
	}
	let { data }: { data: Data } = $props();

	const profileCount = $derived(data.capabilities?.profiles?.length ?? null);
	const kindCount = $derived(data.capabilities?.job_kinds?.length ?? null);
</script>

<svelte:head><title>Overview · Coding</title></svelte:head>

<PageHead title="Overview" sub="Coding service health, capabilities and the latest jobs.">
	{#snippet actions()}
		<a class="btn" href="/access">Access details</a>
		<a class="btn primary" href="/jobs">Jobs</a>
	{/snippet}
</PageHead>

<section class="panel-row" aria-label="Service health">
	{#if data.health.ok}
		<Kpi label="Health" value={data.health.status} note="GET /api/health" />
	{:else}
		<Unavailable reason={data.health.message ?? `Health returned ${data.health.status}`} />
	{/if}
	<Kpi
		label="Profiles"
		value={profileCount == null ? null : String(profileCount)}
		unavailable={data.capabilities ? '' : (data.capabilitiesMessage ?? 'capabilities unavailable')}
	/>
	<Kpi
		label="Job kinds"
		value={kindCount == null ? null : String(kindCount)}
		unavailable={data.capabilities ? '' : (data.capabilitiesMessage ?? 'capabilities unavailable')}
	/>
</section>

<Card title="Capabilities" sub="Profiles and job kinds the service currently accepts.">
	{#if data.capabilities}
		<dl class="kvs">
			<dt>Service</dt>
			<dd class="mono">{data.capabilities.service ?? 'coding'}</dd>
			<dt>Profiles</dt>
			<dd>
				{#if data.capabilities.profiles?.length}
					<span class="chips">
						{#each data.capabilities.profiles as p (p.name)}
							<span class="chip accent">{p.name}</span>
						{/each}
					</span>
				{:else}
					<span class="muted">None reported</span>
				{/if}
			</dd>
			<dt>Job kinds</dt>
			<dd>
				{#if data.capabilities.job_kinds?.length}
					<span class="chips">
						{#each data.capabilities.job_kinds as k (k.name)}
							<span class="chip tool">
								{k.name}{#if k.execution}
									· {k.execution}{/if}
							</span>
						{/each}
					</span>
				{:else}
					<span class="muted">None reported</span>
				{/if}
			</dd>
			{#if data.capabilities.unsupported_kinds?.length}
				<dt>Unsupported</dt>
				<dd>
					<span class="chips">
						{#each data.capabilities.unsupported_kinds as k (k)}
							<span class="chip dead">{k}</span>
						{/each}
					</span>
				</dd>
			{/if}
		</dl>
	{:else}
		<Unavailable reason={data.capabilitiesMessage ?? 'Capabilities are unavailable.'} />
	{/if}
</Card>

<Card title="Latest jobs" sub="The five most recently queued jobs." cls="flush">
	{#if data.jobsMessage}
		<div class="pad">
			<Callout kind="gap" title="Jobs unavailable">{data.jobsMessage}</Callout>
		</div>
	{:else if data.jobs.length === 0}
		<p class="empty pad">No jobs yet. <a href="/jobs">Submit a job</a> to get started.</p>
	{:else}
		<div class="tbl-wrap">
			<table class="tbl">
				<thead>
					<tr>
						<th>Id</th>
						<th>Kind</th>
						<th>Status</th>
						<th>Queued</th>
					</tr>
				</thead>
				<tbody>
					{#each data.jobs as job (job.id)}
						<tr class="clickable">
							<td class="mono">
								<a href="/jobs/{encodeURIComponent(job.id)}" title={job.id}>{shortId(job.id)}</a>
							</td>
							<td><span class="chip tool">{job.kind}</span></td>
							<td><Status word={job.status} /></td>
							<td>{formatTime(job.timings?.queued_at)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</Card>

<style>
	.panel-row {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(220px, 100%), 1fr));
		gap: 12px;
		align-items: start;
	}
	.pad {
		padding: 8px 16px 16px;
	}
	.empty {
		margin: 0;
	}
</style>
