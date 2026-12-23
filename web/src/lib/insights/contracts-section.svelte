<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { formatTime } from '$lib/helpers';
	import { statusTone, type RepoInsights } from '$lib/insights/model';
	import type { ContractJobView } from '$lib/insights/contracts';
	import ContractsPanel from './contracts-panel.svelte';

	let { rows, actionsHref }: { rows: RepoInsights[]; actionsHref: string } = $props();

	const contractInfo = $derived(rows.find((row) => row.contractsInfo)?.contractsInfo ?? null);
</script>

{#snippet contractJob(job: ContractJobView)}
	<section class="job-block" data-testid="contract-job">
		<div class="job-head">
			<div class="job-title">
				<a href={`/jobs/${encodeURIComponent(job.id)}`} class="mono">{job.id}</a>
				<span class="chips">
					<Chip text={job.status} variant={statusTone(job.status)} />
					{#if job.reports.length > 0}
						<span class="chip muted">reports · {job.reports.length}</span>
					{/if}
				</span>
			</div>
			<div class="muted job-times">
				queued {formatTime(job.queued_at)} · finished {formatTime(job.finished_at)}
			</div>
		</div>

		{#if job.summary}
			<p class="mono job-summary">{job.summary}</p>
		{/if}

		{#if job.error}
			<Callout kind="err" title="Contract job failed">
				{#if job.error_code}<span class="mono">{job.error_code}</span>:
				{/if}
				{job.error}
			</Callout>
		{/if}

		{#if job.reports.length > 0}
			{#each job.reports as report, index (`${report.mode}:${index}`)}
				<ContractsPanel {report} />
			{/each}
		{:else if job.status === 'queued' || job.status === 'running'}
			<Callout kind="info" title="Contract job in progress">
				The job is {job.status} and has no report yet. Open the
				<a href={`/jobs/${encodeURIComponent(job.id)}`}>job page</a> to follow it.
			</Callout>
		{:else if !job.error}
			<Callout kind="gap" title="No contract report in job result">
				The job finished with status {job.status}, but no coding.contracts/1 report was found in the job
				result or its check output. This is not a pass; open the
				<a href={`/jobs/${encodeURIComponent(job.id)}`}>job page</a> to inspect the raw result.
			</Callout>
		{/if}
	</section>
{/snippet}

<div class="stack insights-section" data-testid="insights-contracts">
	<div class="section-head">
		<h2 class="section-title">Contracts</h2>
		<p class="section-sub">
			{#if contractInfo?.truncated}
				Latest <code>contract</code> jobs found in the loaded slice per repository and their
				<code>coding.contracts/1</code> reports (modes check, dead_surface, flow, graphql).
			{:else}
				Most recent <code>contract</code> jobs per repository and their <code>coding.contracts/1</code>
				reports (modes check, dead_surface, flow, graphql).
			{/if}
			Contract jobs are submitted to POST /api/jobs from
			<a href={actionsHref}>Actions → Contracts</a>.
		</p>
	</div>

	{#if contractInfo?.truncated}
		<Callout kind="gap" title="Contract job scan truncated">
			<div data-testid="insights-contracts-truncation">
				The tenant's job list is ordered oldest-first and the scan stopped after {contractInfo.scanned}
				contract jobs ({contractInfo.pages} pages, cap {contractInfo.max_pages} pages) without reaching the newest
				page. The jobs below are the latest among the loaded slice and may not be the newest contract jobs; open
				the <a href="/jobs?kind=contract">Jobs page</a> to check for later runs.
			</div>
		</Callout>
	{/if}

	{#if rows.length === 0}
		<Card>
			<p class="empty" data-testid="insights-contracts-empty">
				No repositories are attached to this project yet. Add a repository on the Repositories tab to run
				contract checks.
			</p>
		</Card>
	{:else}
		{#each rows as row (row.workspace_id || row.repo)}
			<Card title={row.repo} sub={`workspace ${row.workspace_id} · contract job kind`}>
				<div class="stack">
					<div class="row contract-tools">
						<a class="btn sm" href={actionsHref}>Run a contract check in Actions</a>
						<span class="muted hint">Submits a job with kind contract (POST /api/jobs).</span>
					</div>

					{#if row.contracts.error}
						<Callout kind="err" title="Contract jobs unavailable">
							<span class="mono">{row.repo}</span>: {row.contracts.error}
						</Callout>
					{:else if row.contracts.data}
						{const jobs = $derived(row.contracts.data)}
						{#if jobs.length === 0}
							{#if contractInfo?.truncated}
								<Callout kind="info" title="No matching contract job in the loaded slice">
									No contract job for this repository appears in the first {contractInfo.scanned} contract jobs
									loaded (the list was truncated before the newest page). Newer runs may exist; check the
									<a href="/jobs?kind=contract">Jobs page</a>
									or submit one from
									<a href={actionsHref}>Actions → Contracts</a>.
								</Callout>
							{:else}
								<Callout kind="info" title="No contract job results yet">
									No contract job has been run for this repository. Submit one of the contract modes (check,
									dead_surface, flow, graphql) from <a href={actionsHref}>Actions → Contracts</a>; results
									appear here once the job has finished.
								</Callout>
							{/if}
						{:else}
							{#each jobs as job (job.id)}
								{@render contractJob(job)}
							{/each}
						{/if}
					{:else}
						<p class="empty">No contract job data was returned.</p>
					{/if}
				</div>
			</Card>
		{/each}

		{#if contractInfo && contractInfo.unattached_total > 0}
			<Card
				title="Unattached contract jobs"
				sub="Contract jobs with no workspace_id (upload, git or multi-source inputs) are not tied to a repository workspace."
			>
				<div class="stack" data-testid="insights-unattached-contracts">
					<p class="note muted">
						{#if contractInfo.unattached_total > contractInfo.unattached.length}
							Showing the latest {contractInfo.unattached.length} of {contractInfo.unattached_total} unattached
							contract jobs.
						{:else}
							{contractInfo.unattached_total} unattached contract job{contractInfo.unattached_total === 1
								? ''
								: 's'}.
						{/if}
					</p>
					{#each contractInfo.unattached as job (job.id)}
						{@render contractJob(job)}
					{/each}
				</div>
			</Card>
		{/if}
	{/if}
</div>

<style>
	.section-head {
		display: grid;
		gap: 4px;
	}
	.section-title {
		margin: 0;
		font: 600 17px/1.25 var(--cond);
		letter-spacing: 0.01em;
	}
	.section-sub {
		margin: 0;
		color: var(--muted);
		font-size: 12.5px;
	}
	.contract-tools {
		align-items: center;
		flex-wrap: wrap;
	}
	.hint {
		font-size: 12px;
	}
	.job-block {
		display: grid;
		gap: 10px;
		padding-top: 10px;
		border-top: 1px solid var(--line-2);
		min-width: 0;
	}
	.job-block:first-child {
		padding-top: 0;
		border-top: 0;
	}
	.job-head {
		display: grid;
		gap: 4px;
		min-width: 0;
	}
	.job-title {
		display: flex;
		gap: 8px;
		align-items: center;
		flex-wrap: wrap;
		min-width: 0;
	}
	.job-times {
		font-size: 12px;
	}
	.job-summary {
		margin: 0;
		color: var(--muted);
		overflow-wrap: anywhere;
	}
</style>
