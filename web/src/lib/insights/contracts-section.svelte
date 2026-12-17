<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { formatTime } from '$lib/helpers';
	import { statusTone, type RepoInsights } from '$lib/insights/model';
	import ContractsPanel from './contracts-panel.svelte';

	let { rows, actionsHref }: { rows: RepoInsights[]; actionsHref: string } = $props();
</script>

<div class="stack insights-section" data-testid="insights-contracts">
	<div class="section-head">
		<h2 class="section-title">Contracts</h2>
		<p class="section-sub">
			Most recent <code>contract</code> jobs per repository and their <code>coding.contracts/1</code>
			reports (modes check, dead_surface, flow, graphql). Contract jobs are submitted to POST /api/jobs from
			<a href={actionsHref}>Actions → Contracts</a>.
		</p>
	</div>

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
						{@const jobs = row.contracts.data}
						{#if jobs.length === 0}
							<Callout kind="info" title="No contract job results yet">
								No contract job has been run for this repository. Submit one of the contract modes (check,
								dead_surface, flow, graphql) from <a href={actionsHref}>Actions → Contracts</a>; results
								appear here once the job has finished.
							</Callout>
						{:else}
							{#each jobs as job (job.id)}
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
											The job finished with status {job.status}, but no coding.contracts/1 report was found in
											the job result or its check output. This is not a pass; open the
											<a href={`/jobs/${encodeURIComponent(job.id)}`}>job page</a> to inspect the raw result.
										</Callout>
									{/if}
								</section>
							{/each}
						{/if}
					{:else}
						<p class="empty">No contract job data was returned.</p>
					{/if}
				</div>
			</Card>
		{/each}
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
