<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { formatTime } from '$lib/helpers';
	import { list, statusTone, type RepoInsights } from '$lib/insights/model';

	let { rows, actionsHref }: { rows: RepoInsights[]; actionsHref: string } = $props();

	const MAX_ROWS = 50;
</script>

<div class="stack insights-section" data-testid="insights-annotations">
	<div class="section-head">
		<h2 class="section-title">Annotations</h2>
		<p class="section-sub">
			Append-only annotations attached to each repository's workspace revisions or jobs (POST
			/api/annotations/list). Evidence bundles and annotation creation are available through
			<a href={actionsHref}>Actions → Annotations</a>.
		</p>
	</div>

	{#if rows.length === 0}
		<Card>
			<p class="empty" data-testid="insights-annotations-empty">
				No repositories are attached to this project yet. Add a repository on the Repositories tab to see its
				annotations.
			</p>
		</Card>
	{:else}
		{#each rows as row (row.workspace_id || row.repo)}
			<Card title={row.repo} sub={`workspace ${row.workspace_id}`}>
				<div class="stack">
					<div class="row annotation-tools">
						<a class="btn sm" href={actionsHref}>Manage annotations in Actions</a>
					</div>

					{#if row.annotations.error}
						<Callout kind="err" title="Annotations unavailable">
							<span class="mono">{row.repo}</span>: {row.annotations.error}
						</Callout>
					{:else if row.annotations.data}
						{const annotations = $derived(list(row.annotations.data.annotations))}
						{#if annotations.length === 0}
							<Callout kind="info" title="No annotations recorded yet">
								No active annotations are attached to this repository. Add a note, review, proposal or
								evidence pointer from <a href={actionsHref}>Actions → Annotations</a>.
							</Callout>
						{:else}
							<div class="tbl-wrap">
								<table class="tbl dense">
									<thead>
										<tr>
											<th>Kind</th>
											<th>Title / body</th>
											<th>Status</th>
											<th>Author</th>
											<th>Target</th>
											<th>Created</th>
										</tr>
									</thead>
									<tbody>
										{#each annotations.slice(0, MAX_ROWS) as annotation, index (`${annotation.id ?? index}`)}
											<tr>
												<td><Chip text={annotation.kind || 'note'} variant="accent" /></td>
												<td>
													<span class="cell-title">{annotation.title || '—'}</span>
													{#if annotation.body}
														<span class="cell-sub">{annotation.body}</span>
													{/if}
													{#if annotation.supersedes}
														<span class="cell-sub">supersedes {annotation.supersedes}</span>
													{/if}
													{#if annotation.superseded_by}
														<span class="cell-sub">superseded by {annotation.superseded_by}</span>
													{/if}
												</td>
												<td>
													<Chip
														text={annotation.status || 'unknown'}
														variant={statusTone(annotation.status)}
													/>
												</td>
												<td>
													{(annotation.author || '—') + (annotation.source ? ` · ${annotation.source}` : '')}
												</td>
												<td class="mono">
													{#if annotation.target_kind === 'job' && annotation.job_id}
														<a href={`/jobs/${encodeURIComponent(annotation.job_id)}`}>
															job {annotation.job_id}
														</a>
													{:else if annotation.target_kind === 'workspace_revision'}
														workspace revision {annotation.revision ?? 'current'}
													{:else}
														{annotation.target_kind || '—'}
													{/if}
												</td>
												<td>{formatTime(annotation.created_at)}</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
							{#if annotations.length > MAX_ROWS}
								<p class="note">Showing {MAX_ROWS} of {annotations.length} annotations.</p>
							{/if}
						{/if}
					{:else}
						<p class="empty">No annotations data was returned.</p>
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
	.annotation-tools {
		align-items: center;
	}
	.cell-sub {
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}
</style>
