<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { fileLine, list, statusTone, type RepoInsights } from '$lib/insights/model';

	let { rows, actionsHref }: { rows: RepoInsights[]; actionsHref: string } = $props();

	const MAX_ROWS = 100;
</script>

<div class="stack insights-section" data-testid="insights-validation">
	<div class="section-head">
		<h2 class="section-title">Validation</h2>
		<p class="section-sub">
			Per-repository consistency checks, import/call references and graph statistics from POST
			/api/validation/consistency, /references and /stats. Rules live in the Analyses section;
			<a href={actionsHref}>Open Actions</a> for validation actions.
		</p>
	</div>

	{#if rows.length === 0}
		<Card>
			<p class="empty" data-testid="insights-validation-empty">
				No repositories are attached to this project yet. Add a repository on the Repositories tab to validate
				code.
			</p>
		</Card>
	{:else}
		{#each rows as row (row.workspace_id || row.repo)}
			<Card title={row.repo} sub={`workspace ${row.workspace_id}`}>
				<div class="stack">
					<section class="block" data-testid="validation-consistency">
						<h3>Consistency checks</h3>
						{#if row.validation.consistency.error}
							<Callout kind="err" title="Consistency checks unavailable">
								<span class="mono">{row.repo}</span>: {row.validation.consistency.error}
							</Callout>
						{:else if row.validation.consistency.data}
							{const consistency = $derived(row.validation.consistency.data)}
							{const checks = $derived(list(consistency.checks))}
							{#if (consistency.not_computed ?? 0) > 0}
								<Callout kind="gap" title="Some checks were not computed">
									{consistency.not_computed} check(s) were not computed and are not passes.
								</Callout>
							{/if}
							{#if consistency.truncated}
								<Callout kind="gap" title="Consistency report truncated">
									A cap trimmed the checked files or issues; coverage is partial and not a clean pass.
								</Callout>
							{/if}
							<div class="chips">
								<Chip
									text={`passed · ${(consistency.passed ?? 0).toLocaleString('en-GB')}`}
									variant={(consistency.passed ?? 0) > 0 ? 'ok' : 'muted'}
								/>
								<Chip
									text={`failed · ${(consistency.failed ?? 0).toLocaleString('en-GB')}`}
									variant={(consistency.failed ?? 0) > 0 ? 'err' : 'muted'}
								/>
								<Chip
									text={`not computed · ${(consistency.not_computed ?? 0).toLocaleString('en-GB')}`}
									variant={(consistency.not_computed ?? 0) > 0 ? 'warn' : 'muted'}
								/>
								<span class="chip muted">
									files checked · {(consistency.files_checked ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">
									files unsupported · {(consistency.files_unsupported ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">symbols · {(consistency.symbols ?? 0).toLocaleString('en-GB')}</span>
							</div>
							{#if checks.length === 0}
								<p class="empty">No consistency check results were returned.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Check</th>
												<th>Status</th>
												<th class="r">Issues</th>
												<th>Reason</th>
												<th>Truncated</th>
											</tr>
										</thead>
										<tbody>
											{#each checks.slice(0, MAX_ROWS) as check, index (`${check.id ?? index}`)}
												<tr>
													<td class="mono">{check.id || `#${index}`}</td>
													<td>
														<Chip text={check.status || 'unknown'} variant={statusTone(check.status)} />
													</td>
													<td class="r">{(check.issues_total ?? 0).toLocaleString('en-GB')}</td>
													<td>
														{#if check.reason}
															{check.reason}
														{:else}
															<span class="muted">—</span>
														{/if}
													</td>
													<td>
														{#if check.truncated}
															<Chip text="truncated" variant="warn" />
														{:else}
															<span class="muted">no</span>
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{const issueRows = $derived(checks.flatMap((check) => list(check.issues)))}
								{#if issueRows.length > 0}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>Issue check</th>
													<th>Source</th>
													<th>Message</th>
												</tr>
											</thead>
											<tbody>
												{#each issueRows.slice(0, MAX_ROWS) as issue, index (`${issue.check}:${issue.file}:${issue.line}:${index}`)}
													<tr>
														<td class="mono">{issue.check || '—'}</td>
														<td class="mono">{fileLine(issue.file, issue.line)}</td>
														<td>{issue.message || '—'}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
									{#if issueRows.length > MAX_ROWS}
										<p class="note">Showing {MAX_ROWS} of {issueRows.length} issues.</p>
									{/if}
								{/if}
							{/if}
						{:else}
							<p class="empty">No consistency report was returned.</p>
						{/if}
					</section>

					<section class="block" data-testid="validation-references">
						<h3>References</h3>
						{#if row.validation.references.error}
							<Callout kind="err" title="Reference checks unavailable">
								<span class="mono">{row.repo}</span>: {row.validation.references.error}
							</Callout>
						{:else if row.validation.references.data}
							{const refs = $derived(row.validation.references.data)}
							{const unresolvedCalls = $derived(list(refs.unresolved_calls))}
							{const unresolvedImports = $derived(
								list(refs.imports).filter((entry) => entry.local === true && !entry.resolved),
							)}
							{#if refs.truncated}
								<Callout kind="gap" title="Reference report truncated">
									The reference check hit a server cap; unresolved counts may be partial.
								</Callout>
							{/if}
							<div class="chips">
								<span class="chip muted">
									files checked · {(refs.files_checked ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">
									files skipped · {(refs.files_skipped ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">symbols · {(refs.symbols ?? 0).toLocaleString('en-GB')}</span>
								<span class={(refs.imports_unresolved ?? 0) > 0 ? 'chip warn' : 'chip muted'}>
									imports · {(refs.imports_total ?? 0).toLocaleString('en-GB')} ({refs.imports_resolved ?? 0}
									resolved, {refs.imports_unresolved ?? 0} unresolved, {refs.imports_external ?? 0} external)
								</span>
								<span class="chip {(refs.unresolved_calls_total ?? 0) > 0 ? 'warn' : 'muted'}">
									calls · {(refs.calls_total ?? 0).toLocaleString('en-GB')}
									({(refs.unresolved_calls_total ?? 0).toLocaleString('en-GB')} unresolved)
								</span>
							</div>
							{#if unresolvedImports.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Unresolved import</th>
												<th>Source</th>
											</tr>
										</thead>
										<tbody>
											{#each unresolvedImports.slice(0, MAX_ROWS) as entry, index (`${entry.file}:${entry.import}:${index}`)}
												<tr>
													<td class="mono">{entry.import || '—'}</td>
													<td class="mono">{entry.file || '—'}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if unresolvedImports.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {unresolvedImports.length} unresolved imports.</p>
								{/if}
							{/if}
							{#if unresolvedCalls.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Unresolved call</th>
												<th>Source</th>
											</tr>
										</thead>
										<tbody>
											{#each unresolvedCalls.slice(0, MAX_ROWS) as call, index (`${call.file}:${call.line}:${call.name}:${index}`)}
												<tr>
													<td class="mono">{call.name || '—'}</td>
													<td class="mono">{fileLine(call.file, call.line)}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if unresolvedCalls.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {unresolvedCalls.length} unresolved calls.</p>
								{/if}
							{/if}
							{#if unresolvedImports.length === 0 && (refs.imports_unresolved ?? 0) === 0 && (refs.unresolved_calls_total ?? 0) === 0 && !refs.truncated}
								<p class="empty">No unresolved imports or calls were reported.</p>
							{/if}
						{:else}
							<p class="empty">No reference report was returned.</p>
						{/if}
					</section>

					<section class="block" data-testid="validation-stats">
						<h3>Graph statistics</h3>
						{#if row.validation.stats.error}
							<Callout kind="err" title="Graph statistics unavailable">
								<span class="mono">{row.repo}</span>: {row.validation.stats.error}
							</Callout>
						{:else if row.validation.stats.data}
							{const graphStats = $derived(row.validation.stats.data)}
							{const topIn = $derived(list(graphStats.top_fan_in))}
							{const topOut = $derived(list(graphStats.top_fan_out))}
							{const pagerank = $derived(list(graphStats.pagerank))}
							{#if graphStats.truncated || graphStats.graph_truncated || graphStats.degree_truncated || graphStats.pagerank_truncated}
								<Callout kind="gap" title="Graph statistics truncated">
									A server cap trimmed the graph, degree ranking or PageRank; the numbers are partial.
								</Callout>
							{/if}
							{#if graphStats.pagerank_approximate}
								<Callout kind="info" title="PageRank is approximate">
									The service marked this PageRank as approximate
									{#if graphStats.pagerank_converged === false}(did not converge){/if}.
								</Callout>
							{/if}
							<div class="chips">
								<span class="chip accent">
									nodes · {(graphStats.nodes ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip work">
									edges · {(graphStats.edges ?? 0).toLocaleString('en-GB')}
								</span>
								{#each graphStats.notes ?? [] as note, index (`${index}:${note}`)}
									<span class="chip muted">{note}</span>
								{/each}
							</div>
							{#if topIn.length > 0 || topOut.length > 0}
								<div class="grid g2">
									{#if topIn.length > 0}
										<div class="tbl-wrap">
											<table class="tbl dense">
												<thead>
													<tr>
														<th>Top fan-in</th>
														<th>Kind</th>
														<th class="r">In</th>
														<th class="r">Out</th>
													</tr>
												</thead>
												<tbody>
													{#each topIn.slice(0, 20) as rank, index (`${rank.id ?? rank.name}:${index}`)}
														<tr>
															<td class="mono">{rank.name || rank.id || '—'}</td>
															<td><Chip text={rank.kind || 'unknown'} variant="muted" /></td>
															<td class="r">{(rank.fan_in ?? 0).toLocaleString('en-GB')}</td>
															<td class="r">{(rank.fan_out ?? 0).toLocaleString('en-GB')}</td>
														</tr>
													{/each}
												</tbody>
											</table>
										</div>
									{/if}
									{#if topOut.length > 0}
										<div class="tbl-wrap">
											<table class="tbl dense">
												<thead>
													<tr>
														<th>Top fan-out</th>
														<th>Kind</th>
														<th class="r">In</th>
														<th class="r">Out</th>
													</tr>
												</thead>
												<tbody>
													{#each topOut.slice(0, 20) as rank, index (`${rank.id ?? rank.name}:${index}`)}
														<tr>
															<td class="mono">{rank.name || rank.id || '—'}</td>
															<td><Chip text={rank.kind || 'unknown'} variant="muted" /></td>
															<td class="r">{(rank.fan_in ?? 0).toLocaleString('en-GB')}</td>
															<td class="r">{(rank.fan_out ?? 0).toLocaleString('en-GB')}</td>
														</tr>
													{/each}
												</tbody>
											</table>
										</div>
									{/if}
								</div>
							{/if}
							{#if pagerank.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>PageRank node</th>
												<th>Kind</th>
												<th class="r">Score</th>
											</tr>
										</thead>
										<tbody>
											{#each pagerank.slice(0, 20) as entry, index (`${entry.id ?? entry.name}:${index}`)}
												<tr>
													<td class="mono">{entry.name || entry.id || '—'}</td>
													<td><Chip text={entry.kind || 'unknown'} variant="muted" /></td>
													<td class="r">
														{((entry.score_micros ?? 0) / 1_000_000).toFixed(4)}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{/if}
						{:else}
							<p class="empty">No graph statistics report was returned.</p>
						{/if}
					</section>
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
	.block {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.block h3 {
		margin: 0;
		font: 600 12px/1.3 var(--cond);
		letter-spacing: 0.06em;
		text-transform: uppercase;
		color: var(--muted);
	}
</style>
