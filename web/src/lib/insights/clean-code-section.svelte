<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { statusTone, severityTone } from '$lib/insights/model';
	import { artifactDownloadHref } from '$lib/jobs/history-artifacts';
	import {
		aspectMetricRows,
		cleanCodeStatusTone,
		type CleanCodeAspect,
		type CleanCodeArtifactPointer,
		type CleanCodeRow,
		type CleanCodeScanInfo,
	} from '$lib/insights/clean-code';

	let {
		rows,
		actionsHref,
		scan = null,
	}: { rows: CleanCodeRow[]; actionsHref: string; scan?: CleanCodeScanInfo | null } = $props();

	const MAX_FINDINGS = 50;

	function gateVerdict(aspect: CleanCodeAspect): string {
		return aspect.gate?.verdict ?? 'none';
	}

	function artifactSummary(artifact: CleanCodeArtifactPointer): string {
		const parts: string[] = [];
		if (artifact.kind) parts.push(artifact.kind);
		if (artifact.format) parts.push(artifact.format);
		if (artifact.clusters !== null) parts.push(`${artifact.clusters} clusters`);
		if (artifact.locations !== null) parts.push(`${artifact.locations} locations`);
		if (artifact.findings !== null) parts.push(`${artifact.findings} findings`);
		if (artifact.sha256) parts.push(`sha256 ${artifact.sha256.slice(0, 12)}`);
		if (artifact.source) parts.push(`source ${artifact.source}`);
		parts.push(artifact.complete ? 'complete' : 'incomplete');
		return parts.join(' · ') || 'artifact pointer';
	}
</script>

<div class="stack insights-section" data-testid="insights-clean-code">
	<div class="section-head">
		<h2 class="section-title">Clean code</h2>
		<p class="section-sub">
			Consolidated <code>coding.clean_code/1</code> summary over the five clean-code aspects (duplication,
			design, documentation, data_architecture, tests), carried by the latest analyze job result whose
			<code>clean_code</code> summary is present. An aspect absent from the run is shown as not run and an
			incomplete aspect is shown as degraded, never clean.
			<a href={actionsHref}>Open Actions → Analysis</a> to run an analyze job.
		</p>
	</div>

	{#if scan?.truncated}
		<Callout kind="gap" title="Analyze job scan truncated">
			<div data-testid="insights-clean-code-truncation">
				The tenant's job list is ordered oldest-first and the analyze scan stopped after {scan.scanned} jobs ({scan.pages}
				pages, cap {scan.max_pages} pages) without reaching the newest page. The summaries below are the latest
				among the loaded slice and may not reflect newer analyze runs.
			</div>
		</Callout>
	{/if}

	{#if rows.length === 0}
		<Card>
			<p class="empty" data-testid="insights-clean-code-empty">
				No repositories are attached to this project yet. Add a repository on the Repositories tab to run
				clean-code analysis.
			</p>
		</Card>
	{:else}
		{#each rows as row (row.workspace_id || row.repo)}
			<Card
				title={row.repo}
				sub={`workspace ${row.workspace_id}${row.job ? ` · analyze job ${row.job.id}` : ''}`}
			>
				<div class="stack">
					{#if row.error}
						<Callout kind="err" title="Clean-code summary unavailable">
							<span class="mono">{row.repo}</span>: {row.error}
						</Callout>
					{:else if !row.summary}
						{#if row.job}
							<Callout kind="gap" title="Analyze job has no clean-code summary">
								No loaded analyze job carries a <code>coding.clean_code/1</code> summary; the newest analyze
								job <a href={`/jobs/${encodeURIComponent(row.job.id)}`} class="mono">{row.job.id}</a>
								is <strong>{row.job.status}</strong>. This is not a clean result; open the job page or submit
								a clean-code run from <a href={actionsHref}>Actions → Analysis</a>.
							</Callout>
						{:else}
							<Callout kind="info" title="No analyze job results yet">
								No analyze job has been run for this repository, so none of the five clean-code aspects has
								been evaluated. Missing aspects are not clean; submit an analyze job from
								<a href={actionsHref}>Actions → Analysis</a>.
							</Callout>
						{/if}
					{:else}
						{const summary = $derived(row.summary)}
						<div class="chips">
							{#if row.job}
								<a class="btn sm" href={`/jobs/${encodeURIComponent(row.job.id)}`}>Open job {row.job.id}</a>
								<Chip text={row.job.status} variant={statusTone(row.job.status)} />
							{/if}
							<Chip
								text={summary.complete ? 'summary complete' : 'summary incomplete'}
								variant={summary.complete ? 'ok' : 'warn'}
							/>
							<span class="chip muted">
								aspects present · {summary.aspects_present.length}/{summary.aspects.length}
							</span>
						</div>

						<div class="aspects" data-testid="clean-code-aspects">
							{#each summary.aspects as aspect (aspect.aspect)}
								{const metrics = $derived(aspectMetricRows(aspect))}
								<section
									class="aspect aspect-{aspect.status}"
									data-testid={`clean-code-aspect-${aspect.aspect}`}
									data-status={aspect.status}
								>
									<header class="aspect-head">
										<h4>{aspect.label}</h4>
										<Chip text={aspect.status} variant={cleanCodeStatusTone(aspect.status)} />
										{#if aspect.status === 'degraded'}
											<span class="degraded-marker" data-testid="clean-code-degraded">degraded</span>
										{/if}
										{#if aspect.artifacts.length > 0}
											<Chip text="artifact" variant="warn" />
										{/if}
									</header>

									{#if aspect.status === 'not_run'}
										<p class="muted note" data-testid="clean-code-not-run">
											Not run — this aspect was absent from the analyze job's families and is not clean.
										</p>
									{:else}
										{#if aspect.status === 'degraded'}
											<p class="degraded-line">
												Degraded — this aspect did not complete and must not be read as clean.
												{#if aspect.reason}<span class="muted">{aspect.reason}</span>{/if}
											</p>
										{/if}

										{#if aspect.artifacts.length > 0}
											<div class="artifact-line" data-testid="clean-code-artifact">
												{#each aspect.artifacts as artifact, index (`${artifact.kind}:${artifact.source ?? ''}:${index}`)}
													<a href={artifactDownloadHref(row.job?.id ?? '', artifact)}>Job artifact</a>
													· {artifactSummary(artifact)}
												{/each}
											</div>
										{/if}

										<div class="chips" data-testid="clean-code-counts">
											<Chip
												text={`error · ${aspect.counts.error.toLocaleString('en-GB')}`}
												variant={aspect.counts.error > 0 ? 'err' : 'muted'}
											/>
											<Chip
												text={`warning · ${aspect.counts.warning.toLocaleString('en-GB')}`}
												variant={aspect.counts.warning > 0 ? 'warn' : 'muted'}
											/>
											<Chip
												text={`low · ${aspect.counts.low.toLocaleString('en-GB')}`}
												variant={aspect.counts.low > 0 ? 'work' : 'muted'}
											/>
											<Chip text={`info · ${aspect.counts.info.toLocaleString('en-GB')}`} variant="muted" />
											<span class="chip muted">
												findings · {aspect.findings_total.toLocaleString('en-GB')}
												{#if aspect.findings_truncated}(truncated){/if}
											</span>
											<span class="chip accent">gate · {gateVerdict(aspect)}</span>
										</div>

										<div class="chips" data-testid="clean-code-metrics">
											{#if metrics.length === 0}
												<span class="muted">No headline metrics were reported.</span>
											{:else}
												{#each metrics as metric (metric.key)}
													<span class="chip muted">{metric.label} · {metric.value}</span>
												{/each}
											{/if}
										</div>

										{#if aspect.gate}
											<div class="gate" data-testid="clean-code-gate">
												<span class="mono">gate {aspect.gate.verdict}</span>
												{#if aspect.gate.enforced}
													<Chip text="enforced" variant="err" />
												{:else}
													<Chip text="advisory" variant="muted" />
												{/if}
												{#if aspect.gate.reason}
													<span class="muted">{aspect.gate.reason}</span>
												{/if}
												{#each aspect.gate.metrics as metric, index (`${metric.id}:${index}`)}
													<span class="chip muted">
														{metric.id} · {metric.verdict}
														{#if metric.value_bp !== null && metric.threshold_bp !== null}
															({metric.value_bp}/{metric.threshold_bp} bp)
														{/if}
													</span>
												{/each}
											</div>
										{/if}

										{#if aspect.checks.length > 0}
											<div class="checks" data-testid="clean-code-checks">
												{#each aspect.checks as check (`${check.name}:${check.status}`)}
													<span class="check-row">
														<span class="mono">{check.name}</span>
														<Chip text={check.status} variant={statusTone(check.status)} />
														{#if check.reason}<span class="muted">{check.reason}</span>{/if}
													</span>
												{/each}
											</div>
										{:else}
											<p class="muted note">No per-check status was reported for this aspect.</p>
										{/if}

										{#if aspect.findings.length > 0}
											<div class="tbl-wrap" data-testid="clean-code-findings">
												<table class="tbl dense">
													<thead>
														<tr>
															<th>Finding</th>
															<th>Severity</th>
															<th>Location</th>
															<th>Message</th>
															<th>Hint</th>
														</tr>
													</thead>
													<tbody>
														{#each aspect.findings.slice(0, MAX_FINDINGS) as finding, index (`${finding.rule}:${finding.file_line}:${index}`)}
															<tr>
																<td class="mono">{finding.rule}</td>
																<td>
																	<Chip text={finding.severity} variant={severityTone(finding.severity)} />
																</td>
																<td class="mono">{finding.file_line}</td>
																<td>
																	{finding.message || '—'}
																	{#if finding.heuristic}
																		<Chip text="heuristic" variant="muted" />
																	{/if}
																</td>
																<td>{finding.hint ?? '—'}</td>
															</tr>
														{/each}
													</tbody>
												</table>
											</div>
											{#if aspect.findings.length > MAX_FINDINGS}
												<p class="note">
													Showing {MAX_FINDINGS} of {aspect.findings.length} inline findings.
												</p>
											{/if}
										{:else}
											<p class="muted note">No findings were listed for this aspect.</p>
										{/if}
									{/if}
								</section>
							{/each}
						</div>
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
	.aspects {
		display: grid;
		gap: 12px;
		min-width: 0;
	}
	.aspect {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px;
		display: grid;
		gap: 8px;
		min-width: 0;
		background: var(--panel);
	}
	.aspect-degraded {
		border-color: var(--warn, #b58900);
	}
	.aspect-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px;
	}
	.aspect-head h4 {
		margin: 0;
		font: 600 13px/1.3 var(--cond);
		letter-spacing: 0.02em;
	}
	.degraded-marker {
		font: 600 11px/1 var(--cond);
		letter-spacing: 0.06em;
		text-transform: uppercase;
		color: var(--warn, #b58900);
	}
	.degraded-line {
		margin: 0;
		font-size: 12.5px;
		color: var(--warn, #b58900);
	}
	.artifact-line {
		margin: 0;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	.gate,
	.checks {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 10px;
		font-size: 12.5px;
		min-width: 0;
	}
	.check-row {
		display: inline-flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px;
	}
	.note {
		margin: 0;
		font-size: 12.5px;
	}
</style>
