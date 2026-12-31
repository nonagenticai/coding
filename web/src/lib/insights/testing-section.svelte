<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { formatDurationMs, formatTime } from '$lib/helpers';
	import { formatPercent, list, statusTone, type RepoInsights } from '$lib/insights/model';

	let { rows, actionsHref }: { rows: RepoInsights[]; actionsHref: string } = $props();

	const MAX_ROWS = 50;
</script>

<div class="stack insights-section" data-testid="insights-testing">
	<div class="section-head">
		<h2 class="section-title">Testing &amp; quality</h2>
		<p class="section-sub">
			Per-repository static test discovery, recorded run metrics and history, flaky candidates and persisted
			quality scores from POST /api/testing/* and POST /api/quality/*. Missing history or an insufficient-data
			quality grade is shown as unknown, never as passing.
			<a href={actionsHref}>Open Actions</a> to run tests or a quality check.
		</p>
	</div>

	{#if rows.length === 0}
		<Card>
			<p class="empty" data-testid="insights-testing-empty">
				No repositories are attached to this project yet. Add a repository on the Repositories tab to discover
				tests and quality history.
			</p>
		</Card>
	{:else}
		{#each rows as row (row.workspace_id || row.repo)}
			<Card title={row.repo} sub={`workspace ${row.workspace_id}`}>
				<div class="stack">
					<section class="block" data-testid="testing-discover">
						<h3>Test discovery</h3>
						{#if row.testing.discover.error}
							<Callout kind="err" title="Test discovery unavailable">
								<span class="mono">{row.repo}</span>: {row.testing.discover.error}
							</Callout>
						{:else if row.testing.discover.data}
							{const discovery = $derived(row.testing.discover.data)}
							{const profiles = $derived(list(discovery.profiles))}
							{const testTypes = $derived(list(discovery.test_types))}
							{#if !discovery.primary_detected}
								<Callout kind="gap" title="No primary test toolchain detected">
									Static discovery found primary profile
									<strong>{discovery.primary_profile || 'unknown'}</strong>
									{#if profiles.length > 0}
										(candidates: {profiles.map((profile) => profile.profile ?? 'unknown').join(', ')})
									{/if}
									but its markers are absent. No test run is shown as passing for this repository.
								</Callout>
							{/if}
							{#if discovery.truncated}
								<Callout kind="gap" title="Test discovery truncated">
									A cap trimmed discovered files; the list is partial.
								</Callout>
							{/if}
							<div class="chips">
								<Chip
									text={`primary · ${discovery.primary_profile || 'unknown'}`}
									variant={discovery.primary_detected ? 'ok' : 'warn'}
								/>
								<span class="chip muted">
									test files · {(
										discovery.test_files_total ?? list(discovery.test_files).length
									).toLocaleString('en-GB')}
								</span>
								{#each list(discovery.languages) as language, index (`${index}:${language.language}`)}
									<span class="chip muted">
										{language.language ?? 'unknown'} · {(language.files ?? 0).toLocaleString('en-GB')} files
									</span>
								{/each}
							</div>
							{#if testTypes.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Test type</th>
												<th>Detected</th>
												<th class="r">Count</th>
												<th>Evidence</th>
											</tr>
										</thead>
										<tbody>
											{#each testTypes as type, index (`${type.kind ?? index}`)}
												<tr>
													<td class="mono">{type.kind || '—'}</td>
													<td>
														<Chip
															text={type.detected ? 'detected' : 'not detected'}
															variant={type.detected ? 'ok' : 'muted'}
														/>
													</td>
													<td class="r">{(type.count ?? 0).toLocaleString('en-GB')}</td>
													<td class="mono muted">
														{list(type.evidence).slice(0, 4).join(', ') || '—'}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{/if}
						{:else}
							<p class="empty">No test discovery result was returned.</p>
						{/if}
					</section>

					<section class="block" data-testid="testing-metrics">
						<h3>Test runs and metrics</h3>
						{#if row.testing.metrics.error}
							<Callout kind="err" title="Test metrics unavailable">
								<span class="mono">{row.repo}</span>: {row.testing.metrics.error}
							</Callout>
						{:else if row.testing.metrics.data}
							{const metrics = $derived(row.testing.metrics.data)}
							{const runsCount = $derived(metrics.runs ?? 0)}
							{#if runsCount === 0}
								<Callout kind="info" title="No recorded test runs">
									No test runs have been recorded for this repository yet. Run tests from
									<a href={actionsHref}>Actions → Testing</a> and record the result; no pass rate is shown until
									a run exists.
								</Callout>
							{:else}
								<div class="chips">
									<span class="chip accent">runs · {runsCount.toLocaleString('en-GB')}</span>
									<Chip
										text={`passed · ${(metrics.passed_runs ?? 0).toLocaleString('en-GB')}`}
										variant={(metrics.passed_runs ?? 0) > 0 ? 'ok' : 'muted'}
									/>
									<Chip
										text={`failed · ${(metrics.failed_runs ?? 0).toLocaleString('en-GB')}`}
										variant={(metrics.failed_runs ?? 0) > 0 ? 'err' : 'muted'}
									/>
									<span class="chip muted">
										cancelled · {(metrics.cancelled_runs ?? 0).toLocaleString('en-GB')}
									</span>
									<span class="chip muted">pass rate · {formatPercent(metrics.pass_rate)}</span>
									<span class="chip muted">
										cases · {(metrics.total_cases ?? 0).toLocaleString('en-GB')}
										({(metrics.passed_cases ?? 0).toLocaleString('en-GB')} passed,
										{(metrics.failed_cases ?? 0).toLocaleString('en-GB')} failed,
										{(metrics.skipped_cases ?? 0).toLocaleString('en-GB')} skipped)
									</span>
									<span class="chip muted">
										case pass rate · {formatPercent(metrics.case_pass_rate)}
									</span>
									<span class="chip muted">
										avg duration · {formatDurationMs(metrics.avg_duration_ms)}
									</span>
									<span class="chip muted">
										latest coverage · {formatPercent(metrics.latest_coverage_percent)}
									</span>
									<span class="chip muted">
										avg coverage · {formatPercent(metrics.avg_coverage_percent)}
									</span>
								</div>
							{/if}
						{:else}
							<p class="empty">No test metrics were returned.</p>
						{/if}

						{#if row.testing.runs.error}
							<Callout kind="err" title="Test run history unavailable">
								<span class="mono">{row.repo}</span>: {row.testing.runs.error}
							</Callout>
						{:else if row.testing.runs.data}
							{const runs = $derived(list(row.testing.runs.data.runs))}
							{#if runs.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Status</th>
												<th>Label / source</th>
												<th class="r">Total</th>
												<th class="r">Passed</th>
												<th class="r">Failed</th>
												<th class="r">Skipped</th>
												<th class="r">Duration</th>
												<th class="r">Coverage</th>
												<th>Created</th>
											</tr>
										</thead>
										<tbody>
											{#each runs.slice(0, MAX_ROWS) as run, index (`${run.id ?? index}`)}
												<tr>
													<td>
														<Chip text={run.status || 'unknown'} variant={statusTone(run.status)} />
													</td>
													<td>
														{run.label || run.source || '—'}
														{#if run.partial}
															<span class="cell-sub">partial run</span>
														{/if}
														{#if run.job_id}
															<span class="cell-sub">
																<a href={`/jobs/${encodeURIComponent(run.job_id)}`}>job {run.job_id}</a>
															</span>
														{/if}
													</td>
													<td class="r">{(run.total ?? 0).toLocaleString('en-GB')}</td>
													<td class="r">{(run.passed ?? 0).toLocaleString('en-GB')}</td>
													<td class="r {(run.failed ?? 0) > 0 ? 's-err' : ''}">
														{(run.failed ?? 0).toLocaleString('en-GB')}
													</td>
													<td class="r">{(run.skipped ?? 0).toLocaleString('en-GB')}</td>
													<td class="r">{formatDurationMs(run.duration_ms)}</td>
													<td class="r">{formatPercent(run.coverage_percent)}</td>
													<td>{formatTime(run.created_at)}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{/if}
						{/if}
					</section>

					<section class="block" data-testid="testing-flaky">
						<h3>Flaky tests</h3>
						{#if row.testing.flaky.error}
							<Callout kind="err" title="Flaky-test analysis unavailable">
								<span class="mono">{row.repo}</span>: {row.testing.flaky.error}
							</Callout>
						{:else if row.testing.flaky.data}
							{const flaky = $derived(row.testing.flaky.data)}
							{const flakyTests = $derived(list(flaky.tests))}
							<div class="chips">
								<span class="chip muted">
									runs considered · {(flaky.runs_considered ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">
									cases considered · {(flaky.considered_cases ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">min runs · {(flaky.min_runs ?? 0).toLocaleString('en-GB')}</span>
								{#if flaky.truncated}
									<Chip text="truncated" variant="warn" />
								{/if}
							</div>
							{#if (flaky.runs_considered ?? 0) === 0}
								<p class="empty">No recorded runs are available to analyse for flakiness.</p>
							{:else if flakyTests.length === 0}
								<p class="empty">No flaky test candidates were reported for the recorded runs.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Test</th>
												<th class="r">Runs</th>
												<th class="r">Passed</th>
												<th class="r">Failed</th>
												<th class="r">Failure rate</th>
												<th class="r">Flips</th>
											</tr>
										</thead>
										<tbody>
											{#each flakyTests.slice(0, MAX_ROWS) as test, index (`${test.name}:${index}`)}
												<tr>
													<td class="mono">{test.name || '—'}</td>
													<td class="r">{(test.runs ?? 0).toLocaleString('en-GB')}</td>
													<td class="r">{(test.passed ?? 0).toLocaleString('en-GB')}</td>
													<td class="r">{(test.failed ?? 0).toLocaleString('en-GB')}</td>
													<td class="r">{formatPercent(test.failure_rate_percent)}</td>
													<td class="r">{(test.flips ?? 0).toLocaleString('en-GB')}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{/if}
						{:else}
							<p class="empty">No flaky-test analysis was returned.</p>
						{/if}
					</section>

					<section class="block" data-testid="testing-quality">
						<h3>Quality history</h3>
						{#if row.testing.quality.error}
							<Callout kind="err" title="Quality history unavailable">
								<span class="mono">{row.repo}</span>: {row.testing.quality.error}
							</Callout>
						{:else if row.testing.quality.data}
							{const quality = $derived(row.testing.quality.data)}
							{const scores = $derived(list(quality.scores))}
							{#if scores.length === 0}
								<Callout kind="info" title="No quality checks recorded">
									No persisted quality score exists for this repository yet. Run a quality check from
									<a href={actionsHref}>Actions → Quality</a>; absent data is not a pass.
								</Callout>
							{:else}
								{const latest = $derived(scores[0])}
								{#if latest}
									{const missing = $derived(list(latest.missing_signals))}
									{#if latest.grade === 'insufficient_data' || latest.score == null}
										<Callout kind="gap" title="Quality score has insufficient data">
											No weighted score could be computed (grade {latest.grade || 'insufficient_data'}).
											{#if missing.length > 0}
												Missing signals: {missing.join(', ')}.
											{/if}
											This is not a passing quality grade.
										</Callout>
									{:else if missing.length > 0}
										<Callout kind="gap" title="Quality score covers available signals only">
											Score {latest.score.toFixed(2)} (grade {latest.grade}) excludes missing signals:
											{missing.join(', ')}.
										</Callout>
									{/if}
									<div class="chips">
										<Chip
											text={`latest grade · ${latest.grade || 'unknown'}`}
											variant={latest.grade === 'insufficient_data' || latest.score == null
												? 'warn'
												: statusTone(latest.grade)}
										/>
										<span class="chip muted">
											score · {latest.score == null ? '—' : latest.score.toFixed(2)}
										</span>
										<span class="chip muted">
											available weight · {(latest.available_weight ?? 0).toLocaleString('en-GB')}
										</span>
										<span class="chip muted">recorded · {formatTime(latest.created_at)}</span>
									</div>
									{#if list(latest.signals).length > 0}
										<div class="tbl-wrap">
											<table class="tbl dense">
												<thead>
													<tr>
														<th>Signal</th>
														<th>Available</th>
														<th class="r">Score</th>
														<th class="r">Weight</th>
														<th>Reason</th>
													</tr>
												</thead>
												<tbody>
													{#each list(latest.signals) as signal, index (`${signal.signal ?? index}`)}
														<tr>
															<td class="mono">{signal.signal || '—'}</td>
															<td>
																<Chip
																	text={signal.available ? 'available' : 'missing'}
																	variant={signal.available ? 'ok' : 'warn'}
																/>
															</td>
															<td class="r">
																{signal.score == null ? '—' : signal.score.toFixed(2)}
															</td>
															<td class="r">{(signal.weight ?? 0).toLocaleString('en-GB')}</td>
															<td>
																{#if signal.reason}
																	{signal.reason}
																{:else}
																	<span class="muted">—</span>
																{/if}
															</td>
														</tr>
													{/each}
												</tbody>
											</table>
										</div>
									{/if}
									{#if scores.length > 1}
										<div class="tbl-wrap">
											<table class="tbl dense">
												<thead>
													<tr>
														<th>Recorded</th>
														<th>Grade</th>
														<th class="r">Score</th>
													</tr>
												</thead>
												<tbody>
													{#each scores.slice(1, MAX_ROWS) as record, index (`${record.id ?? index}`)}
														<tr>
															<td>{formatTime(record.created_at)}</td>
															<td>
																<Chip
																	text={record.grade || 'unknown'}
																	variant={record.grade === 'insufficient_data' || record.score == null
																		? 'warn'
																		: statusTone(record.grade)}
																/>
															</td>
															<td class="r">
																{record.score == null ? '—' : record.score.toFixed(2)}
															</td>
														</tr>
													{/each}
												</tbody>
											</table>
										</div>
									{/if}
								{/if}
							{/if}
						{:else}
							<p class="empty">No quality history was returned.</p>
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
	.s-err {
		color: var(--err);
	}
</style>
