<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import {
		dependencyDegradedReasons,
		dependencyReportDegraded,
		fileLine,
		list,
		securityDegradedReasons,
		securityReportDegraded,
		severityTone,
		statusTone,
		type RepoInsights,
	} from '$lib/insights/model';

	let { rows, actionsHref }: { rows: RepoInsights[]; actionsHref: string } = $props();

	const MAX_ROWS = 100;
</script>

<div class="stack insights-section" data-testid="insights-security">
	<div class="section-head">
		<h2 class="section-title">Security</h2>
		<p class="section-sub">
			Per-repository deterministic security reports (POST /api/security/report) and dependency
			inventory/outdated/vulnerable reports (POST /api/dependencies/report). A degraded report is shown as
			degraded, never as clean.
			<a href={actionsHref}>Open Actions → Security</a> to launch a scan job.
		</p>
	</div>

	{#if rows.length === 0}
		<Card>
			<p class="empty" data-testid="insights-security-empty">
				No repositories are attached to this project yet. Add a repository on the Repositories tab to run
				security and dependency reports.
			</p>
		</Card>
	{:else}
		{#each rows as row (row.workspace_id || row.repo)}
			<Card title={row.repo} sub={`workspace ${row.workspace_id}`}>
				<div class="stack">
					<section class="block" data-testid="security-report">
						<h3>Security report</h3>
						{#if row.security.report.error}
							<Callout kind="err" title="Security report unavailable">
								<span class="mono">{row.repo}</span>: {row.security.report.error}
							</Callout>
						{:else if row.security.report.data}
							{const report = $derived(row.security.report.data)}
							{const result = $derived(report.result ?? null)}
							{const degraded = $derived(securityReportDegraded(report))}
							{const reasons = $derived(securityDegradedReasons(report))}
							{const checks = $derived(
								list(report.checks).length > 0 ? list(report.checks) : list(result?.checks),
							)}
							{const findings = $derived(list(result?.findings))}
							{const hotspots = $derived(
								list(report.hotspots).length > 0 ? list(report.hotspots) : list(result?.hotspots),
							)}
							{const recommendations = $derived(
								list(report.recommendations).length > 0
									? list(report.recommendations)
									: list(result?.recommendations),
							)}
							{const status = $derived(report.status ?? result?.status ?? 'unknown')}
							{const coverageComplete = $derived(
								report.coverage_complete ?? result?.coverage_complete ?? false,
							)}
							{const findingsTruncated = $derived(
								result?.findings_truncated === true || result?.truncated === true,
							)}

							{#if degraded}
								<Callout kind="gap" title="Security scan degraded — not a clean result">
									{#if reasons.length > 0}
										<ul class="reason-list">
											{#each reasons as reason, index (`${index}:${reason}`)}
												<li>{reason}</li>
											{/each}
										</ul>
									{:else}
										The scan reported degraded or incomplete coverage.
									{/if}
									<span class="block">
										A degraded or incomplete report is partial coverage and must not be read as clean.
									</span>
								</Callout>
							{/if}
							{#if findingsTruncated}
								<Callout kind="gap" title="Findings truncated">
									The findings list hit a server cap; the counts are partial.
								</Callout>
							{/if}

							<div class="chips">
								<Chip text={`status · ${status}`} variant={statusTone(status)} />
								{#if degraded}
									<Chip text="degraded" variant="warn" />
								{/if}
								<Chip
									text={`coverage · ${coverageComplete ? 'complete' : 'incomplete'}`}
									variant={coverageComplete ? 'muted' : 'warn'}
								/>
								{#if report.security_grade ?? result?.security_grade}
									<span class="chip err">
										security grade · {report.security_grade ?? result?.security_grade}
									</span>
								{/if}
								{#if report.finding_grade ?? result?.finding_grade}
									<span class="chip warn">
										finding grade · {report.finding_grade ?? result?.finding_grade}
									</span>
								{/if}
								<span class="chip work">
									risk score · {(report.overall_risk_score ?? result?.overall_risk_score ?? 0).toLocaleString(
										'en-GB',
									)}
								</span>
							</div>

							<div class="chips">
								<span class="chip muted">
									findings · {(result?.total_findings ?? findings.length).toLocaleString('en-GB')}
								</span>
								<span class="chip {(result?.critical_count ?? 0) > 0 ? 'err' : 'muted'}">
									critical · {(result?.critical_count ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip {(result?.high_count ?? 0) > 0 ? 'err' : 'muted'}">
									high · {(result?.high_count ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip {(result?.medium_count ?? 0) > 0 ? 'warn' : 'muted'}">
									medium · {(result?.medium_count ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">low · {(result?.low_count ?? 0).toLocaleString('en-GB')}</span>
								<span class="chip muted">info · {(result?.info_count ?? 0).toLocaleString('en-GB')}</span>
								<span class="chip muted">
									files scanned · {(result?.files_scanned ?? 0).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">
									files skipped · {(result?.files_skipped ?? 0).toLocaleString('en-GB')}
								</span>
							</div>

							{#if checks.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Check</th>
												<th>Engine</th>
												<th>Status</th>
												<th class="r">Files</th>
												<th class="r">Findings</th>
												<th>Reason</th>
											</tr>
										</thead>
										<tbody>
											{#each checks.slice(0, MAX_ROWS) as check, index (`${check.name ?? index}`)}
												<tr>
													<td class="mono">{check.name || `#${index}`}</td>
													<td class="mono">{check.engine || '—'}</td>
													<td>
														<Chip text={check.status || 'unknown'} variant={statusTone(check.status)} />
													</td>
													<td class="r">{(check.files_examined ?? 0).toLocaleString('en-GB')}</td>
													<td class="r">{(check.findings_count ?? 0).toLocaleString('en-GB')}</td>
													<td>
														{#if check.reason}
															{check.reason}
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

							{#if findings.length === 0}
								<p class="empty">
									{#if degraded}
										No findings were listed, but the degraded scan is not a clean result.
									{:else}
										No findings were listed in this report.
									{/if}
								</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Severity</th>
												<th>Rule</th>
												<th>Source</th>
												<th>Message</th>
											</tr>
										</thead>
										<tbody>
											{#each findings.slice(0, MAX_ROWS) as finding, index (`${finding.rule_id}:${finding.path}:${finding.line}:${index}`)}
												<tr>
													<td>
														<Chip
															text={finding.severity || 'unknown'}
															variant={severityTone(finding.severity)}
														/>
													</td>
													<td class="mono">{finding.name || finding.rule_id || '—'}</td>
													<td class="mono">{fileLine(finding.path, finding.line)}</td>
													<td>
														{finding.message || '—'}
														{#if finding.remediation}
															<span class="cell-sub">fix: {finding.remediation}</span>
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if findings.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {findings.length} findings.</p>
								{/if}
							{/if}

							{#if hotspots.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Hotspot</th>
												<th class="r">Findings</th>
												<th class="r">Weighted score</th>
												<th>Max severity</th>
												<th>Top rules</th>
											</tr>
										</thead>
										<tbody>
											{#each hotspots.slice(0, 50) as hotspot, index (`${hotspot.path}:${index}`)}
												<tr>
													<td class="mono">{hotspot.path || '—'}</td>
													<td class="r">{(hotspot.finding_count ?? 0).toLocaleString('en-GB')}</td>
													<td class="r">{(hotspot.weighted_score ?? 0).toLocaleString('en-GB')}</td>
													<td>
														{#if hotspot.max_severity}
															<Chip
																text={hotspot.max_severity}
																variant={severityTone(hotspot.max_severity)}
															/>
														{:else}
															<span class="muted">—</span>
														{/if}
													</td>
													<td class="mono">{list(hotspot.top_rules).slice(0, 4).join(', ') || '—'}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{/if}

							{#if recommendations.length > 0}
								<ul class="note-list">
									{#each recommendations.slice(0, 50) as recommendation, index (`${recommendation.rule_id ?? recommendation.title}:${index}`)}
										<li>
											<strong>{recommendation.title || recommendation.rule_id || 'Recommendation'}</strong>
											{#if recommendation.severity}
												<Chip
													text={recommendation.severity}
													variant={severityTone(recommendation.severity)}
												/>
											{/if}
											: {recommendation.recommendation || '—'}
											{#if list(recommendation.affected_paths).length > 0}
												<span class="cell-sub">
													affected: {list(recommendation.affected_paths).slice(0, 5).join(', ')}
												</span>
											{/if}
										</li>
									{/each}
								</ul>
							{/if}

							{#if list(report.does_not_prove ?? result?.does_not_prove).length > 0}
								<details class="more">
									<summary>What this report does not prove</summary>
									<ul class="note-list">
										{#each report.does_not_prove ?? result?.does_not_prove ?? [] as entry, index (`${index}:${entry}`)}
											<li>{entry}</li>
										{/each}
									</ul>
								</details>
							{/if}
						{:else}
							<p class="empty">No security report was returned.</p>
						{/if}
					</section>

					<section class="block" data-testid="security-dependencies">
						<h3>Dependencies</h3>
						{#if row.security.dependencies.error}
							<Callout kind="err" title="Dependency report unavailable">
								<span class="mono">{row.repo}</span>: {row.security.dependencies.error}
							</Callout>
						{:else if row.security.dependencies.data}
							{const deps = $derived(row.security.dependencies.data)}
							{const inventory = $derived(deps.inventory ?? null)}
							{const outdated = $derived(deps.outdated ?? null)}
							{const vulnerable = $derived(deps.vulnerable ?? null)}
							{const scanners = $derived(list(deps.scanners))}
							{const degraded = $derived(dependencyReportDegraded(deps))}
							{const reasons = $derived(dependencyDegradedReasons(deps))}
							{const packages = $derived(list(inventory?.packages))}

							{#if degraded}
								<Callout kind="gap" title="Dependency analysis degraded — not a clean result">
									{#if reasons.length > 0}
										<ul class="reason-list">
											{#each reasons as reason, index (`${index}:${reason}`)}
												<li>{reason}</li>
											{/each}
										</ul>
									{:else}
										Part of the dependency report is degraded.
									{/if}
									<span class="block">
										Unavailable lookups produced no verdict; they are not "up to date" or "no
										vulnerabilities".
									</span>
								</Callout>
							{/if}

							<div class="chips">
								<Chip text={`status · ${deps.status ?? 'unknown'}`} variant={statusTone(deps.status)} />
								{#if inventory}
									<Chip
										text={`inventory · ${inventory.status ?? 'unknown'}`}
										variant={statusTone(inventory.status)}
									/>
									<span class="chip muted">
										packages · {(inventory.package_count ?? packages.length).toLocaleString('en-GB')}
									</span>
									{#if inventory.truncated}
										<Chip text="inventory truncated" variant="warn" />
									{/if}
									{#each list(inventory.ecosystems) as ecosystem, index (`${index}:${ecosystem}`)}
										<span class="chip muted">{ecosystem}</span>
									{/each}
								{/if}
							</div>

							{#if scanners.length > 0}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Scanner</th>
												<th>Status</th>
												<th>Available</th>
												<th>Reason</th>
											</tr>
										</thead>
										<tbody>
											{#each scanners as scanner, index (`${scanner.name ?? index}`)}
												<tr>
													<td class="mono">{scanner.name || `#${index}`}</td>
													<td>
														<Chip text={scanner.status || 'unknown'} variant={statusTone(scanner.status)} />
													</td>
													<td>
														{#if scanner.available === false}
															<Chip text="unavailable" variant="warn" />
														{:else if scanner.available === true}
															<Chip text="available" variant="ok" />
														{:else}
															<span class="muted">—</span>
														{/if}
													</td>
													<td>
														{#if scanner.reason}
															{scanner.reason}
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

							{#if inventory}
								{#if packages.length === 0}
									<p class="empty">
										{inventory.status === 'degraded'
											? 'No packages were inventoried; the inventory is degraded.'
											: 'No dependency manifests or lockfiles yielded packages.'}
									</p>
								{:else}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>Package</th>
													<th>Version</th>
													<th>Ecosystem</th>
													<th>Kind</th>
													<th>Manifest</th>
												</tr>
											</thead>
											<tbody>
												{#each packages.slice(0, MAX_ROWS) as pkg, index (`${pkg.path}:${pkg.name}:${pkg.version}:${index}`)}
													<tr>
														<td class="mono">{pkg.name || '—'}</td>
														<td class="mono">{pkg.version ?? '—'}</td>
														<td>{pkg.ecosystem || '—'}</td>
														<td>{pkg.kind || '—'}</td>
														<td class="mono">{pkg.path || '—'}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
									{#if packages.length > MAX_ROWS}
										<p class="note">Showing {MAX_ROWS} of {packages.length} packages.</p>
									{/if}
								{/if}
							{/if}

							<section class="subblock" data-testid="security-outdated">
								<h4>Outdated packages</h4>
								{#if !outdated}
									<p class="empty">No outdated-package report was returned.</p>
								{:else if outdated.lookup_available !== true}
									<Callout kind="gap" title="Outdated lookup unavailable">
										{outdated.message ?? 'The outdated-version lookup did not run.'}
										{#if list(outdated.degraded_reasons).length > 0}
											<ul class="reason-list">
												{#each list(outdated.degraded_reasons) as reason, index (`${index}:${reason}`)}
													<li>{reason}</li>
												{/each}
											</ul>
										{/if}
										<span class="block">No outdated verdict was produced; this is not "up to date".</span>
									</Callout>
								{:else if list(outdated.packages).length === 0}
									<p class="empty">The outdated lookup ran and reported no outdated packages.</p>
								{:else}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>Package</th>
													<th>Current</th>
													<th>Latest</th>
													<th>Ecosystem</th>
													<th>Manifest</th>
												</tr>
											</thead>
											<tbody>
												{#each list(outdated.packages).slice(0, MAX_ROWS) as pkg, index (`${pkg.path}:${pkg.name}:${index}`)}
													<tr>
														<td class="mono">{pkg.name || '—'}</td>
														<td class="mono">{pkg.version ?? '—'}</td>
														<td class="mono">{pkg.latest_version || '—'}</td>
														<td>{pkg.ecosystem || '—'}</td>
														<td class="mono">{pkg.path || '—'}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								{/if}
							</section>

							<section class="subblock" data-testid="security-vulnerable">
								<h4>Vulnerable packages</h4>
								{#if !vulnerable}
									<p class="empty">No vulnerability report was returned.</p>
								{:else if vulnerable.advisory_lookup_available !== true}
									<Callout kind="gap" title="Vulnerability advisory lookup unavailable">
										{vulnerable.message ?? 'The vulnerability advisory lookup did not run.'}
										{#if list(vulnerable.degraded_reasons).length > 0}
											<ul class="reason-list">
												{#each list(vulnerable.degraded_reasons) as reason, index (`${index}:${reason}`)}
													<li>{reason}</li>
												{/each}
											</ul>
										{/if}
										<span class="block">
											No vulnerability verdict was produced; this is not "no vulnerabilities".
										</span>
									</Callout>
								{:else if list(vulnerable.packages).length === 0}
									<p class="empty">The advisory lookup ran and reported no vulnerable packages.</p>
								{:else}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>Package</th>
													<th>Version</th>
													<th>Severity</th>
													<th>Advisories</th>
													<th>Fixed versions</th>
													<th>Manifest</th>
												</tr>
											</thead>
											<tbody>
												{#each list(vulnerable.packages).slice(0, MAX_ROWS) as pkg, index (`${pkg.path}:${pkg.name}:${index}`)}
													<tr>
														<td class="mono">{pkg.name || '—'}</td>
														<td class="mono">{pkg.version ?? '—'}</td>
														<td>
															{#if pkg.severity}
																<Chip text={pkg.severity} variant={severityTone(pkg.severity)} />
															{:else}
																<span class="muted">—</span>
															{/if}
														</td>
														<td class="mono">{list(pkg.vulnerability_ids).join(', ') || '—'}</td>
														<td class="mono">{list(pkg.fixed_versions).join(', ') || '—'}</td>
														<td class="mono">{pkg.path || '—'}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								{/if}
							</section>

							{#if list(deps.does_not_prove).length > 0}
								<details class="more">
									<summary>What this dependency report does not prove</summary>
									<ul class="note-list">
										{#each list(deps.does_not_prove) as entry, index (`${index}:${entry}`)}
											<li>{entry}</li>
										{/each}
									</ul>
								</details>
							{/if}
						{:else}
							<p class="empty">No dependency report was returned.</p>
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
	.subblock {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.subblock h4 {
		margin: 0;
		font: 600 11.5px/1.3 var(--cond);
		letter-spacing: 0.06em;
		text-transform: uppercase;
		color: var(--muted);
	}
	.reason-list,
	.note-list {
		margin: 4px 0 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		overflow-wrap: anywhere;
		font-size: 12.5px;
	}
	.block {
		overflow-wrap: anywhere;
	}
	.more summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.more[open] summary {
		margin-bottom: 6px;
	}
</style>
