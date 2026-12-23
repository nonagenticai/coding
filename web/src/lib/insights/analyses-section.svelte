<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { fileLine, list, statusTone, type RepoInsights } from '$lib/insights/model';

	let { rows, actionsHref }: { rows: RepoInsights[]; actionsHref: string } = $props();

	const MAX_ROWS = 100;
</script>

<div class="stack insights-section" data-testid="insights-analyses">
	<div class="section-head">
		<h2 class="section-title">Analyses</h2>
		<p class="section-sub">
			Per-repository route inventory, architecture rules, data models, service graph and call graph from POST
			/api/analysis/* and POST /api/validation/architecture-rules.
			<a href={actionsHref}>Open Actions → Analysis</a> to launch an analyze job.
		</p>
	</div>

	{#if rows.length === 0}
		<Card>
			<p class="empty" data-testid="insights-analyses-empty">
				No repositories are attached to this project yet. Add a repository on the Repositories tab to collect
				analyses.
			</p>
		</Card>
	{:else}
		{#each rows as row (row.workspace_id || row.repo)}
			<Card title={row.repo} sub={`workspace ${row.workspace_id}`}>
				<div class="stack">
					<section class="block" data-testid="analyses-rules">
						<h3>Architecture rules</h3>
						{#if row.analyses.rules.error}
							<Callout kind="err" title="Architecture rules unavailable">
								<span class="mono">{row.repo}</span>: {row.analyses.rules.error}
							</Callout>
						{:else if row.analyses.rules.data}
							{const rules = $derived(row.analyses.rules.data)}
							{const ruleRows = $derived(list(rules.rules))}
							{#if rules.config_error}
								<Callout kind="err" title="Rule configuration error">{rules.config_error}</Callout>
							{/if}
							{#if rules.not_computed && rules.not_computed > 0}
								<Callout kind="gap" title="Some rules were not computed">
									{rules.not_computed} rule(s) were not computed; not-computed rules are not passes.
								</Callout>
							{/if}
							{#if rules.truncated || rules.graph_truncated}
								<Callout kind="gap" title="Rule evaluation truncated">
									The graph or rule result hit a server cap; some edges or rule outcomes are not included.
								</Callout>
							{/if}
							<div class="chips">
								<Chip
									text={`passed · ${(rules.passed ?? 0).toLocaleString('en-GB')}`}
									variant={(rules.passed ?? 0) > 0 ? 'ok' : 'muted'}
								/>
								<Chip
									text={`failed · ${(rules.failed ?? 0).toLocaleString('en-GB')}`}
									variant={(rules.failed ?? 0) > 0 ? 'err' : 'muted'}
								/>
								<Chip
									text={`not computed · ${(rules.not_computed ?? 0).toLocaleString('en-GB')}`}
									variant={(rules.not_computed ?? 0) > 0 ? 'warn' : 'muted'}
								/>
								<span class="chip muted">
									offending edges · {(rules.offending_total ?? 0).toLocaleString('en-GB')}
								</span>
							</div>
							{#if ruleRows.length === 0}
								<p class="empty">
									No architecture rules were evaluated. Rules come from <code>.coding/architecture.json</code> or
									an explicit rule list; an empty rule set is not a pass.
								</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Rule</th>
												<th>Kind</th>
												<th>Status</th>
												<th class="r">Offending</th>
												<th>Unit</th>
												<th>Reason / cycles</th>
											</tr>
										</thead>
										<tbody>
											{#each ruleRows.slice(0, MAX_ROWS) as rule, index (`${rule.index ?? index}:${rule.name ?? ''}`)}
												<tr>
													<td class="mono">{rule.name || `#${rule.index ?? index}`}</td>
													<td class="mono">{rule.kind || '—'}</td>
													<td>
														<Chip text={rule.status || 'unknown'} variant={statusTone(rule.status)} />
													</td>
													<td class="r">
														{(rule.offending_total ?? 0).toLocaleString('en-GB')}
													</td>
													<td class="mono">{rule.unit || '—'}</td>
													<td>
														{#if rule.reason}
															<span class="cell-sub">{rule.reason}</span>
														{/if}
														{#if rule.cycles && rule.cycles.length > 0}
															<span class="cell-sub">
																cycles: {rule.cycles.map((cycle) => cycle.join(' → ')).join('; ')}
															</span>
														{/if}
														{#if rule.violating_units && rule.violating_units.length > 0}
															<span class="cell-sub">
																violating: {rule.violating_units.slice(0, 5).join(', ')}
															</span>
														{/if}
														{#if !rule.reason && (!rule.cycles || rule.cycles.length === 0) && (!rule.violating_units || rule.violating_units.length === 0)}
															<span class="muted">—</span>
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if ruleRows.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {ruleRows.length} rules.</p>
								{/if}
							{/if}
						{:else}
							<p class="empty">No rule report was returned for this repository.</p>
						{/if}
					</section>

					<section class="block" data-testid="analyses-api-surface">
						<h3>API surface</h3>
						{#if row.analyses.apiSurface.error}
							<Callout kind="err" title="API surface unavailable">
								<span class="mono">{row.repo}</span>: {row.analyses.apiSurface.error}
							</Callout>
						{:else if row.analyses.apiSurface.data}
							{const surface = $derived(row.analyses.apiSurface.data)}
							{const routes = $derived(list(surface.routes))}
							<div class="chips">
								<span class="chip accent">
									routes · {(surface.routes_total ?? routes.length).toLocaleString('en-GB')}
								</span>
								<span class="chip muted">shown · {routes.length.toLocaleString('en-GB')}</span>
								{#if surface.truncated}
									<Chip text="truncated" variant="warn" />
								{/if}
							</div>
							{#if routes.length === 0}
								<p class="empty">No HTTP routes were detected.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Method</th>
												<th>Route</th>
												<th>Framework</th>
												<th>Handler</th>
												<th>Source</th>
											</tr>
										</thead>
										<tbody>
											{#each routes.slice(0, MAX_ROWS) as route, index (`${route.method}:${route.route}:${index}`)}
												<tr>
													<td><Chip text={route.method || 'ANY'} variant="work" /></td>
													<td class="mono">{route.route || '—'}</td>
													<td>{route.framework || '—'}</td>
													<td class="mono">{route.handler ?? '—'}</td>
													<td class="mono">{fileLine(route.file, route.line)}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if routes.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {routes.length} routes.</p>
								{/if}
							{/if}
						{:else}
							<p class="empty">No API surface report was returned.</p>
						{/if}
					</section>

					<section class="block" data-testid="analyses-entrypoints">
						<h3>Entrypoints</h3>
						{#if row.analyses.entrypoints.error}
							<Callout kind="err" title="Entrypoints unavailable">
								<span class="mono">{row.repo}</span>: {row.analyses.entrypoints.error}
							</Callout>
						{:else if row.analyses.entrypoints.data}
							{const entryData = $derived(row.analyses.entrypoints.data)}
							{const entrypoints = $derived(list(entryData.entrypoints))}
							<div class="chips">
								<span class="chip accent">
									entrypoints · {(entryData.total ?? entrypoints.length).toLocaleString('en-GB')}
								</span>
								{#if entryData.truncated}
									<Chip text="truncated" variant="warn" />
								{/if}
							</div>
							{#if entrypoints.length === 0}
								<p class="empty">No runtime entrypoints were detected.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Kind</th>
												<th>Name</th>
												<th>Method / route</th>
												<th>Handler</th>
												<th>Source</th>
											</tr>
										</thead>
										<tbody>
											{#each entrypoints.slice(0, MAX_ROWS) as point, index (`${point.id ?? point.name}:${index}`)}
												<tr>
													<td><Chip text={point.kind || 'unknown'} variant="muted" /></td>
													<td class="mono">{point.name || '—'}</td>
													<td class="mono">
														{#if point.method || point.route}
															{point.method ?? ''} {point.route ?? ''}
														{:else}
															<span class="muted">—</span>
														{/if}
													</td>
													<td class="mono">{point.handler ?? '—'}</td>
													<td class="mono">{fileLine(point.file, point.line)}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if entrypoints.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {entrypoints.length} entrypoints.</p>
								{/if}
							{/if}
						{:else}
							<p class="empty">No entrypoints report was returned.</p>
						{/if}
					</section>

					<section class="block" data-testid="analyses-data-models">
						<h3>Data models</h3>
						{#if row.analyses.dataModels.error}
							<Callout kind="err" title="Data models unavailable">
								<span class="mono">{row.repo}</span>: {row.analyses.dataModels.error}
							</Callout>
						{:else if row.analyses.dataModels.data}
							{const models = $derived(row.analyses.dataModels.data)}
							{const tables = $derived(list(models.tables))}
							{const modelRows = $derived(list(models.models))}
							<div class="chips">
								<span class="chip accent">
									tables · {(models.tables_total ?? tables.length).toLocaleString('en-GB')}
								</span>
								<span class="chip tool">
									models · {(models.models_total ?? modelRows.length).toLocaleString('en-GB')}
								</span>
								{#if models.truncated}
									<Chip text="truncated" variant="warn" />
								{/if}
							</div>
							{#if tables.length === 0 && modelRows.length === 0}
								<p class="empty">No SQL tables or model symbols were detected.</p>
							{:else}
								{#if tables.length > 0}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>Table</th>
													<th class="r">Columns</th>
													<th>Columns detail</th>
													<th>Source</th>
												</tr>
											</thead>
											<tbody>
												{#each tables.slice(0, MAX_ROWS) as table, index (`${table.name}:${index}`)}
													<tr>
														<td class="mono">{table.name || '—'}</td>
														<td class="r">{list(table.columns).length.toLocaleString('en-GB')}</td>
														<td class="mono muted">
															{list(table.columns)
																.slice(0, 8)
																.map((column) => `${column.name ?? ''} ${column.type_hint ?? ''}`.trim())
																.join(', ') || '—'}
														</td>
														<td class="mono">{fileLine(table.file, table.line)}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								{/if}
								{#if modelRows.length > 0}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>Model</th>
													<th>Kind</th>
													<th>Matched table</th>
													<th>Source</th>
												</tr>
											</thead>
											<tbody>
												{#each modelRows.slice(0, MAX_ROWS) as model, index (`${model.name}:${index}`)}
													<tr>
														<td class="mono">{model.name || '—'}</td>
														<td>{model.kind || '—'}</td>
														<td class="mono">{model.table ?? '—'}</td>
														<td class="mono">{fileLine(model.file, model.line)}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								{/if}
							{/if}
						{:else}
							<p class="empty">No data models report was returned.</p>
						{/if}
					</section>

					<div class="grid g2">
						<section class="block" data-testid="analyses-service-graph">
							<h3>Service graph</h3>
							{#if row.analyses.serviceGraph.error}
								<Callout kind="err" title="Service graph unavailable">
									<span class="mono">{row.repo}</span>: {row.analyses.serviceGraph.error}
								</Callout>
							{:else if row.analyses.serviceGraph.data}
								{const serviceGraph = $derived(row.analyses.serviceGraph.data)}
								{const nodes = $derived(list(serviceGraph.nodes))}
								{const edges = $derived(list(serviceGraph.edges))}
								<div class="chips">
									<span class="chip accent">
										nodes · {(serviceGraph.nodes_total ?? nodes.length).toLocaleString('en-GB')}
									</span>
									<span class="chip work">
										edges · {(serviceGraph.edges_total ?? edges.length).toLocaleString('en-GB')}
									</span>
									{#if serviceGraph.truncated}
										<Chip text="truncated" variant="warn" />
									{/if}
								</div>
								{#if edges.length === 0}
									<p class="empty">No component dependency edges were reported.</p>
								{:else}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>From</th>
													<th>To</th>
													<th>Kind</th>
													<th class="r">Weight</th>
												</tr>
											</thead>
											<tbody>
												{#each edges.slice(0, 50) as edge, index (`${edge.from}:${edge.to}:${index}`)}
													<tr>
														<td class="mono">{edge.from || '—'}</td>
														<td class="mono">{edge.to || '—'}</td>
														<td><Chip text={edge.kind || 'edge'} variant="muted" /></td>
														<td class="r">{(edge.weight ?? 0).toLocaleString('en-GB')}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
									{#if edges.length > 50}
										<p class="note">Showing 50 of {edges.length} service edges.</p>
									{/if}
								{/if}
							{:else}
								<p class="empty">No service graph report was returned.</p>
							{/if}
						</section>

						<section class="block" data-testid="analyses-call-graph">
							<h3>Call graph</h3>
							{#if row.analyses.callGraph.error}
								<Callout kind="err" title="Call graph unavailable">
									<span class="mono">{row.repo}</span>: {row.analyses.callGraph.error}
								</Callout>
							{:else if row.analyses.callGraph.data}
								{const callGraph = $derived(row.analyses.callGraph.data)}
								{const callNodes = $derived(list(callGraph.nodes))}
								{const callEdges = $derived(list(callGraph.edges))}
								<div class="chips">
									<span class="chip accent">
										nodes · {(callGraph.nodes_total ?? callNodes.length).toLocaleString('en-GB')}
									</span>
									<span class="chip work">
										edges · {(callGraph.edges_total ?? callEdges.length).toLocaleString('en-GB')}
									</span>
									{#if callGraph.truncated}
										<Chip text="truncated" variant="warn" />
									{/if}
								</div>
								{#if callEdges.length === 0}
									<p class="empty">No symbol call edges were reported.</p>
								{:else}
									<div class="tbl-wrap">
										<table class="tbl dense">
											<thead>
												<tr>
													<th>From</th>
													<th>To</th>
													<th>Confidence</th>
													<th>Source</th>
												</tr>
											</thead>
											<tbody>
												{#each callEdges.slice(0, 50) as edge, index (`${edge.from}:${edge.to}:${index}`)}
													<tr>
														<td class="mono">{edge.from || '—'}</td>
														<td class="mono">{edge.to || '—'}</td>
														<td><Chip text={edge.confidence || 'unknown'} variant="muted" /></td>
														<td class="mono">{fileLine(edge.file, edge.line)}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
									{#if callEdges.length > 50}
										<p class="note">Showing 50 of {callEdges.length} call edges.</p>
									{/if}
								{/if}
							{:else}
								<p class="empty">No call graph report was returned.</p>
							{/if}
						</section>
					</div>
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
