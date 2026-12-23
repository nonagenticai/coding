<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { fileLine, severityTone, statusTone } from '$lib/insights/model';
	import {
		contractLocationLabel,
		contractOutcome,
		contractRouteLabel,
		type ContractReport,
		type ContractViolation,
	} from '$lib/insights/contracts';

	let { report }: { report: ContractReport } = $props();

	const outcome = $derived(contractOutcome(report));

	interface SummaryChip {
		label: string;
		value: number;
	}

	const summaryChips = $derived.by((): SummaryChip[] => {
		const s = report.summary;
		const items: SummaryChip[] = [
			{ label: 'files scanned', value: s.files_scanned },
			{ label: 'files skipped', value: s.files_skipped },
		];
		if (report.mode === 'check') {
			items.push(
				{ label: 'client files', value: s.client_files },
				{ label: 'client calls', value: s.client_calls },
				{ label: 'route files', value: s.route_files },
				{ label: 'service routes', value: s.service_routes },
				{ label: 'schema models', value: s.schema_models },
				{ label: 'opaque calls', value: s.opaque_calls },
			);
		} else if (report.mode === 'dead_surface') {
			items.push(
				{ label: 'declared routes', value: s.declared_routes },
				{ label: 'consumed', value: s.consumed },
				{ label: 'allowlisted', value: s.allowlisted },
				{ label: 'dead', value: s.dead },
				{ label: 'supergraph only', value: s.supergraph_only },
				{ label: 'orphan consumers', value: s.orphan_consumers },
			);
		} else if (report.mode === 'flow') {
			items.push({ label: 'flows', value: s.flows }, { label: 'edges', value: s.edges });
		} else if (report.mode === 'graphql') {
			items.push(
				{ label: 'GraphQL documents', value: s.gql_documents },
				{ label: 'schema types', value: s.schema_types },
			);
		}
		return items;
	});
</script>

{#snippet findingsTable(items: ContractViolation[])}
	<div class="tbl-wrap">
		<table class="tbl dense">
			<thead>
				<tr>
					<th>Severity</th>
					<th>Kind</th>
					<th>Message</th>
					<th>Route</th>
					<th>Client location</th>
					<th>Server location</th>
					<th>Details</th>
				</tr>
			</thead>
			<tbody>
				{#each items as item, index (`${item.kind}:${item.message}:${index}`)}
					<tr>
						<td><Chip text={item.severity} variant={severityTone(item.severity)} /></td>
						<td class="mono">{item.kind || '—'}</td>
						<td>
							<span class="cell-title">{item.message || '—'}</span>
							{#if item.root_cause}
								<span class="cell-sub">root cause: {item.root_cause}</span>
							{/if}
						</td>
						<td class="mono">{contractRouteLabel(item)}</td>
						<td class="mono">
							{#if item.client}
								{contractLocationLabel(item.client)}
							{:else}
								<span class="muted">—</span>
							{/if}
						</td>
						<td class="mono">
							{#if item.server}
								{contractLocationLabel(item.server)}
							{:else}
								<span class="muted">—</span>
							{/if}
						</td>
						<td>
							{#if item.closest_route}
								<span class="cell-sub">closest route: {item.closest_route}</span>
							{/if}
							{#if item.suggestion}
								<span class="cell-sub">suggestion: {item.suggestion}</span>
							{/if}
							{#if item.evidence}
								<span class="cell-sub">evidence: {item.evidence}</span>
							{/if}
							{#if !item.closest_route && !item.suggestion && !item.evidence}
								<span class="muted">—</span>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/snippet}

<section class="contract-report stack" data-testid="contract-report">
	<div class="chips" data-testid="contract-report-status">
		<Chip text={report.schema} variant="muted" />
		<Chip text={`mode ${report.mode}`} variant="accent" />
		<Chip text={outcome} variant={outcome === 'passed' ? 'ok' : outcome === 'failed' ? 'err' : 'warn'} />
		<Chip text={report.complete ? 'complete' : 'incomplete'} variant={report.complete ? 'muted' : 'warn'} />
		{#if report.summary.truncated}
			<Chip text="report truncated" variant="warn" />
		{/if}
	</div>

	{#if outcome === 'failed'}
		<Callout kind="err" title="Contract check failed">
			{report.violations.length} violation(s), {report.parse_errors.length} parse error(s) and
			{report.warnings.length} warning(s) reported. A failed or unparseable contract scan is never a pass.
		</Callout>
	{:else if outcome === 'incomplete'}
		<Callout kind="gap" title="Contract scan incomplete — not a pass">
			The report status is {report.status}
			{#if !report.complete}(coverage incomplete){/if}
			{#if report.summary.truncated}(report truncated at the item cap){/if}. Treat the missing coverage as
			unknown rather than clean.
		</Callout>
	{/if}

	<div class="chips" data-testid="contract-summary">
		{#each summaryChips as chip (chip.label)}
			<span class="chip muted">{chip.label} · {chip.value.toLocaleString('en-GB')}</span>
		{/each}
		<span class="chip {report.summary.violations > 0 ? 'err' : 'muted'}">
			violations · {report.summary.violations.toLocaleString('en-GB')}
		</span>
		<span class="chip {report.summary.warnings > 0 ? 'warn' : 'muted'}">
			warnings · {report.summary.warnings.toLocaleString('en-GB')}
		</span>
		<span class="chip {report.summary.parse_errors > 0 ? 'err' : 'muted'}">
			parse errors · {report.summary.parse_errors.toLocaleString('en-GB')}
		</span>
	</div>

	{#if report.notes.length > 0}
		<section class="report-section">
			<h3>Notes</h3>
			<ul class="note-list">
				{#each report.notes as note, index (`${index}:${note}`)}
					<li>{note}</li>
				{/each}
			</ul>
		</section>
	{/if}

	<section class="report-section" data-testid="contract-parse-errors">
		<h3>Parse errors · {report.parse_errors.length}</h3>
		{#if report.parse_errors.length === 0}
			<p class="empty">No parse errors reported.</p>
		{:else}
			<div class="tbl-wrap">
				<table class="tbl dense">
					<thead>
						<tr>
							<th>File</th>
							<th>Kind</th>
							<th>Message</th>
						</tr>
					</thead>
					<tbody>
						{#each report.parse_errors as error, index (`${error.file}:${index}`)}
							<tr>
								<td class="mono">{fileLine(error.file, error.line)}</td>
								<td><Chip text={error.kind} variant="err" /></td>
								<td>{error.message || '—'}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</section>

	<section class="report-section" data-testid="contract-violations">
		<h3>Violations (FAIL) · {report.violations.length}</h3>
		{#if report.violations.length === 0}
			<p class="empty">No FAIL findings reported.</p>
		{:else}
			{@render findingsTable(report.violations)}
		{/if}
	</section>

	<section class="report-section" data-testid="contract-warnings">
		<h3>Warnings (WARN) · {report.warnings.length}</h3>
		{#if report.warnings.length === 0}
			<p class="empty">No WARN findings reported.</p>
		{:else}
			{@render findingsTable(report.warnings)}
		{/if}
	</section>

	{#if report.routes.length > 0}
		<section class="report-section" data-testid="contract-routes">
			<h3>Declared routes · {report.routes.length}</h3>
			<div class="tbl-wrap">
				<table class="tbl dense">
					<thead>
						<tr>
							<th>Service</th>
							<th>Method</th>
							<th>Path</th>
							<th>Classification</th>
							<th>Allowlist reason</th>
							<th class="r">Consumers</th>
						</tr>
					</thead>
					<tbody>
						{#each report.routes as route, index (`${route.service}:${route.method}:${route.path}:${index}`)}
							<tr>
								<td class="mono">{route.service || '—'}</td>
								<td class="mono">{route.method || '—'}</td>
								<td class="mono">
									{route.path || '—'}
									{#if route.normalized && route.normalized !== route.path}
										<span class="cell-sub">normalized: {route.normalized}</span>
									{/if}
								</td>
								<td>
									<Chip text={route.classification || 'unknown'} variant={statusTone(route.classification)} />
									{#if route.supergraph_only}
										<span class="cell-sub">supergraph only</span>
									{/if}
								</td>
								<td>
									{#if route.allowlist_reason}
										{route.allowlist_reason}
									{:else}
										<span class="muted">—</span>
									{/if}
								</td>
								<td class="r">
									{route.consumers.length.toLocaleString('en-GB')}
									{#if route.consumers.length > 0}
										<span class="cell-sub">
											{route.consumers
												.slice(0, 3)
												.map(
													(consumer) =>
														`${consumer.axis} ${consumer.caller} (${fileLine(consumer.file, consumer.line)})`,
												)
												.join('; ')}
										</span>
									{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{/if}

	{#if report.allowlist}
		{const allowlist = $derived(report.allowlist)}
		<section class="report-section" data-testid="contract-allowlist">
			<h3>Allowlist</h3>
			<div class="chips">
				<Chip text={allowlist.valid ? 'valid' : 'invalid'} variant={allowlist.valid ? 'ok' : 'err'} />
				<span class="chip muted">entries · {allowlist.entries.toLocaleString('en-GB')}</span>
				{#if allowlist.file}
					<span class="chip muted">file · {allowlist.file}</span>
				{/if}
			</div>
			{#if allowlist.issues.length > 0}
				<Callout kind="err" title="Allowlist issues">
					<ul class="note-list">
						{#each allowlist.issues as issue, index (`${index}:${issue}`)}
							<li>{issue}</li>
						{/each}
					</ul>
				</Callout>
			{/if}
		</section>
	{/if}

	{#if report.ratchet}
		{const ratchet = $derived(report.ratchet)}
		<section class="report-section" data-testid="contract-ratchet">
			<h3>Ratchet</h3>
			<div class="chips">
				<Chip text={ratchet.passed ? 'passed' : 'failed'} variant={ratchet.passed ? 'ok' : 'err'} />
				<span class="chip muted">current dead · {ratchet.current_total_dead.toLocaleString('en-GB')}</span>
				{#if ratchet.baseline_total_dead != null}
					<span class="chip muted">baseline · {ratchet.baseline_total_dead.toLocaleString('en-GB')}</span>
				{/if}
				{#if ratchet.total_delta != null}
					<span class="chip {ratchet.total_delta > 0 ? 'err' : ratchet.total_delta < 0 ? 'ok' : 'muted'}">
						delta · {ratchet.total_delta > 0 ? '+' : ''}{ratchet.total_delta.toLocaleString('en-GB')}
					</span>
				{/if}
				{#if ratchet.file}
					<span class="chip muted">file · {ratchet.file}</span>
				{/if}
			</div>
			{#if ratchet.failures.length > 0}
				<Callout kind="err" title="Ratchet failures">
					<ul class="note-list">
						{#each ratchet.failures as failure, index (`${index}:${failure}`)}
							<li>{failure}</li>
						{/each}
					</ul>
				</Callout>
			{/if}
			{#if ratchet.per_service.length > 0}
				<div class="tbl-wrap">
					<table class="tbl dense">
						<thead>
							<tr>
								<th>Service</th>
								<th class="r">Baseline</th>
								<th class="r">Current</th>
								<th class="r">Delta</th>
							</tr>
						</thead>
						<tbody>
							{#each ratchet.per_service as service (service.service)}
								<tr>
									<td class="mono">{service.service}</td>
									<td class="r">{service.baseline.toLocaleString('en-GB')}</td>
									<td class="r">{service.current.toLocaleString('en-GB')}</td>
									<td class="r {service.delta > 0 ? 's-err' : service.delta < 0 ? 's-ok' : ''}">
										{service.delta > 0 ? '+' : ''}{service.delta.toLocaleString('en-GB')}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>
	{/if}

	{#if report.orphans.length > 0}
		<section class="report-section" data-testid="contract-orphans">
			<h3>Orphan consumers · {report.orphans.length}</h3>
			<div class="tbl-wrap">
				<table class="tbl dense">
					<thead>
						<tr>
							<th>Axis</th>
							<th>Target service</th>
							<th>Route</th>
							<th>Caller</th>
						</tr>
					</thead>
					<tbody>
						{#each report.orphans as orphan, index (`${orphan.caller}:${orphan.path}:${index}`)}
							<tr>
								<td><Chip text={orphan.axis || 'unknown'} variant="muted" /></td>
								<td class="mono">{orphan.target_service ?? '—'}</td>
								<td class="mono">{orphan.method} {orphan.path}</td>
								<td class="mono">
									{orphan.caller || '—'}
									<span class="cell-sub">{fileLine(orphan.file, orphan.line)}</span>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{/if}

	{#if report.flows.length > 0}
		<section class="report-section" data-testid="contract-flows">
			<h3>Flows · {report.flows.length}</h3>
			<div class="tbl-wrap">
				<table class="tbl dense">
					<thead>
						<tr>
							<th>Flow</th>
							<th>Producer</th>
							<th>Consumer</th>
							<th class="r">Edges</th>
							<th class="r">Findings</th>
						</tr>
					</thead>
					<tbody>
						{#each report.flows as flow, index (`${flow.name}:${index}`)}
							<tr>
								<td class="mono">{flow.name}</td>
								<td class="mono">{flow.producer || '—'}</td>
								<td class="mono">{flow.consumer || '—'}</td>
								<td class="r">{flow.edges.toLocaleString('en-GB')}</td>
								<td class="r">{flow.findings.toLocaleString('en-GB')}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{/if}
</section>

<style>
	.contract-report {
		min-width: 0;
	}
	.report-section {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.report-section h3 {
		margin: 0;
		font: 600 12px/1.3 var(--cond);
		letter-spacing: 0.06em;
		text-transform: uppercase;
		color: var(--muted);
	}
	.note-list {
		margin: 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		overflow-wrap: anywhere;
		font-size: 12.5px;
	}
	.s-ok {
		color: var(--ok);
	}
	.s-err {
		color: var(--err);
	}
</style>
