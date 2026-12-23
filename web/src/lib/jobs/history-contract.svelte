<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Kpi from '$lib/ui/Kpi.svelte';
	import { fmt } from '$lib/format';
	import {
		contractLocationText,
		contractModeLabel,
		contractStatusVariant,
		type ContractReportView,
		type ContractViolation,
	} from './history-contract';

	let { reports }: { reports: ContractReportView[] } = $props();

	function severityVariant(severity: string): 'err' | 'warn' | 'muted' {
		if (severity === 'FAIL') return 'err';
		if (severity === 'WARN') return 'warn';
		return 'muted';
	}

	function classificationVariant(classification: string): 'ok' | 'err' | 'warn' | 'muted' {
		if (classification === 'consumed') return 'ok';
		if (classification === 'dead') return 'err';
		if (classification === 'allowlisted') return 'warn';
		return 'muted';
	}

	function violationLocation(violation: ContractViolation): string {
		const parts: string[] = [];
		if (violation.client) parts.push(`client ${contractLocationText(violation.client)}`);
		if (violation.server) parts.push(`server ${contractLocationText(violation.server)}`);
		return parts.join(' · ');
	}

	function presentLabel(present: boolean): string {
		return present ? 'baseline present' : 'no baseline';
	}
</script>

<div class="contract-reports" data-testid="contract-reports">
	{#each reports as report, reportIndex (reportIndex)}
		<section class="contract-report" data-testid="contract-report">
			<header class="report-head">
				<div class="report-title">
					<h3>{contractModeLabel(report.mode)}</h3>
					<span class="mono schema">{report.schema}</span>
					{#if report.source}<Chip text={`source ${report.source}`} variant="muted" />{/if}
				</div>
				<div class="chips">
					<Chip
						text={report.status}
						variant={contractStatusVariant(report.status)}
						title="Report status: passed only when complete with no FAIL finding or parse error"
					/>
					<Chip
						text={report.complete ? 'complete' : 'incomplete'}
						variant={report.complete ? 'ok' : 'warn'}
					/>
					{#if report.mode}<Chip text={report.mode} variant="tool" />{/if}
				</div>
			</header>

			{#if report.status !== 'passed'}
				<Callout kind="gap" title="Contract check did not pass">
					Status <b>{report.status}</b>{#if !report.complete}
						with incomplete scan coverage{/if}. A FAIL finding, a parse error or a truncated scan is never a
					clean pass.
				</Callout>
			{/if}
			{#if report.summary.truncated}
				<Callout kind="gap" title="Contract report truncated">
					The report hit a cap and was trimmed; counts in the summary are the true counts while the lists show
					the bounded set. Read the raw JSON for exactly what was returned.
				</Callout>
			{/if}

			<div class="kpis">
				<Kpi label="Files scanned" value={fmt.n(report.summary.filesScanned)} note="source files read" />
				<Kpi label="FAIL findings" value={fmt.n(report.summary.violations)} note="violations" />
				<Kpi label="WARN findings" value={fmt.n(report.summary.warnings)} note="warnings" />
				<Kpi label="Parse errors" value={fmt.n(report.summary.parseErrors)} note="never a pass" />
				{#if report.mode === 'check'}
					<Kpi label="Client calls" value={fmt.n(report.summary.clientCalls)} note="parsed calls" />
					<Kpi label="Service routes" value={fmt.n(report.summary.serviceRoutes)} note="declared routes" />
					<Kpi label="Schema models" value={fmt.n(report.summary.schemaModels)} note="Pydantic/OpenAPI" />
					<Kpi label="Opaque calls" value={fmt.n(report.summary.opaqueCalls)} note="dynamic path WARN" />
				{:else if report.mode === 'dead_surface'}
					<Kpi label="Declared routes" value={fmt.n(report.summary.declaredRoutes)} note="manifests/specs" />
					<Kpi label="Consumed" value={fmt.n(report.summary.consumed)} note="attributed consumers" />
					<Kpi label="Allowlisted" value={fmt.n(report.summary.allowlisted)} note="with reasons" />
					<Kpi label="Dead routes" value={fmt.n(report.summary.dead)} note="unconsumed" />
					<Kpi label="Supergraph only" value={fmt.n(report.summary.supergraphOnly)} note="provenance only" />
					<Kpi
						label="Orphan consumers"
						value={fmt.n(report.summary.orphanConsumers)}
						note="no declared route"
					/>
				{:else if report.mode === 'flow'}
					<Kpi label="Flows checked" value={fmt.n(report.summary.flows)} note="declared flows" />
					<Kpi label="Edges checked" value={fmt.n(report.summary.edges)} note="model edges" />
				{:else if report.mode === 'graphql'}
					<Kpi label="GraphQL documents" value={fmt.n(report.summary.gqlDocuments)} note="checked" />
					<Kpi label="Schema types" value={fmt.n(report.summary.schemaTypes)} note="loaded types" />
				{/if}
			</div>

			{#if report.notes.length > 0}
				<ul class="notes" aria-label="Contract report notes">
					{#each report.notes as note, noteIndex (noteIndex)}
						<li>{note}</li>
					{/each}
				</ul>
			{/if}

			{#if report.violations.length > 0}
				<div class="block">
					<h4>FAIL findings ({report.violations.length})</h4>
					<ul class="finding-list" aria-label="Contract violations">
						{#each report.violations as violation, index (index)}
							<li class="finding" data-testid="contract-violation">
								<div class="finding-head">
									<Chip text={violation.severity} variant={severityVariant(violation.severity)} />
									{#if violation.kind}<Chip text={violation.kind} variant="tool" />{/if}
									{#if violation.rootCause}<span class="muted root-cause">{violation.rootCause}</span>{/if}
									{#if violation.method || violation.normalizedPath}
										<span class="mono route">
											{violation.method ? `${violation.method} ` : ''}{violation.normalizedPath ?? ''}
										</span>
									{/if}
								</div>
								<p class="message">{violation.message}</p>
								{#if violationLocation(violation)}
									<p class="muted location">{violationLocation(violation)}</p>
								{/if}
								{#if violation.closestRoute}
									<p class="muted">Closest route: <code>{violation.closestRoute}</code></p>
								{/if}
								{#if violation.suggestion}
									<p class="suggestion"><b>Suggestion:</b> {violation.suggestion}</p>
								{/if}
								{#if violation.evidence}
									<details class="evidence">
										<summary>Evidence</summary>
										<pre class="code">{violation.evidence}</pre>
									</details>
								{/if}
							</li>
						{/each}
					</ul>
				</div>
			{:else}
				<p class="muted empty-block">No FAIL findings reported.</p>
			{/if}

			{#if report.warnings.length > 0}
				<div class="block">
					<h4>WARN findings ({report.warnings.length})</h4>
					<ul class="finding-list" aria-label="Contract warnings">
						{#each report.warnings as violation, index (index)}
							<li class="finding" data-testid="contract-warning">
								<div class="finding-head">
									<Chip text={violation.severity} variant={severityVariant(violation.severity)} />
									{#if violation.kind}<Chip text={violation.kind} variant="tool" />{/if}
									{#if violation.method || violation.normalizedPath}
										<span class="mono route">
											{violation.method ? `${violation.method} ` : ''}{violation.normalizedPath ?? ''}
										</span>
									{/if}
								</div>
								<p class="message">{violation.message}</p>
								{#if violationLocation(violation)}
									<p class="muted location">{violationLocation(violation)}</p>
								{/if}
							</li>
						{/each}
					</ul>
				</div>
			{/if}

			{#if report.parseErrors.length > 0}
				<div class="block">
					<h4>Parse errors ({report.parseErrors.length})</h4>
					<ul class="finding-list" aria-label="Contract parse errors">
						{#each report.parseErrors as error, index (index)}
							<li class="finding" data-testid="contract-parse-error">
								<div class="finding-head">
									<Chip text={error.kind || 'parse'} variant="err" />
									<code>{error.file}{error.line !== null ? `:${error.line}` : ''}</code>
								</div>
								<p class="message">{error.message}</p>
							</li>
						{/each}
					</ul>
				</div>
			{/if}

			{#if report.routes.length > 0}
				<div class="block">
					<h4>Routes ({report.routes.length})</h4>
					<div class="tbl-wrap">
						<table class="tbl" data-testid="contract-routes">
							<thead>
								<tr>
									<th>Service</th>
									<th>Method</th>
									<th>Path</th>
									<th>Classification</th>
									<th class="r">Consumers</th>
								</tr>
							</thead>
							<tbody>
								{#each report.routes as route, index (index)}
									<tr>
										<td>{route.service || '—'}</td>
										<td class="mono">{route.method || '—'}</td>
										<td class="mono">
											{route.path || route.normalized || '—'}
											{#if route.allowlistReason}<div class="muted small">
													allowlist: {route.allowlistReason}
												</div>{/if}
										</td>
										<td>
											<Chip
												text={route.classification || 'unknown'}
												variant={classificationVariant(route.classification)}
											/>
											{#if route.supergraphOnly}<Chip text="supergraph only" variant="muted" />{/if}
										</td>
										<td class="r">{fmt.n(route.consumerCount)}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</div>
			{/if}

			{#if report.orphans.length > 0}
				<div class="block">
					<h4>Orphan consumers ({report.orphans.length})</h4>
					<ul class="finding-list" aria-label="Orphan consumers">
						{#each report.orphans as orphan, index (index)}
							<li class="finding">
								<div class="finding-head">
									<Chip text={orphan.axis || 'consumer'} variant="muted" />
									<span class="mono route">{orphan.method} {orphan.path || orphan.normalized}</span>
									{#if orphan.targetService}<span class="muted">→ {orphan.targetService}</span>{/if}
								</div>
								<p class="muted location">
									{orphan.caller || 'caller'} ·
									<code>{orphan.file}{orphan.line !== null ? `:${orphan.line}` : ''}</code>
								</p>
							</li>
						{/each}
					</ul>
				</div>
			{/if}

			{#if report.flows.length > 0}
				<div class="block">
					<h4>Flows ({report.flows.length})</h4>
					<div class="tbl-wrap">
						<table class="tbl">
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
								{#each report.flows as flow, index (index)}
									<tr>
										<td>{flow.name}</td>
										<td>{flow.producer || '—'}</td>
										<td>{flow.consumer || '—'}</td>
										<td class="r">{fmt.n(flow.edges)}</td>
										<td class="r">{fmt.n(flow.findings)}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</div>
			{/if}

			{#if report.allowlist}
				{const allowlist = $derived(report.allowlist)}
				<div class="block">
					<h4>Allowlist</h4>
					<p class="muted small">
						{#if allowlist.file}<code>{allowlist.file}</code> ·
						{/if}
						{fmt.n(allowlist.entries)} valid entries ·
						{allowlist.valid ? 'valid' : 'invalid'}
					</p>
					{#if allowlist.issues.length > 0}
						<ul class="notes">
							{#each allowlist.issues as issue, index (index)}
								<li>{issue}</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/if}

			{#if report.ratchet}
				{const ratchet = $derived(report.ratchet)}
				<div class="block">
					<h4>Ratchet</h4>
					<p class="muted small">
						{presentLabel(ratchet.present)}
						{ratchet.file ? ` · ${ratchet.file}` : ''}
						· current dead {fmt.n(ratchet.currentTotalDead)}
						{#if ratchet.baselineTotalDead !== null}
							· baseline {fmt.n(ratchet.baselineTotalDead)}
						{/if}
						{#if ratchet.totalDelta !== null}
							· delta {ratchet.totalDelta > 0 ? '+' : ''}{fmt.n(ratchet.totalDelta)}
						{/if}
						· {ratchet.passed ? 'passed' : 'failed'}{#if ratchet.improved}
							· improved{/if}
					</p>
					{#if ratchet.failures.length > 0}
						<ul class="notes">
							{#each ratchet.failures as failure, index (index)}
								<li>{failure}</li>
							{/each}
						</ul>
					{/if}
					{#if ratchet.perService.length > 0}
						<div class="tbl-wrap">
							<table class="tbl">
								<thead>
									<tr>
										<th>Service</th>
										<th class="r">Baseline</th>
										<th class="r">Current</th>
										<th class="r">Delta</th>
									</tr>
								</thead>
								<tbody>
									{#each ratchet.perService as row, index (index)}
										<tr>
											<td>{row.service}</td>
											<td class="r">{fmt.n(row.baseline)}</td>
											<td class="r">{fmt.n(row.current)}</td>
											<td class="r">{row.delta > 0 ? '+' : ''}{fmt.n(row.delta)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</div>
			{/if}
		</section>
	{/each}
</div>

<style>
	.contract-reports {
		display: grid;
		gap: 16px;
		min-width: 0;
	}
	.contract-report {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px 14px;
		display: grid;
		gap: 12px;
		min-width: 0;
		background: var(--panel);
	}
	.report-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 8px 12px;
		min-width: 0;
	}
	.report-title {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 10px;
		min-width: 0;
	}
	.report-title h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	.schema {
		font-size: 11.5px;
		color: var(--muted);
	}
	.chips {
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
	}
	.kpis {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(150px, 100%), 1fr));
		gap: 10px;
		min-width: 0;
	}
	.block {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.block h4 {
		margin: 0;
		font: 600 13px/1.3 var(--cond);
	}
	.notes {
		margin: 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	.finding-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 8px;
		min-width: 0;
	}
	.finding {
		border: 1px solid var(--line-2);
		border-radius: 6px;
		padding: 8px 10px;
		display: grid;
		gap: 4px;
		min-width: 0;
		background: var(--bg);
	}
	.finding-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 10px;
		min-width: 0;
	}
	.route {
		font-family: var(--mono);
		font-size: 11.5px;
		overflow-wrap: anywhere;
	}
	.root-cause {
		font-size: 12px;
	}
	.message {
		margin: 0;
		font-size: 13px;
		overflow-wrap: anywhere;
	}
	.location,
	.suggestion,
	.small {
		margin: 0;
		font-size: 12px;
		overflow-wrap: anywhere;
	}
	.evidence summary {
		cursor: pointer;
		font-size: 12px;
		color: var(--accent);
	}
	.evidence[open] summary {
		margin-bottom: 6px;
	}
	.empty-block {
		margin: 0;
		font-size: 12.5px;
	}
	.tbl-wrap {
		overflow-x: auto;
		min-width: 0;
	}
	.tbl {
		width: 100%;
		border-collapse: collapse;
		font-size: 12.5px;
	}
	.tbl th,
	.tbl td {
		text-align: left;
		padding: 6px 8px;
		border-bottom: 1px solid var(--line-2);
		vertical-align: top;
		overflow-wrap: anywhere;
	}
	.tbl th {
		font-size: 11.5px;
		color: var(--muted);
		font-weight: 600;
	}
	.tbl .r {
		text-align: right;
	}
</style>
