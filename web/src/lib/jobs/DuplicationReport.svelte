<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Kpi from '$lib/ui/Kpi.svelte';
	import { fmt } from '$lib/format';
	import type { DuplicationReport } from '$lib/api/types';
	import { clusterKindVariant, formatSimilarity, locationLabel, normalizeDuplicationReport } from './results';

	let { report }: { report: DuplicationReport | null | undefined } = $props();
	const summary = $derived(normalizeDuplicationReport(report));
	const shown = $derived(summary.items.length);
	const hiddenCount = $derived(Math.max(0, summary.clusters - shown));
	const gate = $derived(summary.gate);
	const showTruncation = $derived(
		summary.truncated ||
			summary.truncation_reasons.length > 0 ||
			summary.truncation_details.length > 0 ||
			summary.items_omitted !== null ||
			summary.sampling.reported,
	);

	function pct(bp: number | null | undefined): string {
		return bp == null ? '—' : formatSimilarity(bp);
	}

	function verdictVariant(verdict: string | null): 'ok' | 'err' | 'warn' | 'muted' {
		if (verdict === 'pass') return 'ok';
		if (verdict === 'fail') return 'err';
		if (verdict === 'indeterminate') return 'warn';
		return 'muted';
	}

	function originLabel(origin: string | null): string {
		if (origin === 'request') return 'request';
		if (origin === 'repo_config') return 'repo config';
		return origin ?? '—';
	}

	function indeterminateLabel(reason: string | null): string {
		if (reason === 'clustering_truncated')
			return 'Clustering or coverage was truncated, so the cluster set is incomplete.';
		if (reason === 'no_primary_metric') return 'No primary (exact + normalized) metric could be evaluated.';
		return reason ?? '';
	}

	function boolLabel(value: boolean | null, yes: string, no: string): string {
		if (value === null) return '—';
		return value ? yes : no;
	}
</script>

{#if !report}
	<p class="muted empty">No duplication report was returned for this family.</p>
{:else}
	<div class="dup" data-testid="duplication-report">
		{#if summary.truncated}
			<Callout kind="gap" title="Duplication report truncated">
				The report hit an output or analysis cap and is incomplete: showing {fmt.n(shown)} of {fmt.n(
					summary.clusters,
				)} clusters
				{#if summary.truncation_reasons.length > 0}
					({summary.truncation_reasons.join(', ')})
				{/if}. Run on a smaller tree or use the raw JSON below for the bounded data.
			</Callout>
		{/if}

		{#if summary.engine}
			<p class="meta muted" data-testid="duplication-engine">
				Engine:
				<code>{summary.engine.name ?? '—'} {summary.engine.version ?? ''}</code>
				{#if summary.engine.contract}
					· contract <code>{summary.engine.contract}</code>{/if}
			</p>
		{/if}

		<div class="kpis">
			<Kpi
				label="Files analysed"
				value={fmt.n(summary.coverage.files_analyzed ?? summary.files)}
				note="source files read"
			/>
			<Kpi label="Lines of code" value={fmt.n(summary.loc)} note="across those files" />
			<Kpi
				label="Duplicate clusters"
				value={fmt.n(summary.clusters)}
				note={hiddenCount > 0 ? `showing ${fmt.n(shown)} of ${fmt.n(summary.clusters)}` : 'grouped clones'}
			/>
			<Kpi
				label="Exact + normalized ratio"
				value={pct(summary.exact_normalized_ratio_bp)}
				note={summary.exact_normalized_duplicated_lines === null
					? 'not reported in this payload'
					: `${fmt.n(summary.exact_normalized_duplicated_lines)} lines · actionable, jscpd-adjacent (not jscpd's metric)`}
			/>
			<Kpi
				label="All-kinds line union (near-inclusive upper bound)"
				value={fmt.n(summary.duplicated_lines)}
				note={`${pct(summary.ratio_bp)} of lines · near-inclusive upper bound, not a single KPI`}
			/>
		</div>

		<section class="section" data-testid="duplication-by-kind">
			<h3>By kind</h3>
			<div class="table-wrap">
				<table>
					<thead>
						<tr>
							<th>Kind</th>
							<th class="num">Clusters</th>
							<th class="num">Locations</th>
							<th class="num">Files</th>
							<th class="num">Duplicated lines</th>
							<th class="num">Ratio</th>
							<th class="num">Removable lines</th>
						</tr>
					</thead>
					<tbody>
						{#each summary.by_kind as row (row.kind)}
							<tr>
								<td><Chip text={row.kind} variant={clusterKindVariant(row.kind)} /></td>
								<td class="num">{fmt.n(row.clusters)}</td>
								<td class="num">{fmt.n(row.locations)}</td>
								<td class="num">{fmt.n(row.files)}</td>
								<td class="num">{fmt.n(row.duplicated_lines)}</td>
								<td class="num">{pct(row.ratio_bp)}</td>
								<td class="num">{fmt.n(row.removable_lines)}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
			<p class="muted note" data-testid="duplication-by-kind-note">
				Per-kind line unions are NOT additive across kinds: the same lines can belong to more than one kind
				(for example exact and normalized), so the per-kind figures overlap and must not be summed.
			</p>
		</section>

		<section class="section" data-testid="duplication-gate">
			<h3>Threshold gate</h3>
			{#if gate}
				<header class="section-head">
					<Chip text={gate.verdict ?? 'unknown'} variant={verdictVariant(gate.verdict)} />
					{#if gate.legacy}
						<Chip text="legacy gate" variant="muted" />
					{/if}
					{#if gate.metric}
						<span class="muted">metric <code>{gate.metric}</code></span>
					{/if}
				</header>
				{#if gate.legacy}
					<p class="muted note">
						Legacy gate payload: the verdict reflects the all-kinds union metric; exact + normalized is shown
						separately below.
					</p>
				{/if}
				{#if gate.verdict === 'indeterminate'}
					<Callout kind="gap" title="Gate verdict is indeterminate">
						{indeterminateLabel(gate.indeterminate_reason)}
					</Callout>
				{/if}
				<dl class="facts">
					<div>
						<dt>Threshold</dt>
						<dd>
							{pct(gate.threshold_bp)}
							{#if gate.threshold_bp !== null}<span class="muted">({fmt.n(gate.threshold_bp)} bp)</span>{/if}
						</dd>
					</div>
					<div>
						<dt>Threshold origin</dt>
						<dd>{originLabel(gate.threshold_origin)}</dd>
					</div>
					<div>
						<dt>Kinds</dt>
						<dd>{gate.kinds.length > 0 ? gate.kinds.join(', ') : '—'}</dd>
					</div>
					<div>
						<dt>Comparable to jscpd</dt>
						<dd>
							{boolLabel(gate.comparable_to_jscpd, 'yes', "no — not jscpd's metric")}
						</dd>
					</div>
					<div>
						<dt>Enforced</dt>
						<dd>
							{boolLabel(gate.enforced, 'yes', 'no — reported only, does not fail the job')}
						</dd>
					</div>
					{#if gate.basis}
						<div class="wide">
							<dt>Basis</dt>
							<dd>{gate.basis}</dd>
						</div>
					{/if}
				</dl>
				{#if gate.metrics.length > 0}
					<div class="table-wrap">
						<table data-testid="duplication-gate-metrics">
							<thead>
								<tr>
									<th>Metric</th>
									<th>Kinds</th>
									<th class="num">Value</th>
									<th>Verdict</th>
									<th>Advisory</th>
								</tr>
							</thead>
							<tbody>
								{#each gate.metrics as metric, index (index)}
									<tr>
										<td><code>{metric.id}</code></td>
										<td>{metric.kinds.length > 0 ? metric.kinds.join(', ') : '—'}</td>
										<td class="num">{pct(metric.value_bp)}</td>
										<td>
											<Chip text={metric.verdict ?? 'unknown'} variant={verdictVariant(metric.verdict)} />
										</td>
										<td>{metric.advisory ? 'advisory' : 'primary'}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{:else}
				<p class="muted note" data-testid="duplication-gate-absent">
					No threshold gate was configured for this report.
				</p>
			{/if}
		</section>

		<section class="section" data-testid="duplication-coverage">
			<h3>Coverage</h3>
			{#if !summary.coverage.reported}
				<p class="muted note">Coverage details were not reported in this payload.</p>
			{:else}
				<header class="section-head">
					<Chip
						text={summary.coverage.complete === null
							? 'complete: unknown'
							: summary.coverage.complete
								? 'file coverage complete'
								: 'file coverage incomplete'}
						variant={summary.coverage.complete === null ? 'muted' : summary.coverage.complete ? 'ok' : 'warn'}
					/>
					{#if summary.coverage.legacy}
						<Chip text="legacy coverage keys" variant="muted" />
					{/if}
				</header>
				<dl class="facts">
					<div>
						<dt>Files walked</dt>
						<dd>{fmt.n(summary.coverage.files_walked)}</dd>
					</div>
					<div>
						<dt>Files eligible</dt>
						<dd>{fmt.n(summary.coverage.files_eligible)}</dd>
					</div>
					<div>
						<dt>Outside scope</dt>
						<dd>{fmt.n(summary.coverage.files_outside_scope)}</dd>
					</div>
					<div>
						<dt>Files analysed</dt>
						<dd>{fmt.n(summary.coverage.files_analyzed)}</dd>
					</div>
				</dl>
				{#if summary.coverage.legacy}
					<p class="muted note">
						Legacy coverage fields mapped: <code>files_in_scope</code> to eligible,
						<code>files_skipped.outside_scope</code> to outside scope.
					</p>
				{/if}
				{#if summary.coverage.skipped.length > 0}
					<div class="table-wrap">
						<table data-testid="duplication-coverage-skipped">
							<thead>
								<tr>
									<th>Files skipped</th>
									<th class="num">Count</th>
								</tr>
							</thead>
							<tbody>
								{#each summary.coverage.skipped as row (row.key)}
									<tr>
										<td>{row.label} <code class="muted">{row.key}</code></td>
										<td class="num">{fmt.n(row.count)}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{:else}
					<p class="muted note">No skipped files were reported.</p>
				{/if}
				{#if summary.coverage.unsupported_extensions.length > 0}
					<div class="extensions" data-testid="duplication-unsupported-extensions">
						<span class="muted">Unsupported extensions:</span>
						{#each summary.coverage.unsupported_extensions as ext (ext.extension)}
							<span class="ext">
								<code>{ext.extension}</code> · {fmt.n(ext.files)} file{ext.files === 1 ? '' : 's'}
							</span>
						{/each}
					</div>
				{/if}
				{#if summary.complete !== null}
					<p class="muted note">
						Report complete: {boolLabel(summary.complete, 'yes', 'no — truncated')}.
					</p>
				{/if}
			{/if}
		</section>

		{#if showTruncation}
			<section class="section" data-testid="duplication-truncation">
				<h3>Truncation and sampling</h3>
				{#if summary.truncation_reasons.length > 0}
					<div class="reasons">
						<span class="muted">Reasons:</span>
						{#each summary.truncation_reasons as reason (reason)}
							<Chip text={reason} variant="warn" />
						{/each}
					</div>
				{:else if summary.truncated}
					<p class="muted note">Truncation reasons were not reported in this legacy payload.</p>
				{/if}
				{#if summary.truncation_details.length > 0}
					<div class="table-wrap">
						<table data-testid="duplication-truncation-details">
							<thead>
								<tr>
									<th>Reason</th>
									<th>Detail</th>
								</tr>
							</thead>
							<tbody>
								{#each summary.truncation_details as detail, index (index)}
									<tr>
										<td><code>{detail.reason}</code></td>
										<td>
											{#each detail.fields as field, fieldIndex (field.key)}
												<span class="field">
													<span class="muted">{field.label}</span> <b>{fmt.n(field.value)}</b>
												</span>{#if fieldIndex < detail.fields.length - 1}<span class="muted"> · </span>{/if}
											{/each}
											{#if detail.fields.length === 0}<span class="muted">—</span>{/if}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
				{#if summary.sampling.reported}
					<div class="sampling" data-testid="duplication-sampling">
						<Chip
							text={summary.sampling.exhaustive === null
								? 'sampling: unknown'
								: summary.sampling.exhaustive
									? 'sampling exhaustive'
									: 'sampling not exhaustive'}
							variant={summary.sampling.exhaustive === null
								? 'muted'
								: summary.sampling.exhaustive
									? 'ok'
									: 'warn'}
						/>
						<span class="metric">
							<b>{fmt.n(summary.sampling.seeds_attempted)}</b>
							<span class="muted">seeds attempted</span>
						</span>
						<span class="metric">
							<b>{fmt.n(summary.sampling.seeds_total)}</b>
							<span class="muted">seeds total</span>
						</span>
						<span class="metric">
							<b>{fmt.n(summary.sampling.seeds_unattempted)}</b>
							<span class="muted">unattempted</span>
						</span>
						{#if summary.sampling.legacy}
							<span class="muted">reconstructed from legacy unit counts</span>
						{/if}
					</div>
				{:else}
					<p class="muted note">Sampling accounting was not reported in this payload.</p>
				{/if}
				{#if summary.options.near_metric || summary.options.min_similarity_bp_lowered !== null}
					<p class="muted note">
						{#if summary.options.near_metric}Near metric: <code>{summary.options.near_metric}</code>.{/if}
						{#if summary.options.min_similarity_bp_lowered === true}
							The request lowered the near-similarity threshold below the default.
						{/if}
					</p>
				{/if}
				{#if summary.artifact}
					<p class="muted note" data-testid="duplication-artifact">
						Artifact: format <code>{summary.artifact.format ?? '—'}</code> · complete {boolLabel(
							summary.artifact.complete,
							'yes',
							'no',
						)} · {fmt.n(summary.artifact.clusters)} clusters, {fmt.n(summary.artifact.locations)} locations
						{#if summary.artifact.sha256}· sha256 <code>{summary.artifact.sha256.slice(0, 12)}…</code>{/if}
					</p>
				{/if}
			</section>
		{/if}

		<section class="section" data-testid="duplication-self-overlap">
			<h3>Self-overlap and flags</h3>
			{#if summary.cluster_flags_reported}
				<div class="flags-summary">
					<span class="metric">
						<b>{fmt.n(summary.same_file_clusters)}</b>
						<span class="muted">same-file clusters (of {fmt.n(shown)} shown)</span>
					</span>
					<span class="metric">
						<b>{fmt.n(summary.overlap_clusters)}</b>
						<span class="muted">clusters with overlapping lines</span>
					</span>
					<span class="metric">
						<b>{fmt.n(summary.actionable_clusters)}</b>
						<span class="muted">actionable clusters</span>
					</span>
				</div>
			{:else}
				<p class="muted note">
					Per-cluster overlap, role and actionability flags were not reported in this payload.
				</p>
			{/if}
			{#if summary.by_kind_detail.length > 0}
				<div class="table-wrap">
					<table data-testid="duplication-by-kind-detail">
						<thead>
							<tr>
								<th>Kind</th>
								<th>Granularity</th>
								<th>Role</th>
								<th class="num">Clusters</th>
								<th class="num">Locations</th>
								<th class="num">Files</th>
								<th class="num">Duplicated lines</th>
								<th class="num">Removable lines</th>
								<th class="num">Ratio</th>
							</tr>
						</thead>
						<tbody>
							{#each summary.by_kind_detail as row, index (index)}
								<tr>
									<td><Chip text={row.kind} variant={clusterKindVariant(row.kind)} /></td>
									<td>{row.granularity ?? '—'}</td>
									<td>{row.role ?? '—'}</td>
									<td class="num">{fmt.n(row.clusters)}</td>
									<td class="num">{fmt.n(row.locations)}</td>
									<td class="num">{fmt.n(row.files)}</td>
									<td class="num">{fmt.n(row.duplicated_lines)}</td>
									<td class="num">{fmt.n(row.removable_lines)}</td>
									<td class="num">{pct(row.ratio_bp)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>

		{#if shown === 0}
			<p class="empty" data-testid="duplication-empty">
				No duplicate code clusters were found across {fmt.n(summary.files)} files.
			</p>
		{:else}
			<ul class="clusters" aria-label="Duplicate code clusters">
				{#each summary.items as cluster, index (index)}
					<li class="cluster" data-testid="duplication-cluster">
						<header class="cluster-head">
							<Chip text={cluster.kind} variant={clusterKindVariant(cluster.kind)} />
							<Chip text={cluster.language} variant="tool" />
							{#if cluster.granularity}
								<Chip text={cluster.granularity} variant="muted" />
							{/if}
							{#if cluster.actionable !== null}
								<Chip
									text={cluster.actionable ? 'actionable' : 'non-actionable'}
									variant={cluster.actionable ? 'ok' : 'muted'}
								/>
							{/if}
							{#if cluster.same_file !== null}
								<Chip
									text={cluster.same_file ? 'same file' : 'cross-file'}
									variant={cluster.same_file ? 'warn' : 'muted'}
								/>
							{/if}
							{#if (cluster.overlap_lines ?? 0) > 0}
								<Chip text={`${fmt.n(cluster.overlap_lines)} overlap lines`} variant="warn" />
							{/if}
							<span class="metric similarity">
								<b>{formatSimilarity(cluster.similarity)}</b>
								<span class="muted">{cluster.similarity_metric ?? 'similarity'}</span>
							</span>
							{#if cluster.min_pairwise_similarity_bp !== null}
								<span class="metric">
									<b>{formatSimilarity(cluster.min_pairwise_similarity_bp)}</b>
									<span class="muted">min pairwise</span>
								</span>
							{/if}
							<span class="metric">
								<b>{fmt.n(cluster.tokens)}</b>
								<span class="muted">tokens</span>
							</span>
							<span class="metric">
								<b>{fmt.n(cluster.lines)}</b>
								<span class="muted">lines</span>
							</span>
						</header>
						{#if cluster.locations.length === 0}
							<p class="muted empty">No locations were reported for this cluster.</p>
						{:else}
							<ul class="locations" aria-label="Cluster locations">
								{#each cluster.locations as location, locIndex (locIndex)}
									<li>
										{#if location.role}
											<Chip text={location.role} variant="muted" />
										{/if}
										<code>{locationLabel(location)}</code>
										{#if location.symbol}<span class="muted"> · {location.symbol}</span>{/if}
									</li>
								{/each}
							</ul>
							{#if (cluster.locations_omitted ?? 0) > 0}
								<p class="muted note">
									{fmt.n(cluster.locations_omitted)} more location{cluster.locations_omitted === 1 ? '' : 's'}
									not shown.
								</p>
							{/if}
						{/if}
					</li>
				{/each}
			</ul>
			{#if hiddenCount > 0}
				<p class="muted note">
					{fmt.n(hiddenCount)} more cluster{hiddenCount === 1 ? '' : 's'} were omitted from this view; the raw JSON
					below carries the bounded report.
				</p>
			{/if}
		{/if}
	</div>
{/if}

<style>
	.dup {
		display: grid;
		gap: 14px;
		min-width: 0;
	}
	.empty {
		margin: 0;
	}
	.meta {
		margin: 0;
		font-size: 12.5px;
	}
	.meta code {
		font-family: var(--mono);
	}
	.section {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px;
		display: grid;
		gap: 10px;
		min-width: 0;
		background: var(--bg);
	}
	.section h3 {
		margin: 0;
		font-size: 13px;
		font-weight: 600;
	}
	.section-head {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		align-items: center;
		min-width: 0;
	}
	.table-wrap {
		overflow-x: auto;
		min-width: 0;
	}
	table {
		border-collapse: collapse;
		width: 100%;
		font-size: 12.5px;
	}
	th,
	td {
		padding: 5px 8px;
		text-align: left;
		border-bottom: 1px solid var(--line);
		white-space: nowrap;
	}
	th {
		font-weight: 600;
		color: var(--muted, inherit);
	}
	th.num,
	td.num {
		text-align: right;
		font-variant-numeric: tabular-nums;
	}
	.facts {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
		gap: 8px 14px;
		margin: 0;
	}
	.facts div {
		min-width: 0;
	}
	.facts .wide {
		grid-column: 1 / -1;
	}
	.facts dt {
		font-size: 11.5px;
		color: var(--muted, inherit);
	}
	.facts dd {
		margin: 0;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	.field b {
		font-family: var(--mono);
	}
	.reasons,
	.extensions,
	.sampling,
	.flags-summary {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		align-items: center;
		min-width: 0;
	}
	.ext {
		font-size: 12.5px;
	}
	.field {
		font-size: 12.5px;
	}
	.clusters {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 10px;
	}
	.cluster {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px;
		display: grid;
		gap: 8px;
		min-width: 0;
		background: var(--bg);
	}
	.cluster-head {
		display: flex;
		flex-wrap: wrap;
		gap: 8px 14px;
		align-items: center;
		min-width: 0;
	}
	.metric {
		display: inline-flex;
		align-items: baseline;
		gap: 5px;
		font-size: 12.5px;
		white-space: nowrap;
	}
	.metric b {
		font: 600 13px var(--mono);
		font-variant-numeric: tabular-nums;
	}
	.locations {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 4px;
		font-size: 12.5px;
		min-width: 0;
	}
	.locations li {
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.locations code {
		font-family: var(--mono);
		font-size: 12px;
	}
	.note {
		margin: 0;
	}
</style>
