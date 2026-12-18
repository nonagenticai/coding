<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Kpi from '$lib/ui/Kpi.svelte';
	import { fmt } from '$lib/format';
	import type { DuplicationReport } from '$lib/api/types';
	import { clusterKindVariant, formatSimilarity, locationLabel, normalizeDuplicationReport } from './results';
	import type { NormalizedTruncationDetail } from './results';

	let { report }: { report: DuplicationReport | null | undefined } = $props();
	const summary = $derived(normalizeDuplicationReport(report));
	const shown = $derived(summary.items.length);
	const hiddenCount = $derived(Math.max(0, summary.clusters - shown));
	const gate = $derived(summary.gate);
	const mode = $derived(summary.mode);
	const discovery = $derived(summary.discovery);
	const delivery = $derived(summary.delivery);
	/** Contract `/6` payloads carry mode/discovery/delivery; `/5` has none of them. */
	const hasDiscoveryContract = $derived(mode !== null || discovery !== null || delivery !== null);
	const discoveryIncomplete = $derived(discovery?.complete === false);
	const budgetExhausted = $derived(discovery?.budget_exhausted === true);
	const discoveryDetails = $derived(
		summary.truncation_details.filter((detail) => detail.scope === 'discovery'),
	);
	const deliveryDetails = $derived(
		summary.truncation_details.filter((detail) => detail.scope === 'delivery'),
	);
	const unscopedDetails = $derived(
		summary.truncation_details.filter(
			(detail) => detail.scope !== 'discovery' && detail.scope !== 'delivery',
		),
	);
	const deliveryTruncated = $derived(
		delivery !== null &&
			(delivery.complete === false ||
				(delivery.clusters_omitted ?? 0) > 0 ||
				(delivery.items_omitted ?? 0) > 0 ||
				deliveryDetails.length > 0),
	);
	const showTruncation = $derived(
		summary.truncated ||
			summary.truncation_reasons.length > 0 ||
			summary.truncation_details.length > 0 ||
			summary.items_omitted !== null ||
			summary.sampling.reported ||
			discoveryIncomplete ||
			budgetExhausted ||
			deliveryTruncated,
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

	function discoveryIncompleteLabel(budget: boolean): string {
		return budget
			? 'An explicit budget stopped discovery, so the duplication census is a resumable partial and cannot support a gate verdict.'
			: 'Discovery is incomplete, so the duplication census cannot support a gate verdict.';
	}

	function indeterminateLabel(
		reason: string | null,
		discoveryComplete: boolean | null = null,
		budget: boolean = false,
	): string {
		if (reason === 'clustering_truncated')
			return 'Clustering or coverage was truncated, so the cluster set is incomplete.';
		if (reason === 'no_primary_metric') return 'No primary (exact + normalized) metric could be evaluated.';
		if (
			reason === 'discovery_incomplete' ||
			reason === 'discovery_truncated' ||
			reason === 'discovery_budget_exhausted' ||
			reason === 'budget_exhausted'
		) {
			return discoveryIncompleteLabel(budget);
		}
		if (reason) return reason;
		if (discoveryComplete === false) return discoveryIncompleteLabel(budget);
		return '';
	}

	function boolLabel(value: boolean | null, yes: string, no: string): string {
		if (value === null) return '—';
		return value ? yes : no;
	}

	function stageLabel(complete: boolean | null): string {
		if (complete === null) return 'unknown';
		return complete ? 'complete' : 'incomplete';
	}

	function stageVariant(complete: boolean | null): 'ok' | 'warn' | 'muted' {
		if (complete === null) return 'muted';
		return complete ? 'ok' : 'warn';
	}

	function deliveryLabel(complete: boolean | null): string {
		if (complete === null) return 'delivery: unknown';
		return complete ? 'delivery complete' : 'delivery truncated';
	}

	function deliveryVariant(complete: boolean | null): 'ok' | 'warn' | 'muted' {
		if (complete === null) return 'muted';
		return complete ? 'ok' : 'warn';
	}
</script>

{#snippet truncationTable(details: NormalizedTruncationDetail[], testId: string)}
	<div class="table-wrap">
		<table data-testid={testId}>
			<thead>
				<tr>
					<th>Reason</th>
					<th>Detail</th>
				</tr>
			</thead>
			<tbody>
				{#each details as detail, index (index)}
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
{/snippet}

{#if !report}
	<p class="muted empty">No duplication report was returned for this family.</p>
{:else}
	<div class="dup" data-testid="duplication-report">
		{#if hasDiscoveryContract}
			{#if discoveryIncomplete}
				<Callout kind="gap" title="Duplication discovery incomplete">
					Discovery did not complete{budgetExhausted ? ' (budget exhausted)' : ''}: showing {fmt.n(shown)} of
					{fmt.n(summary.clusters)} clusters
					{#if summary.truncation_reasons.length > 0}
						({summary.truncation_reasons.join(', ')})
					{/if}. The census guarantee does not hold and any threshold gate is indeterminate.
				</Callout>
			{:else if deliveryTruncated || (summary.truncated && discovery?.complete === true)}
				<Callout kind="gap" title="Delivery truncated (discovery complete)">
					Discovery is complete and metrics are computed over the full discovered set; delivery retention
					reduced the returned output to {fmt.n(shown)} of {fmt.n(summary.clusters)} clusters
					{#if summary.truncation_reasons.length > 0}
						({summary.truncation_reasons.join(', ')})
					{/if}. Use the raw JSON or artifact below for the retained data.
				</Callout>
			{:else if summary.truncated}
				<Callout kind="gap" title="Duplication report truncated">
					Showing {fmt.n(shown)} of {fmt.n(summary.clusters)} clusters
					{#if summary.truncation_reasons.length > 0}
						({summary.truncation_reasons.join(', ')})
					{/if}. Use the raw JSON below for the bounded data.
				</Callout>
			{/if}
		{:else if summary.truncated}
			<Callout kind="gap" title="Duplication report truncated">
				The report hit an output or analysis cap and is incomplete: showing {fmt.n(shown)} of {fmt.n(
					summary.clusters,
				)} clusters
				{#if summary.truncation_reasons.length > 0}
					({summary.truncation_reasons.join(', ')})
				{/if}. Run on a smaller tree or use the raw JSON below for the bounded data.
			</Callout>
		{/if}

		{#if summary.engine || mode}
			<p class="meta muted" data-testid="duplication-engine">
				{#if summary.engine}
					Engine:
					<code>{summary.engine.name ?? '—'} {summary.engine.version ?? ''}</code>
					{#if summary.engine.contract}
						· contract <code>{summary.engine.contract}</code>
					{/if}
				{/if}
				{#if mode}
					{#if summary.engine}·
					{/if}
					<span data-testid="duplication-mode">
						mode <Chip text={mode} variant={mode === 'exhaustive' ? 'accent' : 'muted'} />
					</span>
				{/if}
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

		{#if discovery}
			<section class="section" data-testid="duplication-discovery">
				<h3>Discovery completeness</h3>
				<header class="section-head">
					<span data-testid="duplication-discovery-status">
						<Chip
							text={discovery.complete === null
								? 'discovery: unknown'
								: discovery.complete
									? 'discovery complete'
									: 'discovery incomplete'}
							variant={discovery.complete === null ? 'muted' : discovery.complete ? 'ok' : 'warn'}
						/>
					</span>
					{#if discovery.budget_exhausted === true}
						<span data-testid="duplication-discovery-budget">
							<Chip text="budget exhausted" variant="warn" />
						</span>
					{/if}
					{#if mode}
						<Chip text={`mode: ${mode}`} variant={mode === 'exhaustive' ? 'accent' : 'muted'} />
					{/if}
				</header>
				{#if discovery.complete === false}
					<Callout
						kind="gap"
						title={budgetExhausted ? 'Discovery stopped at a budget' : 'Discovery incomplete'}
					>
						{#if budgetExhausted}
							An explicit verification budget stopped discovery. The result is a deterministic partial;
							re-submit the same request with the cursor below to continue without omitted or duplicate pairs.
						{:else}
							Discovery did not finish, so the duplication census is incomplete and any threshold gate is
							indeterminate.
						{/if}
					</Callout>
				{/if}
				{#if discovery.cursor}
					<p class="cursor" data-testid="duplication-discovery-cursor">
						<span class="muted">Resume cursor</span> <code>{discovery.cursor}</code>
					</p>
				{/if}
				<div class="table-wrap">
					<table data-testid="duplication-discovery-stages">
						<thead>
							<tr>
								<th>Stage</th>
								<th>Status</th>
								<th>Counts</th>
							</tr>
						</thead>
						<tbody>
							<tr data-testid="duplication-discovery-enumeration">
								<td>Enumeration</td>
								<td>
									<Chip
										text={stageLabel(discovery.enumeration.complete)}
										variant={stageVariant(discovery.enumeration.complete)}
									/>
								</td>
								<td>
									<div class="stage-counts">
										<span class="metric">
											<b>{fmt.n(discovery.enumeration.units_total)}</b>
											<span class="muted">units total</span>
										</span>
										<span class="metric">
											<b>{fmt.n(discovery.enumeration.units_eligible)}</b>
											<span class="muted">eligible</span>
										</span>
										<span class="metric">
											<b>{fmt.n(discovery.enumeration.units_represented)}</b>
											<span class="muted">represented</span>
										</span>
										<span class="metric">
											<b>{fmt.n(discovery.enumeration.units_unrepresentable)}</b>
											<span class="muted">unrepresentable</span>
										</span>
									</div>
								</td>
							</tr>
							<tr data-testid="duplication-discovery-representation">
								<td>Representation</td>
								<td>
									<Chip
										text={stageLabel(discovery.representation.complete)}
										variant={stageVariant(discovery.representation.complete)}
									/>
								</td>
								<td>
									<div class="stage-counts">
										<span class="metric">
											<b>{fmt.n(discovery.representation.units_with_complete_shingles)}</b>
											<span class="muted">units with complete shingles</span>
										</span>
										<span class="metric">
											<b>{fmt.n(discovery.representation.shingles_total)}</b>
											<span class="muted">shingles total</span>
										</span>
									</div>
								</td>
							</tr>
							<tr data-testid="duplication-discovery-candidates">
								<td>Candidates</td>
								<td>
									<Chip
										text={stageLabel(discovery.candidates.complete)}
										variant={stageVariant(discovery.candidates.complete)}
									/>
								</td>
								<td>
									<div class="stage-counts">
										<span class="metric">
											<b>{fmt.n(discovery.candidates.candidate_pairs)}</b>
											<span class="muted">candidate pairs</span>
										</span>
									</div>
								</td>
							</tr>
							<tr data-testid="duplication-discovery-verification">
								<td>Verification</td>
								<td>
									<Chip
										text={stageLabel(discovery.verification.complete)}
										variant={stageVariant(discovery.verification.complete)}
									/>
								</td>
								<td>
									<div class="stage-counts">
										<span class="metric">
											<b>{fmt.n(discovery.verification.pairs_verified)}</b>
											<span class="muted">pairs verified</span>
										</span>
										<span class="metric">
											<b>{fmt.n(discovery.verification.pairs_remaining)}</b>
											<span class="muted">pairs remaining</span>
										</span>
									</div>
								</td>
							</tr>
							<tr data-testid="duplication-discovery-clustering">
								<td>Clustering</td>
								<td>
									<Chip
										text={stageLabel(discovery.clustering.complete)}
										variant={stageVariant(discovery.clustering.complete)}
									/>
								</td>
								<td>
									<div class="stage-counts">
										<span class="metric">
											<b>{fmt.n(discovery.clustering.clusters_derived)}</b>
											<span class="muted">clusters derived</span>
										</span>
									</div>
								</td>
							</tr>
						</tbody>
					</table>
				</div>
			</section>
		{/if}

		{#if delivery}
			<section class="section" data-testid="duplication-delivery">
				<h3>Delivery retention</h3>
				<header class="section-head">
					<span data-testid="duplication-delivery-status">
						<Chip text={deliveryLabel(delivery.complete)} variant={deliveryVariant(delivery.complete)} />
					</span>
					{#if deliveryTruncated && delivery.complete !== false}
						<Chip text="delivery truncated" variant="warn" />
					{/if}
				</header>
				<dl class="facts">
					<div>
						<dt>Clusters retained</dt>
						<dd>{fmt.n(delivery.clusters_retained)}</dd>
					</div>
					<div>
						<dt>Clusters omitted</dt>
						<dd>{fmt.n(delivery.clusters_omitted)}</dd>
					</div>
					<div>
						<dt>Items returned</dt>
						<dd>{fmt.n(delivery.items_returned)}</dd>
					</div>
					<div>
						<dt>Items omitted</dt>
						<dd>{fmt.n(delivery.items_omitted)}</dd>
					</div>
				</dl>
				{#if deliveryTruncated}
					<Callout kind="gap" title="Delivery truncated (discovery separate)">
						Output retention omitted clusters or items from the returned list. Discovery completeness is
						unaffected and the gate is computed over the complete discovered set.
					</Callout>
				{/if}
				<p class="muted note">
					Delivery retention is separate from discovery: omitted clusters or items never make discovery
					incomplete.
				</p>
			</section>
		{/if}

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
						{indeterminateLabel(gate.indeterminate_reason, discovery?.complete ?? null, budgetExhausted)}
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
				{#if unscopedDetails.length > 0}
					{@render truncationTable(unscopedDetails, 'duplication-truncation-details')}
				{/if}
				{#if discoveryDetails.length > 0}
					<div class="detail-group" data-testid="duplication-truncation-discovery">
						<h4>Discovery truncation</h4>
						<p class="muted note">Caps or budgets that limit the census; these make discovery incomplete.</p>
						{@render truncationTable(discoveryDetails, 'duplication-truncation-discovery-details')}
					</div>
				{/if}
				{#if deliveryDetails.length > 0}
					<div class="detail-group" data-testid="duplication-truncation-delivery">
						<h4>Delivery truncation</h4>
						<p class="muted note">
							Output retention limits only; discovery stays complete and metrics/gate are unaffected.
						</p>
						{@render truncationTable(deliveryDetails, 'duplication-truncation-delivery-details')}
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
	.cursor {
		margin: 0;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	.cursor code {
		font-family: var(--mono);
	}
	.stage-counts {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 12px;
		align-items: baseline;
		white-space: normal;
	}
	.detail-group {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.detail-group h4 {
		margin: 0;
		font-size: 12.5px;
		font-weight: 600;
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
