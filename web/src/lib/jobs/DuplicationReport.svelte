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
</script>

{#if !report}
	<p class="muted empty">No duplication report was returned for this family.</p>
{:else}
	<div class="dup" data-testid="duplication-report">
		{#if summary.truncated}
			<Callout kind="gap" title="Duplication report truncated">
				The report hit an output cap and is incomplete: showing {fmt.n(shown)} of {fmt.n(summary.clusters)} clusters
				(up to 30 clusters and 10 locations per cluster). Run on a smaller tree or use the raw JSON below for the
				bounded data.
			</Callout>
		{/if}

		<div class="kpis">
			<Kpi label="Files analysed" value={fmt.n(summary.files)} note="source files read" />
			<Kpi label="Lines of code" value={fmt.n(summary.loc)} note="across those files" />
			<Kpi
				label="Duplicate clusters"
				value={fmt.n(summary.clusters)}
				note={hiddenCount > 0 ? `showing ${fmt.n(shown)} of ${fmt.n(summary.clusters)}` : 'grouped clones'}
			/>
			<Kpi label="Duplicated lines" value={fmt.n(summary.duplicated_lines)} note="deduplicated estimate" />
		</div>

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
							<span class="metric similarity">
								<b>{formatSimilarity(cluster.similarity)}</b>
								<span class="muted">similarity</span>
							</span>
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
										<code>{locationLabel(location)}</code>
										{#if location.symbol}<span class="muted"> · {location.symbol}</span>{/if}
									</li>
								{/each}
							</ul>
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
