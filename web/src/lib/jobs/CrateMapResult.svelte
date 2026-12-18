<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import { fmt } from '$lib/format';
	import type { CrateMapReportView } from './results';

	let { reports }: { reports: CrateMapReportView[] } = $props();
</script>

<section class="result-view" data-testid="crate-map-result" aria-label="Crate map reports">
	<h3>PyPI → crate map</h3>
	{#each reports as report, index (index)}
		<article class="report" data-testid="crate-map-report">
			<header class="report-head">
				<h4>{report.source ? `${report.source} · ` : ''}map {report.map_version}</h4>
				<span class="muted">{fmt.n(report.count)} package{report.count === 1 ? '' : 's'}</span>
			</header>
			{#if report.truncated}
				<Callout kind="gap" title="Crate map truncated">
					Only the first bounded mappings are carried; the count is the true total.
				</Callout>
			{/if}
			{#if report.mapped.length > 0}
				<ul class="plain-list" aria-label="Mapped packages">
					{#each report.mapped as mapping, mappingIndex (mappingIndex)}
						<li>
							<span>
								<code>{mapping.pypi || '—'}{mapping.version ? `==${mapping.version}` : ''}</code>
								{#if mapping.dev}<span class="muted"> · dev</span>{/if}
								{#if mapping.note}<span class="muted"> · {mapping.note}</span>{/if}
							</span>
							<span>
								{#if mapping.crates.length > 0}
									crates <span class="mono">{mapping.crates.join(', ')}</span>
								{/if}
								{#if mapping.tools.length > 0}
									tools <span class="mono">{mapping.tools.join(', ')}</span>
								{/if}
							</span>
						</li>
					{/each}
				</ul>
			{:else}
				<p class="muted empty">No packages mapped to crates.</p>
			{/if}
			{#if report.unmapped.length > 0}
				<div class="unmapped">
					<h5>Unmapped packages ({report.unmapped.length})</h5>
					<p class="mono">{report.unmapped.join(', ')}</p>
				</div>
			{/if}
		</article>
	{/each}
</section>

<style>
	.result-view,
	.report,
	.unmapped {
		display: grid;
		gap: 8px;
		min-width: 0;
	}
	h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	h4,
	h5 {
		margin: 0;
		font-size: 13px;
	}
	.report {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px;
		background: var(--panel);
	}
	.report-head {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 10px;
		min-width: 0;
	}
	.plain-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 6px;
		font-size: 12.5px;
		min-width: 0;
	}
	.plain-list li {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: 4px 12px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.plain-list code,
	.unmapped p {
		font-family: var(--mono);
		font-size: 12px;
	}
	.unmapped p {
		margin: 0;
		overflow-wrap: anywhere;
	}
	.empty {
		margin: 0;
	}
</style>
