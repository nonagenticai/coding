<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import { fmt } from '$lib/format';
	import type { SbomReportView } from './results';

	let { reports }: { reports: SbomReportView[] } = $props();
</script>

<section class="result-view" data-testid="sbom-result" aria-label="SBOM reports">
	<h3>Software bill of materials</h3>
	{#each reports as report, index (index)}
		<article class="report" data-testid="sbom-report">
			<header class="report-head">
				<h4>
					{report.source ? `${report.source} · ` : ''}{report.format}
					{#if report.spec_version}<span class="muted">v{report.spec_version}</span>{/if}
				</h4>
				{#if report.tool}<span class="muted">tool {report.tool}</span>{/if}
			</header>
			<p class="muted">
				{fmt.n(report.count)} component{report.count === 1 ? '' : 's'}
			</p>
			{#if report.truncated}
				<Callout kind="gap" title="SBOM components truncated">
					Only the first bounded components are carried; the count is the true total.
				</Callout>
			{/if}
			{#if report.components.length === 0}
				<p class="muted empty">No components were catalogued.</p>
			{:else}
				<ul class="plain-list" aria-label="SBOM components">
					{#each report.components as component, componentIndex (componentIndex)}
						<li>
							<span>
								<code>{component.name || '—'}{component.version ? `@${component.version}` : ''}</code>
								{#if component.kind}<span class="muted"> · {component.kind}</span>{/if}
								{#if component.licenses.length > 0}
									<span class="muted"> · {component.licenses.join(', ')}</span>
								{/if}
							</span>
							<span class="mono muted">{component.purl ?? ''}</span>
						</li>
					{/each}
				</ul>
			{/if}
		</article>
	{/each}
</section>

<style>
	.result-view,
	.report {
		display: grid;
		gap: 8px;
		min-width: 0;
	}
	h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	h4 {
		margin: 0;
		font: 600 13px/1.3 var(--cond);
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
	.plain-list code {
		font-family: var(--mono);
		font-size: 12px;
	}
	.empty {
		margin: 0;
	}
</style>
