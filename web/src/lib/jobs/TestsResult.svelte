<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import { fmt } from '$lib/format';
	import type { CoverageMetricView, TestsResultView } from './results';

	let { view }: { view: TestsResultView } = $props();

	function metricText(metric: CoverageMetricView | null): string {
		if (!metric) return '—';
		const percent =
			metric.percent === null ? '—' : `${metric.percent.toFixed(metric.percent % 1 === 0 ? 0 : 1)}%`;
		return `${fmt.n(metric.covered)} / ${fmt.n(metric.total)} (${percent})`;
	}
</script>

<section class="result-view" data-testid="tests-result" aria-label="Test results">
	{#if view.tests.length > 0}
		<div class="block">
			<h3>Tests</h3>
			<div class="reports">
				{#each view.tests as report, index (index)}
					<article class="report" data-testid="test-report">
						<header class="report-head">
							<h4>{report.check || `Test report ${index + 1}`}</h4>
							{#if report.source}<span class="muted">source {report.source}</span>{/if}
						</header>
						<dl class="kvs">
							<dt>Total</dt>
							<dd>{fmt.n(report.total)}</dd>
							<dt>Passed</dt>
							<dd>{fmt.n(report.passed)}</dd>
							<dt>Failed</dt>
							<dd>{fmt.n(report.failed)}</dd>
							<dt>Skipped</dt>
							<dd>{fmt.n(report.skipped)}</dd>
						</dl>
						{#if report.truncated}
							<Callout kind="gap" title="Test failures truncated">
								Only the first bounded failure entries are shown; the raw JSON carries the bounded list.
							</Callout>
						{/if}
						{#if report.failures.length > 0}
							<ul class="plain-list" aria-label="Failing tests">
								{#each report.failures as failure, failureIndex (failureIndex)}
									<li class="failure" data-testid="test-failure">
										<div class="failure-head">
											<code>{failure.name || 'test'}</code>
											{#if failure.path}<span class="mono muted">{failure.path}</span>{/if}
										</div>
										{#if failure.message}
											<pre class="code">{failure.message}</pre>
										{/if}
									</li>
								{/each}
							</ul>
						{/if}
					</article>
				{/each}
			</div>
		</div>
	{/if}

	{#if view.coverage}
		{const coverage = $derived(view.coverage)}
		<div class="block" data-testid="coverage-result">
			<h3>Coverage</h3>
			{#if !coverage.computed}
				<Callout kind="gap" title="Coverage not computed">
					{coverage.error ?? 'Coverage was requested but no readable report was produced.'}
				</Callout>
			{:else}
				<dl class="kvs">
					<dt>Lines</dt>
					<dd>{metricText(coverage.totals.lines)}</dd>
					<dt>Functions</dt>
					<dd>{metricText(coverage.totals.functions)}</dd>
					<dt>Branches</dt>
					<dd>{metricText(coverage.totals.branches)}</dd>
				</dl>
				{#if coverage.files_clipped}
					<Callout kind="gap" title="Coverage file list clipped">
						The per-file list was capped; totals still cover every parsed file.
					</Callout>
				{/if}
				{#if coverage.files.length > 0}
					<div class="scroll">
						<table class="coverage-table">
							<thead>
								<tr>
									<th>File</th>
									<th>Lines</th>
									<th>Functions</th>
									<th>Branches</th>
								</tr>
							</thead>
							<tbody>
								{#each coverage.files as file, index (index)}
									<tr>
										<td><code>{file.path || '—'}</code></td>
										<td>{metricText(file.lines)}</td>
										<td>{metricText(file.functions)}</td>
										<td>{metricText(file.branches)}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{/if}
		</div>
	{/if}

	{#if view.list_tests}
		{const list = $derived(view.list_tests)}
		<div class="block" data-testid="list-tests-result">
			<h3>Discovered tests</h3>
			<p class="muted">
				{list.check || 'lister'} · {fmt.n(list.count)} test{list.count === 1 ? '' : 's'}
				{#if list.source}· source {list.source}{/if}
			</p>
			{#if list.reason}
				<Callout kind="gap" title="Test discovery did not complete">{list.reason}</Callout>
			{/if}
			{#if list.truncated}
				<Callout kind="gap" title="Test list truncated">
					Only the first bounded names are carried; the counts describe the full discovery.
				</Callout>
			{/if}
			{#if list.names.length === 0}
				<p class="muted empty">No test names were returned.</p>
			{:else}
				<ul class="plain-list names" aria-label="Discovered test names">
					{#each list.names as name, index (index)}
						<li><code>{name}</code></li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}
</section>

<style>
	.result-view,
	.block,
	.reports {
		display: grid;
		gap: 10px;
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
		display: grid;
		gap: 8px;
		min-width: 0;
		background: var(--panel);
	}
	.report-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 10px;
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
	.failure {
		border: 1px solid var(--line-2);
		border-radius: 6px;
		padding: 8px 10px;
		display: grid;
		gap: 4px;
		min-width: 0;
		background: var(--bg);
	}
	.failure-head {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 10px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	pre {
		margin: 0;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	.scroll {
		overflow-x: auto;
		min-width: 0;
	}
	.coverage-table {
		border-collapse: collapse;
		font-size: 12px;
		width: 100%;
	}
	.coverage-table th,
	.coverage-table td {
		text-align: left;
		padding: 4px 8px;
		border-bottom: 1px solid var(--line-2);
		vertical-align: top;
		overflow-wrap: anywhere;
	}
	.names {
		max-height: 360px;
		overflow: auto;
	}
	.empty {
		margin: 0;
	}
</style>
