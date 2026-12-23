<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { fmt } from '$lib/format';
	import type { ParityResultsView } from './results';

	let { view }: { view: ParityResultsView } = $props();

	function statusVariant(status: string): 'ok' | 'err' | 'warn' | 'muted' {
		if (status === 'equal' || status === 'passed') return 'ok';
		if (status === 'differ' || status === 'missing' || status === 'error' || status === 'failed') {
			return 'err';
		}
		if (status === 'extra' || status === 'not_declared' || status === 'not_named') return 'warn';
		return 'muted';
	}

	function valueLabel(value: string | null): string {
		return value === null ? '(absent)' : value;
	}
</script>

<section class="result-view" data-testid="parity-result" aria-label="Parity comparison">
	{#if view.openapi}
		{const report = $derived(view.openapi)}
		<article class="report" data-testid="parity-openapi">
			<header class="report-head">
				<h4>OpenAPI parity</h4>
				<Chip text={report.mode || 'openapi'} variant="tool" />
				{#if report.target}<span class="muted">target {report.target}</span>{/if}
			</header>
			{#if report.sources.length > 0}
				<p class="muted">Sources: {report.sources.join(', ')}</p>
			{/if}
			<dl class="kvs">
				<dt>Routes</dt>
				<dd>{fmt.n(report.counts.routes)}</dd>
				<dt>Equal</dt>
				<dd>{fmt.n(report.counts.equal)}</dd>
				<dt>Differ</dt>
				<dd>{fmt.n(report.counts.differ)}</dd>
				<dt>Missing</dt>
				<dd>{fmt.n(report.counts.missing)}</dd>
				<dt>Extra</dt>
				<dd>{fmt.n(report.counts.extra)}</dd>
			</dl>
			{#if report.truncated}
				<Callout kind="gap" title="Parity report truncated">
					Only the first bounded routes/differences are carried; counts describe the whole comparison.
				</Callout>
			{/if}
			{#if report.errors.length > 0}
				<Callout kind="err" title="Parity errors">{report.errors.join(' · ')}</Callout>
			{/if}
			{#if report.routes.length > 0}
				<ul class="plain-list" aria-label="Compared routes">
					{#each report.routes as route, index (index)}
						<li class="entry">
							<div class="entry-head">
								<Chip text={route.status} variant={statusVariant(route.status)} />
								<code>{route.method} {route.path}</code>
								{#if route.against.length > 0}
									<span class="muted">against {route.against.join(', ')}</span>
								{/if}
							</div>
							{#if route.error}
								<p class="muted">Error: {route.error}</p>
							{/if}
							{#if route.differences.length > 0}
								<ul class="diff-list" aria-label="Route differences">
									{#each route.differences as diff, diffIndex (diffIndex)}
										<li>
											<code>{diff.pointer || '—'}</code>
											<span class="muted"> ({diff.source})</span>
											<span>
												expected <code>{valueLabel(diff.expected)}</code> · actual
												<code>{valueLabel(diff.actual)}</code>
											</span>
										</li>
									{/each}
								</ul>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
			{#if report.extra.length > 0}
				<div class="sub-block">
					<h5>Extra routes ({report.extra.length})</h5>
					<ul class="plain-list">
						{#each report.extra as route, index (index)}
							<li><code>{route.method} {route.path}</code></li>
						{/each}
					</ul>
				</div>
			{/if}
		</article>
	{/if}

	{#if view.schema}
		{const report = $derived(view.schema)}
		<article class="report" data-testid="parity-schema">
			<header class="report-head">
				<h4>Database schema parity</h4>
				<Chip
					text={report.computed ? (report.equal ? 'equal' : 'differ') : 'not computed'}
					variant={report.computed ? (report.equal ? 'ok' : 'err') : 'warn'}
				/>
				{#if report.target}<span class="muted">target {report.target}</span>{/if}
			</header>
			{#if report.sources.length > 0}
				<p class="muted">Sources: {report.sources.join(', ')}</p>
			{/if}
			{#if !report.computed}
				<Callout kind="gap" title="Schema parity did not compute">
					{report.reason ?? 'The comparison did not compute a diff.'}
				</Callout>
			{:else if report.vacuous}
				<Callout kind="gap" title="Schema parity is vacuous">
					No comparable objects were found
					{#if report.vacuous_sources.length > 0}in {report.vacuous_sources.join(', ')}{/if}.
				</Callout>
			{/if}
			<dl class="kvs">
				<dt>Objects</dt>
				<dd>{fmt.n(report.counts.objects)}</dd>
				<dt>Equal</dt>
				<dd>{fmt.n(report.counts.equal)}</dd>
				<dt>Differ</dt>
				<dd>{fmt.n(report.counts.differ)}</dd>
				<dt>Missing</dt>
				<dd>{fmt.n(report.counts.missing)}</dd>
				<dt>Extra</dt>
				<dd>{fmt.n(report.counts.extra)}</dd>
			</dl>
			{#if report.truncated}
				<Callout kind="gap" title="Schema parity report truncated">
					Only the first bounded objects/differences are carried; counts describe the whole comparison.
				</Callout>
			{/if}
			{#if report.errors.length > 0}
				<Callout kind="err" title="Schema parity errors">{report.errors.join(' · ')}</Callout>
			{/if}
			{#if report.objects.length > 0}
				<ul class="plain-list" aria-label="Compared schema objects">
					{#each report.objects as object, index (index)}
						<li class="entry">
							<div class="entry-head">
								<Chip text={object.status} variant={statusVariant(object.status)} />
								<code>{object.kind} {object.name}</code>
								{#if object.against.length > 0}
									<span class="muted">against {object.against.join(', ')}</span>
								{/if}
							</div>
							{#if object.differences.length > 0}
								<ul class="diff-list" aria-label="Object differences">
									{#each object.differences as diff, diffIndex (diffIndex)}
										<li>
											<code>{diff.pointer || '—'}</code>
											<span class="muted"> ({diff.source})</span>
											<span>
												expected <code>{valueLabel(diff.expected)}</code> · actual
												<code>{valueLabel(diff.actual)}</code>
											</span>
										</li>
									{/each}
								</ul>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</article>
	{/if}

	{#if view.behaviour}
		{const report = $derived(view.behaviour)}
		<article class="report" data-testid="parity-behaviour">
			<header class="report-head">
				<h4>Behaviour parity</h4>
				<Chip
					text={report.computed ? (report.equal ? 'equal' : 'differ') : 'not computed'}
					variant={report.computed ? (report.equal ? 'ok' : 'err') : 'warn'}
				/>
				{#if report.target}<span class="muted">target {report.target}</span>{/if}
			</header>
			{#if report.sources.length > 0}
				<p class="muted">Sources: {report.sources.join(', ')}</p>
			{/if}
			{#if !report.computed}
				<Callout kind="gap" title="Behaviour parity did not compute">
					{report.reason ?? 'The replay did not complete.'}
				</Callout>
			{/if}
			<dl class="kvs">
				<dt>Cases</dt>
				<dd>{fmt.n(report.counts.cases)}</dd>
				<dt>Equal</dt>
				<dd>{fmt.n(report.counts.equal)}</dd>
				<dt>Differ</dt>
				<dd>{fmt.n(report.counts.differ)}</dd>
				<dt>Error</dt>
				<dd>{fmt.n(report.counts.error)}</dd>
			</dl>
			{#if report.truncated}
				<Callout kind="gap" title="Behaviour parity report truncated">
					Differences or errors were capped; every case is still listed.
				</Callout>
			{/if}
			{#if report.errors.length > 0}
				<Callout kind="err" title="Behaviour parity errors">{report.errors.join(' · ')}</Callout>
			{/if}
			{#if report.cases.length > 0}
				<ul class="plain-list" aria-label="Behaviour cases">
					{#each report.cases as item, index (index)}
						<li class="entry">
							<div class="entry-head">
								<Chip text={item.status} variant={statusVariant(item.status)} />
								<code>{item.name || `case ${index + 1}`}</code>
							</div>
							{#if item.sides.length > 0}
								<ul class="diff-list" aria-label="Case sides">
									{#each item.sides as side, sideIndex (sideIndex)}
										<li>
											<span class="mono">{side.source || 'side'}</span>
											<span class="muted"> ({side.kind || 'side'})</span>
											{#if side.exit_code !== null}<span> exit {side.exit_code}</span>{/if}
											{#if side.status_code !== null}<span> HTTP {side.status_code}</span>{/if}
											{#if side.stdout_truncated}<span class="muted"> stdout truncated</span>{/if}
											{#if side.stderr_truncated}<span class="muted"> stderr truncated</span>{/if}
											{#if side.error}<span class="error-text"> · {side.error}</span>{/if}
										</li>
									{/each}
								</ul>
							{/if}
							{#if item.differences.length > 0}
								<ul class="diff-list" aria-label="Case differences">
									{#each item.differences as diff, diffIndex (diffIndex)}
										<li>
											<code>{diff.pointer || '—'}</code>
											<span class="muted"> ({diff.source})</span>
											<span>
												expected <code>{valueLabel(diff.expected)}</code> · actual
												<code>{valueLabel(diff.actual)}</code>
											</span>
										</li>
									{/each}
								</ul>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</article>
	{/if}
</section>

<style>
	.result-view,
	.report,
	.sub-block {
		display: grid;
		gap: 10px;
		min-width: 0;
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
	.report-head,
	.entry-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 5px 10px;
		min-width: 0;
	}
	.plain-list,
	.diff-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 6px;
		font-size: 12.5px;
		min-width: 0;
	}
	.entry {
		border: 1px solid var(--line-2);
		border-radius: 6px;
		padding: 8px 10px;
		display: grid;
		gap: 5px;
		min-width: 0;
		background: var(--bg);
	}
	.diff-list {
		font-size: 12px;
		padding-left: 10px;
	}
	.diff-list li {
		overflow-wrap: anywhere;
	}
	code {
		font-family: var(--mono);
		font-size: 11.5px;
	}
	.error-text {
		color: var(--err);
	}
	.plain-list p {
		margin: 0;
	}
</style>
