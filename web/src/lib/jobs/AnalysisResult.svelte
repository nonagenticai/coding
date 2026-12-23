<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Status from '$lib/ui/Status.svelte';
	import { fmt } from '$lib/format';
	import { formatDurationMs } from '$lib/helpers';
	import type { AnalysisReport, Capabilities, FindingItem } from '$lib/api/types';
	import DuplicationReport from './DuplicationReport.svelte';
	import { familyStatusLabel, supportedLanguages } from './results';

	let {
		analysis,
		capabilities = null,
	}: {
		analysis: AnalysisReport[];
		capabilities?: Capabilities | null;
	} = $props();

	function findingsCount(count: number | undefined, items: FindingItem[] | undefined): string {
		if (typeof count === 'number') return fmt.n(count);
		return fmt.n(items?.length ?? 0);
	}
</script>

{#if analysis.length === 0}
	<p class="muted empty">No analysis reports were returned.</p>
{:else}
	<div class="analysis" data-testid="analysis-result">
		{#each analysis as sourceReport, sourceIndex (sourceIndex)}
			<section class="source-report" aria-label="Analysis source {sourceReport.source ?? sourceIndex + 1}">
				<header class="source-head">
					{#if sourceReport.source}
						<h3>{sourceReport.source}</h3>
					{/if}
					<div class="row">
						<span class="label">Detected ecosystem</span>
						<Chip text={sourceReport.ecosystem || 'unknown'} variant="accent" />
					</div>
				</header>

				{#if !Array.isArray(sourceReport.families) || sourceReport.families.length === 0}
					<p class="muted empty">No families were reported for this source.</p>
				{:else}
					{#each sourceReport.families as family, familyIndex (familyIndex)}
						{const languages = $derived(supportedLanguages(capabilities, family.family))}
						<article class="family" data-testid="analysis-family">
							<header class="family-head">
								<h4>{family.family}</h4>
								<Status word={family.status ?? ''} label={familyStatusLabel(family.status)} />
								{#if typeof family.duration_ms === 'number'}
									<span class="muted duration">{formatDurationMs(family.duration_ms)}</span>
								{/if}
							</header>

							{#if family.reason}
								<Callout
									kind={family.status === 'failed' ? 'err' : 'gap'}
									title={family.status === 'failed' ? 'Family failed' : 'Family did not run'}
								>
									{family.reason}
								</Callout>
							{/if}

							{#if languages.length > 0}
								<p class="muted supported" data-testid="supported-languages">
									Supported languages: {languages.join(', ')}
								</p>
							{/if}

							{#if family.family === 'duplication'}
								<DuplicationReport report={family.duplication} />
							{:else if family.family === 'structure' && family.structure}
								{const structure = $derived(family.structure)}
								<dl class="kvs">
									<dt>Files</dt>
									<dd>{fmt.n(structure.files)}</dd>
									<dt>Symbols</dt>
									<dd>{fmt.n(structure.symbols)}</dd>
									<dt>Lines of code</dt>
									<dd>{fmt.n(structure.loc)}</dd>
								</dl>
								{#if structure.languages && Object.keys(structure.languages).length > 0}
									<p class="muted">
										Languages:
										{Object.entries(structure.languages)
											.map(([name, count]) => `${name} (${fmt.n(count)})`)
											.join(', ')}
									</p>
								{/if}
								{#if structure.truncated}
									<Callout kind="gap" title="Structure report truncated">
										A file or language cap cut the walk short.
									</Callout>
								{/if}
							{:else if family.family === 'complexity' && family.complexity}
								{const complexity = $derived(family.complexity)}
								<dl class="kvs">
									<dt>Functions analysed</dt>
									<dd>{fmt.n(complexity.functions)}</dd>
								</dl>
								{#if complexity.truncated}
									<Callout kind="gap" title="Complexity report truncated">
										A function or top-list cap cut the report short.
									</Callout>
								{/if}
								{#if Array.isArray(complexity.top) && complexity.top.length > 0}
									<ul class="plain-list" aria-label="Highest complexity functions">
										{#each complexity.top as item, index (index)}
											<li>
												<span>
													<code>{item.path ?? '—'}:{item.line ?? '—'}</code>
													<span class="muted"> · {item.name ?? '—'}{item.kind ? ` (${item.kind})` : ''}</span>
												</span>
												<span class="mono">complexity {fmt.n(item.complexity)}</span>
											</li>
										{/each}
									</ul>
								{/if}
							{:else if family.family === 'dependency' && family.dependencies}
								{const deps = $derived(family.dependencies)}
								<dl class="kvs">
									<dt>Ecosystem</dt>
									<dd>{deps.ecosystem ?? '—'}</dd>
									<dt>Dependencies</dt>
									<dd>{fmt.n(deps.count)}</dd>
									{#if Array.isArray(deps.sources) && deps.sources.length > 0}
										<dt>Manifests</dt>
										<dd class="mono">{deps.sources.join(', ')}</dd>
									{/if}
								</dl>
								{#if deps.truncated}
									<Callout kind="gap" title="Dependency inventory truncated">
										Showing the first bounded entries; the raw JSON carries the full bounded list.
									</Callout>
								{/if}
								{#if Array.isArray(deps.items) && deps.items.length > 0}
									<ul class="plain-list" aria-label="Dependency inventory">
										{#each deps.items as item, index (index)}
											<li>
												<span>
													<code>{item.name ?? '—'}{item.version ? `@${item.version}` : ''}</code>
													<span class="muted"> · {item.kind ?? 'dependency'}</span>
												</span>
												<span class="mono muted">{item.path ?? ''}</span>
											</li>
										{/each}
									</ul>
								{/if}
							{:else if family.findings}
								{const findings = $derived(family.findings)}
								<p class="muted">
									Findings: {findingsCount(findings.count, findings.items)}
									{#if findings.truncated}
										(truncated){/if}
								</p>
								{#if findings.truncated}
									<Callout kind="gap" title="Findings truncated">
										Only the first bounded findings are shown; the raw JSON carries the bounded list.
									</Callout>
								{/if}
								{#if Array.isArray(findings.items) && findings.items.length > 0}
									<ul class="plain-list" aria-label="Findings">
										{#each findings.items as finding, index (index)}
											<li>
												<span>
													{#if finding.severity}
														<Chip
															text={finding.severity}
															variant={finding.severity === 'high'
																? 'err'
																: finding.severity === 'medium'
																	? 'warn'
																	: 'muted'}
														/>
													{/if}
													{finding.title ?? finding.id ?? 'Finding'}
													<span class="muted"> · {finding.id ?? ''}</span>
												</span>
												<span class="mono muted">
													{finding.path ?? ''}{#if typeof finding.line === 'number'}:{finding.line}{/if}
												</span>
											</li>
										{/each}
									</ul>
								{/if}
							{:else if family.status === 'ran'}
								<p class="muted empty">
									The {family.family} family ran; no summary view is available for its shape — see the raw JSON
									below.
								</p>
							{/if}
						</article>
					{/each}
				{/if}
			</section>
		{/each}
	</div>
{/if}

<style>
	.analysis {
		display: grid;
		gap: 18px;
		min-width: 0;
	}
	.source-report {
		display: grid;
		gap: 12px;
		min-width: 0;
	}
	.source-head {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.source-head h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	.family {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 14px;
		display: grid;
		gap: 10px;
		min-width: 0;
		background: var(--panel);
	}
	.family-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px 12px;
		min-width: 0;
	}
	.family-head h4 {
		margin: 0;
		font: 600 14px/1.3 var(--cond);
		letter-spacing: 0.01em;
	}
	.duration {
		font-size: 12px;
	}
	.supported {
		margin: 0;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	.empty {
		margin: 0;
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
</style>
