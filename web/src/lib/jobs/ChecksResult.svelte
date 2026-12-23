<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Status from '$lib/ui/Status.svelte';
	import { fmt } from '$lib/format';
	import { formatDurationMs } from '$lib/helpers';
	import type { CheckResult } from '$lib/api/types';

	let { checks }: { checks: CheckResult[] } = $props();

	function statusVariant(text: string | undefined): 'ok' | 'err' | 'warn' | 'muted' {
		if (text === 'passed') return 'ok';
		if (text === 'failed') return 'err';
		if (text === 'unavailable') return 'warn';
		return 'muted';
	}

	function severityVariant(severity: string | undefined): 'err' | 'warn' | 'muted' {
		if (severity === 'high' || severity === 'critical') return 'err';
		if (severity === 'medium') return 'warn';
		return 'muted';
	}
</script>

{#if checks.length === 0}
	<p class="muted empty">No checks were reported.</p>
{:else}
	<ul class="checks" aria-label="Job checks" data-testid="checks-result">
		{#each checks as check, index (index)}
			<li class="check">
				<header class="check-head">
					<h4>{check.name ?? `Check ${index + 1}`}</h4>
					<Status word={check.status ?? ''} label={check.status ?? 'unknown'} />
					{#if typeof check.exit_code === 'number'}
						<span class="mono muted">exit {check.exit_code}</span>
					{/if}
					{#if typeof check.duration_ms === 'number'}
						<span class="muted">{formatDurationMs(check.duration_ms)}</span>
					{/if}
					{#if check.source}<Chip text={check.source} variant="muted" />{/if}
				</header>

				{#if check.reason}
					<Callout
						kind={check.status === 'failed' ? 'err' : 'gap'}
						title={check.status === 'unavailable' ? 'Check did not run' : 'Check message'}
					>
						{check.reason}
					</Callout>
				{/if}

				{#if check.findings}
					{const findings = $derived(check.findings)}
					{const items = $derived(Array.isArray(findings.items) ? findings.items : [])}
					<div class="findings">
						<p class="findings-summary">
							Findings: <b>{fmt.n(findings.count ?? items.length)}</b>
							{#if findings.truncated}<span class="muted"> · showing {items.length} (truncated)</span>{/if}
						</p>
						{#if findings.truncated}
							<Callout kind="gap" title="Findings truncated">
								The check returned more findings than the result carries; the raw JSON below holds the bounded
								list.
							</Callout>
						{/if}
						{#if items.length === 0}
							<p class="muted empty">No findings.</p>
						{:else}
							<ul class="finding-list" aria-label="Findings">
								{#each items as finding, findingIndex (findingIndex)}
									<li class="finding">
										<div class="finding-head">
											{#if finding.severity}
												<Chip text={finding.severity} variant={severityVariant(finding.severity)} />
											{/if}
											<span class="finding-title">{finding.title ?? 'Finding'}</span>
											{#if finding.id}<span class="mono muted">{finding.id}</span>{/if}
										</div>
										<div class="finding-meta muted">
											{#if finding.path}
												<code>
													{finding.path}{#if typeof finding.line === 'number'}:{finding.line}{/if}
												</code>
											{/if}
											{#if finding.package}
												<span>
													package <code>{finding.package}{finding.version ? `@${finding.version}` : ''}</code>
												</span>
											{/if}
											{#if finding.latest_version}
												<span>latest {finding.latest_version}</span>
											{/if}
											{#if finding.fixed_version}
												<span>fixed in {finding.fixed_version}</span>
											{/if}
										</div>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/if}

				{#if check.output_tail}
					<details class="output" data-testid="check-command-output">
						<summary>Command output</summary>
						<pre class="code">{check.output_tail}</pre>
					</details>
				{/if}
			</li>
		{/each}
	</ul>
{/if}

<style>
	.checks {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 12px;
		min-width: 0;
	}
	.check {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px 14px;
		display: grid;
		gap: 10px;
		min-width: 0;
		background: var(--panel);
	}
	.check-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px 12px;
		min-width: 0;
	}
	.check-head h4 {
		margin: 0;
		font: 600 14px/1.3 var(--cond);
		overflow-wrap: anywhere;
	}
	.findings {
		display: grid;
		gap: 8px;
		min-width: 0;
	}
	.findings-summary {
		margin: 0;
		font-size: 13px;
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
		gap: 6px 10px;
		align-items: center;
		min-width: 0;
	}
	.finding-title {
		font-weight: 500;
		overflow-wrap: anywhere;
	}
	.finding-meta {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 12px;
		font-size: 12px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.finding-meta code {
		font-family: var(--mono);
		font-size: 11.5px;
	}
	.empty {
		margin: 0;
	}
	.output summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.output pre {
		margin-top: 8px;
	}
</style>
