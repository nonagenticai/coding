<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { fmt } from '$lib/format';
	import { shortId } from '$lib/helpers';
	import type { HuntFindingView, HuntResultView } from './results';

	let { view }: { view: HuntResultView } = $props();

	function severityVariant(severity: string): 'err' | 'warn' | 'muted' | 'accent' {
		if (severity === 'critical' || severity === 'high') return 'err';
		if (severity === 'medium') return 'warn';
		if (severity === 'low') return 'accent';
		return 'muted';
	}

	function location(finding: HuntFindingView): string {
		const parts = [finding.file || '—'];
		if (finding.line !== null) parts.push(String(finding.line));
		if (finding.column !== null) parts.push(String(finding.column));
		return parts.join(':');
	}
</script>

<section class="result-view" data-testid="hunt-result" aria-label="Hunt result">
	<header class="view-head">
		<h3>Bug hunt</h3>
		<Chip text={view.mode} variant="tool" />
		{#if view.profile}<Chip text={`profile ${view.profile}`} variant="muted" />{/if}
		<span class="muted">files scanned {fmt.n(view.files_scanned)}</span>
		{#if view.files_skipped > 0}
			<span class="muted">skipped {fmt.n(view.files_skipped)}</span>
		{/if}
		{#if view.digest}<span class="mono muted" title={view.digest}>
				digest {shortId(view.digest, 12)}
			</span>{/if}
	</header>

	{#if view.truncated}
		<Callout kind="gap" title="Hunt result truncated">
			A file, byte, finding or output cap cut this hunt short; the counts describe the listed findings.
		</Callout>
	{/if}

	{#if view.profiles_applied.length > 0}
		<p class="muted">Profiles applied: {view.profiles_applied.join(', ')}</p>
	{/if}

	<dl class="kvs">
		<dt>Findings</dt>
		<dd>{fmt.n(view.summary.total)}</dd>
		{#each Object.entries(view.summary.by_severity) as [severity, count] (severity)}
			<dt>Severity {severity}</dt>
			<dd>{fmt.n(count)}</dd>
		{/each}
	</dl>

	{#if Object.keys(view.summary.by_rule).length > 0}
		<p class="muted rules">
			Rules:
			{Object.entries(view.summary.by_rule)
				.map(([rule, count]) => `${rule} (${fmt.n(count)})`)
				.join(', ')}
		</p>
	{/if}

	{#if view.recheck}
		{const recheck = $derived(view.recheck)}
		<section class="recheck" data-testid="hunt-recheck" aria-label="Hunt recheck comparison">
			<h4>Recheck against baseline <span class="mono">{recheck.baseline_job_id || '—'}</span></h4>
			<dl class="kvs">
				<dt>New</dt>
				<dd>{fmt.n(recheck.counts.new)}</dd>
				<dt>Fixed</dt>
				<dd>{fmt.n(recheck.counts.fixed)}</dd>
				<dt>Unchanged</dt>
				<dd>{fmt.n(recheck.counts.unchanged)}</dd>
				<dt>Baseline findings</dt>
				<dd>{fmt.n(recheck.baseline_findings)}</dd>
				<dt>Current findings</dt>
				<dd>{fmt.n(recheck.current_findings)}</dd>
			</dl>
			{#if recheck.new_findings.length > 0}
				<div class="sub-block">
					<h5>New findings ({recheck.new_findings.length})</h5>
					<ul class="plain-list" aria-label="New findings">
						{#each recheck.new_findings as finding, index (index)}
							<li>
								<span>
									<Chip text={finding.severity} variant={severityVariant(finding.severity)} />
									{finding.message || finding.rule_id}
								</span>
								<span class="mono muted">{location(finding)}</span>
							</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if recheck.fixed_findings.length > 0}
				<div class="sub-block">
					<h5>Fixed findings ({recheck.fixed_findings.length})</h5>
					<ul class="plain-list" aria-label="Fixed findings">
						{#each recheck.fixed_findings as finding, index (index)}
							<li>
								<span>
									<Chip text={finding.severity} variant={severityVariant(finding.severity)} />
									{finding.message || finding.rule_id}
								</span>
								<span class="mono muted">{location(finding)}</span>
							</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if recheck.unchanged.length > 0}
				<details class="unchanged">
					<summary>Unchanged findings ({recheck.unchanged.length})</summary>
					<ul class="plain-list" aria-label="Unchanged findings">
						{#each recheck.unchanged as finding, index (index)}
							<li>
								<span>
									<Chip text={finding.severity} variant={severityVariant(finding.severity)} />
									{finding.rule_id || 'finding'}
								</span>
								<span class="mono muted">
									{finding.file || '—'}{#if finding.line !== null}:{finding.line}{/if}
								</span>
							</li>
						{/each}
					</ul>
				</details>
			{/if}
		</section>
	{/if}

	{#if view.findings.length === 0}
		<p class="muted empty">No hunt findings were reported.</p>
	{:else}
		<ul class="finding-list" aria-label="Hunt findings">
			{#each view.findings as finding, index (index)}
				<li class="finding" data-testid="hunt-finding">
					<div class="finding-head">
						<Chip text={finding.severity} variant={severityVariant(finding.severity)} />
						<span class="mono rule">{finding.rule_id || 'rule'}</span>
						{#if finding.category}<Chip text={finding.category} variant="muted" />{/if}
					</div>
					<p class="message">{finding.message || 'Finding'}</p>
					<div class="muted meta">
						<code>{location(finding)}</code>
						{#if finding.fingerprint}
							<span class="mono" title={finding.fingerprint}>fp {shortId(finding.fingerprint, 12)}</span>
						{/if}
					</div>
					{#if finding.evidence}
						<pre class="code evidence">{finding.evidence}</pre>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	.result-view {
		display: grid;
		gap: 12px;
		min-width: 0;
	}
	.view-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 10px;
		min-width: 0;
	}
	.view-head h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	.recheck {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px;
		display: grid;
		gap: 8px;
		min-width: 0;
		background: var(--panel);
	}
	.recheck h4,
	.sub-block h5 {
		margin: 0;
		font-size: 13px;
	}
	.sub-block {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.finding-list,
	.plain-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 8px;
		min-width: 0;
	}
	.plain-list li {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: 4px 12px;
		font-size: 12.5px;
		min-width: 0;
		overflow-wrap: anywhere;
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
	.rule {
		font-size: 12px;
	}
	.message {
		margin: 0;
		overflow-wrap: anywhere;
	}
	.meta {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 12px;
		font-size: 12px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.meta code {
		font-family: var(--mono);
		font-size: 11.5px;
	}
	.evidence {
		margin: 0;
	}
	.rules {
		margin: 0;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	.unchanged summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.unchanged[open] summary {
		margin-bottom: 6px;
	}
	.empty {
		margin: 0;
	}
</style>
