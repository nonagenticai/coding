<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { fmt } from '$lib/format';
	import { shortId } from '$lib/helpers';
	import type { ClosureAuditView } from './results';

	let { view }: { view: ClosureAuditView } = $props();

	function severityVariant(severity: string): 'err' | 'warn' | 'muted' | 'accent' {
		if (severity === 'critical' || severity === 'high') return 'err';
		if (severity === 'medium') return 'warn';
		if (severity === 'low') return 'accent';
		return 'muted';
	}

	function classificationVariant(classification: string): 'err' | 'warn' | 'muted' | 'accent' {
		if (classification === 'confirmed') return 'err';
		if (classification === 'unverified') return 'warn';
		if (classification === 'tracked_debt') return 'accent';
		return 'muted';
	}

	function location(finding: { closed_ref: string; path: string; line: number | null }): string {
		const parts: string[] = [finding.closed_ref || '—'];
		if (finding.path) {
			parts.push(
				finding.line !== null && finding.line > 0 ? `${finding.path}:${finding.line}` : finding.path,
			);
		}
		return parts.join(' · ');
	}
</script>

<section class="result-view" data-testid="closure-result" aria-label="Closure audit result">
	<header class="view-head">
		<h3>{view.mode === 'snapshot' ? 'Closure snapshot' : 'Closure audit'}</h3>
		<Chip text={view.mode} variant="tool" />
		{#if view.rule_set}<Chip text={`rules ${view.rule_set}`} variant="muted" />{/if}
		{#if view.repo}<span class="mono muted">{view.repo}</span>{/if}
		{#if view.digest}<span class="mono muted" title={view.digest}>
				digest {shortId(view.digest, 12)}
			</span>{/if}
	</header>

	{#if view.truncated || view.source_truncated}
		<Callout kind="gap" title="Closure audit incomplete">
			{#if view.source_truncated}
				The source tree was truncated, so absence findings are unverified.
			{/if}
			{#if view.truncated}
				The snapshot or findings list was capped; the counts describe the captured data only.
			{/if}
		</Callout>
	{/if}

	{#if view.snapshot}
		<dl class="kvs" data-testid="closure-snapshot">
			<dt>Issues</dt>
			<dd>{fmt.n(view.snapshot.issues)}</dd>
			<dt>Pull requests</dt>
			<dd>{fmt.n(view.snapshot.pulls)}</dd>
			<dt>Open issues</dt>
			<dd>{fmt.n(view.snapshot.open_issues)}</dd>
			<dt>Snapshot truncated</dt>
			<dd>{view.snapshot.truncated ? view.snapshot.truncated_sections.join(', ') || 'yes' : 'no'}</dd>
			{#if view.snapshot_digest}
				<dt>Snapshot digest</dt>
				<dd class="mono" title={view.snapshot_digest}>{shortId(view.snapshot_digest, 16)}</dd>
			{/if}
		</dl>
	{/if}

	{#if view.mode !== 'snapshot'}
		<dl class="kvs">
			<dt>Findings</dt>
			<dd>{fmt.n(view.summary.total)}</dd>
			<dt>Items checked</dt>
			<dd>{fmt.n(view.items_checked)}</dd>
			<dt>Files</dt>
			<dd>{fmt.n(view.files_scanned)}</dd>
			{#each Object.entries(view.summary.by_classification) as [classification, count] (classification)}
				<dt>Classification {classification}</dt>
				<dd>{fmt.n(count)}</dd>
			{/each}
		</dl>
	{/if}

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
		<section class="recheck" data-testid="closure-recheck" aria-label="Closure recheck comparison">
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
				<div class="sub-block" data-testid="closure-recheck-new">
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
				<div class="sub-block" data-testid="closure-recheck-fixed">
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
				<details class="unchanged" data-testid="closure-recheck-unchanged">
					<summary>Unchanged findings ({recheck.unchanged.length})</summary>
					<ul class="plain-list" aria-label="Unchanged findings">
						{#each recheck.unchanged as finding, index (index)}
							<li>
								<span>
									<Chip text={finding.severity} variant={severityVariant(finding.severity)} />
									{finding.rule_id || 'finding'}
								</span>
								<span class="mono muted">{location(finding)}</span>
							</li>
						{/each}
					</ul>
				</details>
			{/if}
		</section>
	{/if}

	{#if view.mode !== 'snapshot'}
		{#if view.findings.length === 0}
			<p class="muted empty">No closure findings were reported.</p>
		{:else}
			<ul class="finding-list" aria-label="Closure findings">
				{#each view.findings as finding, index (index)}
					<li class="finding" data-testid="closure-finding">
						<div class="finding-head">
							<Chip text={finding.severity} variant={severityVariant(finding.severity)} />
							<Chip text={finding.classification} variant={classificationVariant(finding.classification)} />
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
	.unchanged summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.unchanged[open] summary {
		margin-bottom: 6px;
	}
	.finding {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 10px 12px;
		display: grid;
		gap: 6px;
		min-width: 0;
		background: var(--panel);
	}
	.finding-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px;
	}
	.message {
		margin: 0;
		font-size: 13px;
	}
	.meta {
		display: flex;
		flex-wrap: wrap;
		gap: 4px 12px;
		font-size: 12px;
		min-width: 0;
	}
	.evidence {
		margin: 0;
		padding: 8px;
		border-radius: 6px;
		background: var(--bg);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		font-size: 12px;
		max-height: 180px;
		overflow: auto;
	}
	.rules {
		margin: 0;
		font-size: 12px;
	}
	.empty {
		margin: 0;
	}
</style>
