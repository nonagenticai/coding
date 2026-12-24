<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import { severityTone, statusTone } from '$lib/insights/model';
	import { snippetVerdictTone, type SnippetCheckActionData } from '$lib/insights/snippet-check';

	let {
		repos,
		form = null,
		action = '?/snippetCheck',
	}: {
		repos: { name: string; workspace_id: string }[];
		form?: SnippetCheckActionData | null;
		action?: string;
	} = $props();

	let copied = $state(false);
	let copyError = $state<string | null>(null);
	const evaluateJson = $derived(form?.evaluate ? JSON.stringify(form.evaluate, null, 2) : '');

	async function copyEvaluate() {
		copyError = null;
		if (!evaluateJson) return;
		try {
			if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable');
			await navigator.clipboard.writeText(evaluateJson);
			copied = true;
		} catch (err) {
			copied = false;
			copyError = err instanceof Error ? err.message : 'copy failed';
		}
	}
</script>

<div class="stack insights-section" data-testid="insights-snippet-check">
	<div class="section-head">
		<h2 class="section-title">Snippet check</h2>
		<p class="section-sub">
			Post a snippet for a workspace file and check it statically through
			<code>POST /api/validation/snippet</code> (served by a SvelteKit server action, so no token reaches the
			browser). The check is read-only: nothing is executed or written. Running tests against a proposed edit
			goes through the copyable <code>evaluate</code> request below.
		</p>
	</div>

	<Card title="Check a snippet" sub="Workspace, workspace-relative path and code; optional file mode.">
		<form class="snippet-form" method="POST" {action} data-testid="snippet-check-form">
			<label class="field">
				<span>Workspace</span>
				<select name="id" required>
					{#each repos as repo (repo.workspace_id)}
						<option
							value={repo.workspace_id}
							selected={form?.input.id === repo.workspace_id || (!form && repo === repos[0])}
						>
							{repo.name} ({repo.workspace_id})
						</option>
					{/each}
				</select>
			</label>
			<label class="field">
				<span>File path</span>
				<input
					type="text"
					name="path"
					required
					placeholder="app/domain/service.py"
					value={form?.input.path ?? ''}
				/>
			</label>
			<label class="field">
				<span>Mode</span>
				<select name="mode">
					<option value="snippet" selected={form?.input.mode !== 'file'}>snippet (fragment)</option>
					<option value="file" selected={form?.input.mode === 'file'}>
						file (proposed replacement for the path)
					</option>
				</select>
			</label>
			<label class="field">
				<span>Code</span>
				<textarea
					name="code"
					required
					rows="10"
					placeholder="Paste the code snippet here…"
					value={form?.input.code ?? ''}></textarea>
			</label>
			<div class="row form-actions">
				<button class="btn" type="submit">Check snippet</button>
				<span class="muted hint">
					Snippet validation never executes code; a 256 KiB snippet cap applies.
				</span>
			</div>
		</form>
	</Card>

	{#if form?.error}
		<Callout kind="err" title="Snippet check failed">
			<span data-testid="snippet-error">{form.error}</span>
			{#if form.status}
				<span class="muted">(HTTP {form.status})</span>{/if}
		</Callout>
	{:else if form?.result}
		{const result = $derived(form.result)}
		<Card
			title="Snippet result"
			sub={`${result.schema}${result.language ? ` · ${result.language}` : ''}${result.file ? ` · ${result.file}` : ''}`}
		>
			<div class="stack" data-testid="snippet-result">
				<div class="chips">
					<span class="verdict" data-testid="snippet-verdict">
						<Chip text={result.verdict} variant={snippetVerdictTone(result.verdict)} />
						<span class="verdict-label">verdict · {result.verdict}</span>
					</span>
					<Chip text={`status · ${result.status}`} variant={statusTone(result.status)} />
					<span class="chip muted">valid · {result.valid ? 'true' : 'false'}</span>
					<span class="chip muted">parsed · {result.parsed ? 'true' : 'false'}</span>
					<span class="chip muted">issues · {result.issues.length}</span>
					{#if result.truncated || result.issues_truncated}
						<Chip text="truncated" variant="warn" />
					{/if}
				</div>

				{#if result.execution}
					<Callout kind="info" title={`Execution · ${result.execution.status}`}>
						{#if result.execution.reason}{result.execution.reason}.{/if}
						{result.execution.executed ? 'Executed.' : 'Nothing was executed.'}
					</Callout>
				{/if}

				{#if result.checks.length > 0}
					<div class="checks" data-testid="snippet-checks">
						{#each result.checks as check (`${check.id}:${check.status}`)}
							<span class="check-row">
								<span class="mono">{check.id}</span>
								<Chip text={check.status} variant={statusTone(check.status)} />
								{#if check.reason}<span class="muted">{check.reason}</span>{/if}
							</span>
						{/each}
					</div>
				{/if}

				{#if result.issues.length > 0}
					<div class="tbl-wrap" data-testid="snippet-issues">
						<table class="tbl dense">
							<thead>
								<tr>
									<th>Rule</th>
									<th>Severity</th>
									<th>Location</th>
									<th>Name</th>
									<th>Message</th>
									<th>Suggestion</th>
								</tr>
							</thead>
							<tbody>
								{#each result.issues as issue, index (`${issue.rule}:${issue.line}:${issue.name}:${index}`)}
									<tr data-rule={issue.rule} data-testid={`snippet-issue-${issue.rule}`}>
										<td class="mono">{issue.rule}</td>
										<td>
											<Chip text={issue.severity} variant={severityTone(issue.severity)} />
										</td>
										<td class="mono">{issue.location}</td>
										<td class="mono">
											{issue.name ?? issue.symbol ?? '—'}
											{#if issue.reference_kind}
												<span class="muted"> · {issue.reference_kind}</span>
											{/if}
										</td>
										<td>{issue.message || '—'}</td>
										<td>
											{#if issue.suggestion}
												<span class="mono suggestion" data-testid="snippet-suggestion">
													{issue.suggestion}
												</span>
												{#if issue.suggestions.length > 1}
													<span class="muted">
														({issue.suggestions.slice(1).join(', ')})
													</span>
												{/if}
											{:else}
												<span class="muted">—</span>
											{/if}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{:else}
					<p class="muted note">No issues were listed.</p>
				{/if}

				{#if result.test_execution?.note}
					<Callout kind="info" title="Test execution path">
						{result.test_execution.note}
					</Callout>
				{/if}

				{#if form.evaluate}
					<section class="evaluate" data-testid="snippet-evaluate">
						<h4>Run tests against this snippet</h4>
						<p class="muted">
							Static validation never executes code. To run tests, submit this <code>evaluate</code> job
							request to <code>POST /api/jobs</code>; put any matching test-file edit in
							<code>evaluate.changes</code> as well. The worker applies the batch to an ephemeral copy.
						</p>
						<pre data-testid="snippet-evaluate-request">{evaluateJson}</pre>
						<div class="row form-actions">
							<button
								class="btn sm"
								type="button"
								data-testid="snippet-copy-evaluate"
								onclick={() => void copyEvaluate()}
							>
								{copied ? 'Copied' : 'Copy evaluate request JSON'}
							</button>
							{#if copyError}<span class="muted">Clipboard unavailable: {copyError}</span>{/if}
						</div>
					</section>
				{/if}
			</div>
		</Card>
	{/if}
</div>

<style>
	.section-head {
		display: grid;
		gap: 4px;
	}
	.section-title {
		margin: 0;
		font: 600 17px/1.25 var(--cond);
		letter-spacing: 0.01em;
	}
	.section-sub {
		margin: 0;
		color: var(--muted);
		font-size: 12.5px;
	}
	.snippet-form {
		display: grid;
		gap: 10px;
		min-width: 0;
	}
	.field {
		display: grid;
		gap: 4px;
		font-size: 12.5px;
		min-width: 0;
	}
	.field span {
		font: 600 11px/1.2 var(--cond);
		letter-spacing: 0.05em;
		text-transform: uppercase;
		color: var(--muted);
	}
	.field input,
	.field select,
	.field textarea {
		width: 100%;
		min-width: 0;
		font-family: var(--mono);
		font-size: 12.5px;
	}
	.form-actions {
		align-items: center;
		gap: 10px;
	}
	.hint {
		font-size: 12px;
	}
	.verdict {
		display: inline-flex;
		align-items: center;
		gap: 6px;
	}
	.verdict-label {
		font: 600 12.5px/1.2 var(--cond);
	}
	.checks {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 12px;
		font-size: 12.5px;
	}
	.check-row {
		display: inline-flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px;
	}
	.note {
		margin: 0;
		font-size: 12.5px;
	}
	.suggestion {
		font-weight: 600;
	}
	.evaluate {
		display: grid;
		gap: 8px;
		border-top: 1px solid var(--line);
		padding-top: 10px;
		min-width: 0;
	}
	.evaluate h4 {
		margin: 0;
		font: 600 12px/1.3 var(--cond);
		letter-spacing: 0.05em;
		text-transform: uppercase;
		color: var(--muted);
	}
	.evaluate p {
		margin: 0;
		font-size: 12.5px;
	}
	.evaluate pre {
		margin: 0;
		padding: 10px;
		overflow: auto;
		max-height: 320px;
		font-size: 12px;
		background: var(--panel);
		border: 1px solid var(--line);
		border-radius: 6px;
	}
</style>
