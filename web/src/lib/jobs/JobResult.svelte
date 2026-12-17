<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import JsonView from '$lib/ui/JsonView.svelte';
	import type { Capabilities } from '$lib/api/types';
	import AnalysisResult from './AnalysisResult.svelte';
	import ChecksResult from './ChecksResult.svelte';
	import { auxiliaryChecks, resultAnalysis, resultChecks, resultKind } from './results';

	let {
		result,
		capabilities = null,
	}: {
		result: unknown;
		capabilities?: Capabilities | null;
	} = $props();

	const viewKind = $derived(resultKind(result));
	const analysis = $derived(resultAnalysis(result));
	const checks = $derived(resultChecks(result));
	const extraChecks = $derived(auxiliaryChecks(result));
	const generic = $derived.by(() => {
		if (!result || typeof result !== 'object' || Array.isArray(result)) return null;
		const record = result as Record<string, unknown>;
		const status = typeof record.status === 'string' ? record.status : null;
		const summary = typeof record.summary === 'string' ? record.summary : null;
		return status || summary ? { status, summary } : null;
	});
</script>

<div class="job-result" data-testid="job-result">
	{#if viewKind === 'analysis'}
		<AnalysisResult {analysis} {capabilities} />
		{#if extraChecks.length > 0}
			<details class="extra-checks">
				<summary>Run checks ({extraChecks.length})</summary>
				<ChecksResult checks={extraChecks} />
			</details>
		{/if}
	{:else if viewKind === 'checks'}
		<ChecksResult {checks} />
	{:else}
		{#if generic}
			<dl class="kvs">
				{#if generic.status}
					<dt>Status</dt>
					<dd>{generic.status}</dd>
				{/if}
				{#if generic.summary}
					<dt>Summary</dt>
					<dd>{generic.summary}</dd>
				{/if}
			</dl>
		{/if}
		<Callout kind="info" title="Raw result">
			No structured view matches this result shape; read the values in the raw JSON below.
		</Callout>
	{/if}

	<details class="raw-json" data-testid="raw-json">
		<summary>Raw JSON</summary>
		<JsonView value={result} />
	</details>
</div>

<style>
	.job-result {
		display: grid;
		gap: 14px;
		min-width: 0;
	}
	.raw-json summary,
	.extra-checks summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.raw-json[open] summary,
	.extra-checks[open] summary {
		margin-bottom: 8px;
	}
	.extra-checks {
		min-width: 0;
	}
</style>
