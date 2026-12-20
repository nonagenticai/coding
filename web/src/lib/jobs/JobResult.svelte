<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import JsonView from '$lib/ui/JsonView.svelte';
	import type { Capabilities } from '$lib/api/types';
	import AnalysisResult from './AnalysisResult.svelte';
	import ChecksResult from './ChecksResult.svelte';
	import ClosureAuditResult from './ClosureAuditResult.svelte';
	import CommandResult from './CommandResult.svelte';
	import CrateMapResult from './CrateMapResult.svelte';
	import FilesResult from './FilesResult.svelte';
	import HuntResult from './HuntResult.svelte';
	import IntelligenceResult from './IntelligenceResult.svelte';
	import ParityResult from './ParityResult.svelte';
	import SbomResult from './SbomResult.svelte';
	import TestsResult from './TestsResult.svelte';
	import {
		auxiliaryChecks,
		resultAnalysis,
		resultChecks,
		resultClosure,
		resultCommand,
		resultCrateMaps,
		resultFiles,
		resultHunt,
		resultIntelligence,
		resultKind,
		resultParity,
		resultSboms,
		resultTests,
	} from './results';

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
	const closure = $derived(resultClosure(result));
	const hunt = $derived(resultHunt(result));
	const command = $derived(resultCommand(result));
	const intelligence = $derived(resultIntelligence(result));
	const files = $derived(resultFiles(result));
	const tests = $derived(resultTests(result));
	const sboms = $derived(resultSboms(result));
	const crateMaps = $derived(resultCrateMaps(result));
	const parity = $derived(resultParity(result));
	const overview = $derived.by(() => {
		if (!result || typeof result !== 'object' || Array.isArray(result)) return null;
		const record = result as Record<string, unknown>;
		const status = typeof record.status === 'string' ? record.status : null;
		const summary = typeof record.summary === 'string' ? record.summary : null;
		const error = typeof record.error === 'string' ? record.error : null;
		return status || summary || error ? { status, summary, error } : null;
	});
	const hasStructured = $derived(
		analysis.length > 0 ||
			checks.length > 0 ||
			closure !== null ||
			hunt !== null ||
			command !== null ||
			intelligence !== null ||
			files !== null ||
			tests !== null ||
			sboms.length > 0 ||
			crateMaps.length > 0 ||
			parity !== null,
	);
</script>

<div class="job-result" data-testid="job-result" data-result-kind={viewKind}>
	{#if overview}
		<dl class="kvs" data-testid="result-overview">
			{#if overview.status}
				<dt>Status</dt>
				<dd>{overview.status}</dd>
			{/if}
			{#if overview.summary}
				<dt>Summary</dt>
				<dd>{overview.summary}</dd>
			{/if}
			{#if overview.error}
				<dt>Error</dt>
				<dd>{overview.error}</dd>
			{/if}
		</dl>
	{/if}

	{#if analysis.length > 0}
		<AnalysisResult {analysis} {capabilities} />
		{#if extraChecks.length > 0}
			<details class="extra-checks">
				<summary>Run checks ({extraChecks.length})</summary>
				<ChecksResult checks={extraChecks} />
			</details>
		{/if}
	{:else if checks.length > 0}
		<ChecksResult {checks} />
	{/if}

	{#if closure}
		<ClosureAuditResult view={closure} />
	{/if}
	{#if hunt}
		<HuntResult view={hunt} />
	{/if}
	{#if command}
		<CommandResult view={command} />
	{/if}
	{#if intelligence}
		<IntelligenceResult view={intelligence} />
	{/if}
	{#if files}
		<FilesResult view={files} />
	{/if}
	{#if tests}
		<TestsResult view={tests} />
	{/if}
	{#if sboms.length > 0}
		<SbomResult reports={sboms} />
	{/if}
	{#if crateMaps.length > 0}
		<CrateMapResult reports={crateMaps} />
	{/if}
	{#if parity}
		<ParityResult view={parity} />
	{/if}

	{#if !hasStructured}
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
