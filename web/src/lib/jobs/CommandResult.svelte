<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import type { CommandResultView } from './results';

	let { view }: { view: CommandResultView } = $props();

	const hasOutput = $derived(view.stdout.length > 0 || view.stderr.length > 0);
</script>

<section class="result-view" data-testid="command-result" aria-label="Command output">
	<h3>Command output</h3>

	{#if !hasOutput}
		<p class="muted empty">The command produced no stdout or stderr.</p>
	{/if}

	{#if view.stdout.length > 0 || view.stdout_truncated}
		<div class="stream">
			<header class="stream-head">
				<h4>stdout</h4>
				{#if view.stdout_truncated}
					<Callout kind="gap" title="stdout truncated">
						Captured stdout hit its byte cap; only the captured prefix is shown.
					</Callout>
				{/if}
			</header>
			<pre class="code" aria-label="Command stdout" data-testid="command-stdout">{view.stdout}</pre>
		</div>
	{/if}

	{#if view.stderr.length > 0 || view.stderr_truncated}
		<div class="stream">
			<header class="stream-head">
				<h4>stderr</h4>
				{#if view.stderr_truncated}
					<Callout kind="gap" title="stderr truncated">
						Captured stderr hit its byte cap; only the captured prefix is shown.
					</Callout>
				{/if}
			</header>
			<pre class="code" aria-label="Command stderr" data-testid="command-stderr">{view.stderr}</pre>
		</div>
	{/if}
</section>

<style>
	.result-view {
		display: grid;
		gap: 12px;
		min-width: 0;
	}
	h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	.stream {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.stream-head {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.stream-head h4 {
		margin: 0;
		font: 600 13px/1.3 var(--cond);
	}
	pre {
		margin: 0;
		max-height: 420px;
		overflow: auto;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	.empty {
		margin: 0;
	}
</style>
