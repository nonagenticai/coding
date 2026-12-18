<script lang="ts">
	// Unified-diff preview rendered from the client-side pure diff generator (no dependencies).
	let { diff, empty = 'No differences.' }: { diff: string; empty?: string } = $props();

	const lines = $derived(diff ? diff.replace(/\n$/, '').split('\n') : []);

	function lineClass(line: string): string {
		if (line.startsWith('+++') || line.startsWith('---')) return 'meta';
		if (line.startsWith('@@')) return 'hunk';
		if (line.startsWith('+')) return 'add';
		if (line.startsWith('-')) return 'del';
		if (line.startsWith('\\')) return 'meta';
		return 'ctx';
	}
</script>

{#if lines.length === 0}
	<p class="empty plain">{empty}</p>
{:else}
	<pre
		class="diff"
		data-testid="unified-diff"
		aria-label="Unified diff preview">{#each lines as line, index (index)}<span class={lineClass(line)}
				>{line}</span
			>{'\n'}{/each}</pre>
{/if}

<style>
	.diff {
		margin: 0;
		font: 12px/1.5 var(--mono);
		background: var(--sunk);
		border: 1px solid var(--line);
		border-radius: 6px;
		padding: 8px 0;
		overflow: auto;
		max-height: 360px;
		white-space: pre;
		tab-size: 4;
	}
	.diff span {
		display: inline-block;
		min-width: 100%;
		padding: 0 10px;
		box-sizing: border-box;
	}
	.add {
		background: color-mix(in srgb, var(--ok) 14%, transparent);
		color: var(--ok);
	}
	.del {
		background: color-mix(in srgb, var(--err) 14%, transparent);
		color: var(--err);
	}
	.hunk {
		background: color-mix(in srgb, var(--accent) 12%, transparent);
		color: var(--accent);
	}
	.meta {
		color: var(--muted);
	}
	.ctx {
		color: var(--fg);
	}
	.plain {
		margin: 0;
	}
</style>
