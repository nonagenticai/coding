<script lang="ts">
	import type { Snippet } from 'svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';

	let { title, sub, api, children }: { title: string; sub: string; api?: string; children?: Snippet } =
		$props();
</script>

<Card {title} {sub}>
	<Callout kind="info" title="Coming in the next wave">
		<span>
			The {title} view is coming in the next wave.
			{#if api}The backend contract is <code>{api}</code>.{/if}
		</span>
		{#if children}<span class="detail">{@render children()}</span>{/if}
	</Callout>
</Card>

<style>
	.detail {
		display: block;
		margin-top: 4px;
	}
</style>
