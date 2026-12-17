<script lang="ts">
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';

	let {
		data,
		form,
	}: {
		data: { next: string };
		form?: { message?: string; next?: string } | null;
	} = $props();

	const next = $derived(form?.next ?? data.next ?? '/');
</script>

<svelte:head><title>Sign in · Coding</title></svelte:head>

<div class="login-page">
	<PageHead
		title="Sign in to Coding"
		sub="Use your coding licence token. The token is stored only in an encrypted, httpOnly session cookie."
	/>
	<Card
		title="Licence token"
		sub="Your token is validated against the coding service before a session is created."
	>
		{#if form?.message}
			<Callout kind="err" title="Sign-in failed">{form.message}</Callout>
		{/if}
		<form class="stack" method="POST">
			<input type="hidden" name="next" value={next} />
			<div class="field">
				<label for="token">Licence token</label>
				<input
					id="token"
					class="input"
					name="token"
					type="password"
					autocomplete="off"
					required
					spellcheck="false"
					placeholder="Paste your coding licence token"
				/>
			</div>
			<div class="row">
				<button class="btn primary" type="submit">Sign in</button>
			</div>
		</form>
	</Card>
</div>

<style>
	.login-page {
		width: min(520px, 100%);
	}
</style>
