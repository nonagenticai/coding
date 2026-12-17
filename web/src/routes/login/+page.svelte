<script lang="ts">
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';

	let {
		data,
	}: {
		data: { next: string; error: string | null; loggedOut: boolean };
	} = $props();

	const next = $derived(data.next ?? '/');
	const signInHref = $derived(`/login?next=${encodeURIComponent(next)}`);
	const authErrorMessage = $derived.by(() => {
		if (!data.error) return null;
		if (data.error === 'keycloak_denied') return 'Sign-in was cancelled or denied by Keycloak.';
		if (data.error === 'auth_failed') return 'Sign-in could not be completed. Please try again.';
		return 'Sign-in failed. Please try again.';
	});
</script>

<svelte:head><title>Sign in · Coding</title></svelte:head>

<div class="login-page">
	<PageHead
		title="Sign in to Coding"
		sub="Use your Keycloak account. Tokens stay in an encrypted, httpOnly session cookie and never reach browser JavaScript."
	/>
	<Card
		title="Keycloak sign-in"
		sub="You will be redirected to Keycloak and returned to the console after signing in."
	>
		{#if data.loggedOut}
			<Callout kind="info" title="Signed out">You have been signed out.</Callout>
		{:else if authErrorMessage}
			<Callout kind="err" title="Sign-in failed">{authErrorMessage}</Callout>
		{/if}
		<div class="row">
			<a class="btn primary" href={signInHref}>Sign in with Keycloak</a>
		</div>
	</Card>
</div>

<style>
	.login-page {
		width: min(520px, 100%);
	}
</style>
