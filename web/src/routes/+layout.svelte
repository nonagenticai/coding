<script lang="ts">
	import '../app.css';
	import { onMount, type Snippet } from 'svelte';
	import { page } from '$app/state';

	let {
		children,
		data,
	}: {
		children: Snippet;
		data: { signedIn: boolean };
	} = $props();

	// Explicit signal that client-side hydration has finished. E2E tests wait for this
	// before driving selects/buttons: server-rendered markup is visible before Svelte has
	// attached bindings, and a user action taken in that window can be reverted.
	onMount(() => {
		document.documentElement.dataset.hydrated = 'true';
		return () => {
			delete document.documentElement.dataset.hydrated;
		};
	});

	const pathname = $derived(page.url.pathname);
	const onJobs = $derived(pathname === '/jobs' || pathname.startsWith('/jobs/'));
	const onOverview = $derived(pathname === '/');
	const onAccess = $derived(pathname === '/access');
</script>

{#if data.signedIn}
	<div class="shell">
		<aside class="side" aria-label="Sidebar">
			<div class="brand">
				<span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>
				<div>
					<b>Coding</b>
					<span>console</span>
				</div>
			</div>
			<nav class="nav" aria-label="Main navigation">
				<div class="nav-group">
					<span>Workspace</span>
					<a href="/" class:on={onOverview}>Overview</a>
					<a href="/jobs" class:on={onJobs}>Jobs</a>
					<a href="/access" class:on={onAccess}>Access</a>
				</div>
			</nav>
			<div class="side-foot">
				<form method="POST" action="/logout">
					<button class="btn sm signout" type="submit">Sign out</button>
				</form>
				<span>Licence token in an encrypted httpOnly cookie</span>
			</div>
		</aside>
		<div class="main">
			<main class="content">
				<div class="view">
					{@render children()}
				</div>
			</main>
		</div>
	</div>
{:else}
	<div class="auth-wrap">
		{@render children()}
	</div>
{/if}

<style>
	.signout {
		width: 100%;
		background: transparent;
		color: var(--side-fg);
		border-color: var(--side-hi);
	}
	.auth-wrap {
		min-height: 100%;
		display: grid;
		place-items: center;
		padding: 24px 16px;
	}
</style>
