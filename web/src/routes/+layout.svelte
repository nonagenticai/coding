<script lang="ts">
	import '../app.css';
	import { onMount, type Snippet } from 'svelte';
	import { page } from '$app/state';

	let {
		children,
		data,
	}: {
		children: Snippet;
		data: {
			signedIn: boolean;
			user?: { name: string | null; email: string | null } | null;
		};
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
	const onProjects = $derived(pathname === '/projects' || pathname.startsWith('/projects/'));
	const onJobs = $derived(pathname === '/jobs' || pathname.startsWith('/jobs/'));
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
					<a href="/projects" class={{ on: onProjects }}>Projects</a>
					<a href="/jobs" class={{ on: onJobs }}>Jobs</a>
					<a href="/access" class={{ on: onAccess }}>Access</a>
				</div>
			</nav>
			<div class="side-foot">
				{#if data.user}
					<div class="who" data-testid="signed-in-user">
						{#if data.user.name}<b>{data.user.name}</b>{/if}
						{#if data.user.email}<span>{data.user.email}</span>{/if}
					</div>
				{/if}
				<form method="POST" action="/logout">
					<button class="btn sm signout" type="submit">Sign out</button>
				</form>
				<span>Signed in with Keycloak · httponly session</span>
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
	.who {
		display: flex;
		flex-direction: column;
		gap: 2px;
		font-size: 12px;
		line-height: 1.3;
		overflow-wrap: anywhere;
	}
	.who span {
		opacity: 0.75;
	}
	.auth-wrap {
		min-height: 100%;
		display: grid;
		place-items: center;
		padding: 24px 16px;
	}
</style>
