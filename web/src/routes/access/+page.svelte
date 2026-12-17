<script lang="ts">
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';

	let {
		data,
	}: {
		data: { appName?: string; apiBase: string; mcpEndpoint: string };
	} = $props();

	const authHeader = 'Authorization: Bearer <licence-token>';
	const curlSnippet = $derived(
		[
			`curl -sS -X POST ${data.mcpEndpoint} \\`,
			`  -H "${authHeader}" \\`,
			`  -H "Content-Type: application/json" \\`,
			`  -H "Accept: application/json, text/event-stream" \\`,
			`  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'`,
		].join('\n'),
	);
	const clientConfig = $derived(
		JSON.stringify(
			{
				command: 'coding-mcp',
				env: {
					CODING_URL: data.apiBase,
					CODING_TOKEN: '<licence-token>',
					CODING_TENANT: '<tenant-id>',
					CODING_MCP_JOURNAL: '/path/to/coding-mcp-journal.jsonl',
				},
			},
			null,
			2,
		),
	);

	let copied = $state('');
	let copyTimer: ReturnType<typeof setTimeout> | undefined;

	async function copy(label: string, text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = `${label} copied`;
		} catch {
			copied = 'Copy failed';
		}
		if (copyTimer) clearTimeout(copyTimer);
		copyTimer = setTimeout(() => (copied = ''), 1600);
	}
</script>

<svelte:head><title>Access · Coding</title></svelte:head>

<PageHead
	title="Access"
	sub="Endpoints and credentials for calling the coding service directly or through MCP."
/>

<Card title="Endpoints" sub="The HTTP API and the streamable-HTTP MCP endpoint.">
	<dl class="kvs">
		<dt>API base</dt>
		<dd class="mono" data-testid="api-base">{data.apiBase}</dd>
		<dt>MCP endpoint</dt>
		<dd class="mono" data-testid="mcp-endpoint">{data.mcpEndpoint}</dd>
		<dt>Auth header</dt>
		<dd class="mono" data-testid="auth-header">{authHeader}</dd>
	</dl>
	<Callout kind="info" title="Console sign-in vs API credential">
		This browser console signs in with your Keycloak account (portal realm). Keycloak login is not the
		MCP/API/CLI credential: those still use a coding licence token as <code>
			Authorization: Bearer &lt;licence-token&gt;
		</code>. The licence token is never shown by this console.
	</Callout>
</Card>

<Card title="curl: initialize over HTTP MCP" sub="POST the MCP initialize request to the MCP endpoint.">
	{#snippet actions()}
		<button class="btn sm" type="button" onclick={() => copy('curl snippet', curlSnippet)}>Copy</button>
	{/snippet}
	<pre class="code" data-testid="curl-snippet">{curlSnippet}</pre>
	{#if copied}<span class="muted" role="status">{copied}</span>{/if}
</Card>

<Card title="Local coding-mcp client config" sub="stdio adapter configuration environment variables.">
	{#snippet actions()}
		<button class="btn sm" type="button" onclick={() => copy('client config', clientConfig)}>Copy</button>
	{/snippet}
	<pre class="code" data-testid="client-config">{clientConfig}</pre>
	<dl class="kvs">
		<dt>CODING_URL</dt>
		<dd class="mono">{data.apiBase}</dd>
		<dt>CODING_TOKEN</dt>
		<dd class="mono">your licence token</dd>
		<dt>CODING_TENANT</dt>
		<dd class="mono">your tenant id</dd>
		<dt>CODING_MCP_JOURNAL</dt>
		<dd class="mono">journal file path for the stdio adapter</dd>
	</dl>
</Card>

<style>
	pre.code {
		margin-bottom: 8px;
	}
</style>
