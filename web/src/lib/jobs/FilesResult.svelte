<script lang="ts">
	import { fmt } from '$lib/format';
	import { formatBytes, shortId } from '$lib/helpers';
	import type { FilesResultView } from './results';

	let { view }: { view: FilesResultView } = $props();
</script>

<section class="result-view" data-testid="files-result" aria-label="Changed files">
	<h3>Changed files</h3>

	{#if view.artifact}
		<dl class="kvs">
			<dt>Stored files</dt>
			<dd>{fmt.n(view.artifact.count)}</dd>
			<dt>Uncompressed size</dt>
			<dd>{formatBytes(view.artifact.total_bytes)}</dd>
		</dl>
		<p class="muted hint">
			The changed files were stored through the job artifact transport; fetch them through
			<code>POST /api/jobs/files</code>. The raw JSON below carries the manifest only.
		</p>
	{/if}

	{#if view.files.length === 0}
		{#if !view.artifact}
			<p class="muted empty">No changed files were reported.</p>
		{/if}
	{:else}
		<ul class="plain-list" aria-label="Changed files">
			{#each view.files as file, index (index)}
				<li data-testid="changed-file">
					<span>
						<code>{file.path || '—'}</code>
						{#if file.encoding}<span class="muted"> · {file.encoding}</span>{/if}
					</span>
					<span class="mono muted">
						{formatBytes(file.size)}
						{#if file.sha256}
							· <span title={file.sha256}>sha256 {shortId(file.sha256, 12)}</span>
						{/if}
					</span>
				</li>
			{/each}
		</ul>
		{#if view.files.some((file) => file.has_inline_data)}
			<p class="muted hint">
				Each changed file carries gzip+base64 data in the raw JSON; apply it through
				<code>POST /api/workspaces/apply</code>.
			</p>
		{/if}
	{/if}
</section>

<style>
	.result-view {
		display: grid;
		gap: 10px;
		min-width: 0;
	}
	h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	.plain-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 6px;
		font-size: 12.5px;
		min-width: 0;
	}
	.plain-list li {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: 4px 12px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.plain-list code {
		font-family: var(--mono);
		font-size: 12px;
	}
	.hint,
	.empty {
		margin: 0;
	}
</style>
