<script lang="ts">
	import { untrack } from 'svelte';
	import PageHead from '$lib/ui/PageHead.svelte';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Status from '$lib/ui/Status.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import { JOB_STATUSES, formatDurationMs, formatTime, jobsHref, shortId } from '$lib/helpers';
	import type { Capabilities, Job, SourceUpload } from '$lib/api/types';

	interface Data {
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
		jobs: Job[];
		next: string | null;
		after: string | null;
		trail: string[];
		filters: { kind: string; status: string };
		listError: string | null;
	}

	interface FormState {
		uploaded?: SourceUpload | null;
		uploadMessage?: string | null;
		submitMessage?: string | null;
		values?: {
			kind?: string;
			profile?: string;
			source_id?: string;
			inline_path?: string;
			options?: string;
			timeout_seconds?: string;
			idempotency_key?: string;
		};
	}

	let { data, form }: { data: Data; form?: FormState | null } = $props();

	const kinds = $derived(data.capabilities?.job_kinds?.map((k) => k.name) ?? []);
	const profiles = $derived(data.capabilities?.profiles?.map((p) => p.name) ?? []);
	const sourceIdValue = $derived(form?.uploaded?.id ?? form?.values?.source_id ?? '');

	// Selects must be two-way bound: a one-way `value={...}` leaves Svelte 5's select
	// mutation observer reverting user choices to the initial value whenever the
	// option list updates (e.g. during/after hydration), so the browser submits the
	// placeholder instead of the chosen kind.
	let selectedKind = $state(untrack(() => form?.values?.kind ?? ''));
	let selectedProfile = $state(untrack(() => form?.values?.profile ?? ''));
	let filterKind = $state(untrack(() => data.filters.kind));
	let filterStatus = $state(untrack(() => data.filters.status));

	const olderHref = $derived(
		data.next
			? jobsHref({
					kind: data.filters.kind,
					status: data.filters.status,
					after: data.next,
					trail: [...data.trail, data.after ?? ''],
				})
			: null,
	);
	const newerHref = $derived.by(() => {
		if (data.trail.length === 0) return null;
		const previous = data.trail[data.trail.length - 1] ?? '';
		return jobsHref({
			kind: data.filters.kind,
			status: data.filters.status,
			after: previous || undefined,
			trail: data.trail.slice(0, -1),
		});
	});
</script>

<svelte:head><title>Jobs · Coding</title></svelte:head>

<PageHead title="Jobs" sub="List, submit, upload sources for and inspect coding jobs." />

<Card title="Submit a job" sub="Job kinds and profiles come from /api/capabilities.">
	{#if form?.submitMessage}
		<Callout kind="err" title="Job not accepted">{form.submitMessage}</Callout>
	{/if}
	<form class="stack" method="POST" action="?/submit">
		<div class="form-grid">
			<div class="field">
				<label for="job-kind">Job kind</label>
				<select id="job-kind" class="input" name="kind" required bind:value={selectedKind}>
					<option value="">Choose…</option>
					{#each kinds as kind (kind)}
						<option value={kind}>{kind}</option>
					{/each}
				</select>
			</div>
			<div class="field">
				<label for="job-profile">Profile (optional)</label>
				<select id="job-profile" class="input" name="profile" bind:value={selectedProfile}>
					<option value="">Default</option>
					{#each profiles as profile (profile)}
						<option value={profile}>{profile}</option>
					{/each}
				</select>
			</div>
			<div class="field">
				<label for="source-id">Uploaded source id (optional)</label>
				<input
					id="source-id"
					class="input"
					name="source_id"
					value={sourceIdValue}
					placeholder="id from POST /api/sources"
					spellcheck="false"
				/>
			</div>
			<div class="field">
				<label for="timeout-seconds">Timeout seconds (optional)</label>
				<input
					id="timeout-seconds"
					class="input"
					name="timeout_seconds"
					type="number"
					min="1"
					max="86400"
					value={form?.values?.timeout_seconds ?? ''}
					placeholder="900"
				/>
			</div>
		</div>
		<div class="form-grid">
			<div class="field">
				<label for="inline-path">Inline file path (optional)</label>
				<input
					id="inline-path"
					class="input"
					name="inline_path"
					value={form?.values?.inline_path ?? ''}
					placeholder="src/main.rs"
					spellcheck="false"
				/>
			</div>
			<div class="field">
				<label for="idempotency-key">Idempotency key (optional)</label>
				<input
					id="idempotency-key"
					class="input"
					name="idempotency_key"
					value={form?.values?.idempotency_key ?? ''}
					spellcheck="false"
				/>
			</div>
		</div>
		<div class="field">
			<label for="inline-text">Inline file text (optional, used with the path above)</label>
			<textarea id="inline-text" class="input" name="inline_text" rows="3" spellcheck="false"></textarea>
		</div>
		<div class="field">
			<label for="job-options">Options JSON (optional)</label>
			<textarea
				id="job-options"
				class="input"
				name="options"
				rows="3"
				spellcheck="false"
				placeholder={'{"profile": "rust"}'}>{form?.values?.options ?? ''}</textarea
			>
		</div>
		<div class="row">
			<button class="btn primary" type="submit">Submit job</button>
		</div>
	</form>
</Card>

<Card
	title="Upload source"
	sub="POST /api/sources with a raw .tar.gz archive (max 32 MiB, no multipart tar handling)."
>
	{#if form?.uploadMessage}
		<Callout kind="err" title="Upload failed">{form.uploadMessage}</Callout>
	{/if}
	{#if form?.uploaded}
		<Callout kind="info" title="Source uploaded">
			Id <span class="mono">{form.uploaded.id}</span> · {form.uploaded.bytes} bytes ·
			{form.uploaded.files} files · sha256 <span class="mono">{form.uploaded.sha256}</span>. It is filled into
			“Uploaded source id” above — submit the job form to use it.
		</Callout>
	{/if}
	<form class="stack" method="POST" action="?/upload" enctype="multipart/form-data">
		<div class="field">
			<label for="source-file">Source archive (.tar.gz)</label>
			<input
				id="source-file"
				class="input"
				type="file"
				name="file"
				accept=".tar.gz,application/gzip"
				required
			/>
		</div>
		<div class="row">
			<button class="btn" type="submit">Upload source</button>
		</div>
	</form>
</Card>

<Card title="Jobs" sub="Filter by kind or status; pages follow the API's `after` cursor." cls="flush">
	{#snippet actions()}
		<form class="row" method="GET" action="/jobs">
			<div class="field">
				<label for="filter-kind">Kind</label>
				<select id="filter-kind" class="input" name="kind" bind:value={filterKind}>
					<option value="">All</option>
					{#each kinds as kind (kind)}
						<option value={kind}>{kind}</option>
					{/each}
				</select>
			</div>
			<div class="field">
				<label for="filter-status">Status</label>
				<select id="filter-status" class="input" name="status" bind:value={filterStatus}>
					<option value="">All</option>
					{#each JOB_STATUSES as status (status)}
						<option value={status}>{status}</option>
					{/each}
				</select>
			</div>
			<button class="btn sm" type="submit">Apply</button>
			{#if data.filters.kind || data.filters.status}
				<a class="btn sm" href="/jobs">Clear</a>
			{/if}
		</form>
	{/snippet}

	{#if data.listError}
		<div class="pad">
			<Unavailable reason={data.listError} />
		</div>
	{:else if data.jobs.length === 0}
		<p class="empty pad">No jobs match.</p>
	{:else}
		<div class="tbl-wrap">
			<table class="tbl">
				<thead>
					<tr>
						<th>Id</th>
						<th>Kind</th>
						<th>Status</th>
						<th>Queued</th>
						<th class="r">Duration</th>
					</tr>
				</thead>
				<tbody>
					{#each data.jobs as job (job.id)}
						<tr class="clickable">
							<td class="mono">
								<a href="/jobs/{encodeURIComponent(job.id)}" title={job.id}>{shortId(job.id, 12)}</a>
							</td>
							<td><Chip text={job.kind} variant="tool" /></td>
							<td>
								<Status word={job.status} />
								{#if job.cancel_requested}<Chip text="cancel requested" variant="warn" />{/if}
							</td>
							<td>{formatTime(job.timings?.queued_at)}</td>
							<td class="r">{formatDurationMs(job.timings?.duration_ms)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}

	<div class="pagination row pad">
		{#if newerHref}<a class="btn sm" href={newerHref}>← Newer</a>{/if}
		{#if olderHref}<a class="btn sm" href={olderHref}>Older →</a>{/if}
		{#if !newerHref && !olderHref}<span class="muted">No more jobs.</span>{/if}
	</div>
</Card>

<style>
	.pad {
		padding: 8px 16px 16px;
	}
	.empty {
		margin: 0;
	}
	form.row {
		align-items: flex-end;
		gap: 8px;
	}
</style>
