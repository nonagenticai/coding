<script lang="ts">
	import Card from '$lib/ui/Card.svelte';
	import Kpi from '$lib/ui/Kpi.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import { formatBytes } from '$lib/helpers';
	import { projectPath, projectRepos, repoSourceLabel } from '$lib/projects/model';
	import {
		formatDensity,
		kindRows,
		languageRows,
		projectErrors,
		repoErrorFor,
		repoStatsFor,
		statsSummary,
		symbolCount,
	} from '$lib/projects/stats';
	import type { Capabilities, ProjectMeta, ProjectStatsResponse } from '$lib/api/types';

	interface Data {
		project: ProjectMeta;
		capabilities: Capabilities | null;
		capabilitiesMessage: string | null;
		stats: ProjectStatsResponse | null;
		statsError: string | null;
	}
	let { data }: { data: Data } = $props();

	const repos = $derived(projectRepos(data.project));
	const combined = $derived(data.stats?.combined ?? null);
	const errors = $derived(projectErrors(data.stats));
	const languages = $derived(languageRows(combined));
	const languageCount = $derived(languages.length);
	const nodeKinds = $derived(kindRows(combined?.nodes_by_kind));
	const edgeKinds = $derived(kindRows(combined?.edges_by_kind));
	const topIn = $derived(combined?.top_in_degree ?? []);
	const topOut = $derived(combined?.top_out_degree ?? []);
	const maxLanguageBytes = $derived(languages[0]?.bytes ?? 0);
	const reposHref = $derived(projectPath(data.project.id, 'repositories'));
</script>

{#if data.statsError}
	<Unavailable reason={data.statsError} />
{:else if !data.stats || !combined}
	<Unavailable reason="The statistics response was empty." />
{:else}
	{#if data.stats.truncated}
		<Callout kind="gap" title="Statistics truncated">
			The combined graph or statistics hit a server cap; some files, nodes or edges are not included.
		</Callout>
	{/if}

	{#if errors.length > 0}
		<Callout kind="err" title="Some repositories could not be analysed">
			<ul class="err-list">
				{#each errors as entry (`${entry.repo}:${entry.error}`)}
					<li><span class="mono">{entry.repo}</span>: {entry.error}</li>
				{/each}
			</ul>
		</Callout>
	{/if}

	<section class="kpis" aria-label="Combined project statistics">
		<Kpi label="Files" value={combined.files.toLocaleString('en-GB')} note="all repositories" />
		<Kpi label="Bytes" value={formatBytes(combined.bytes)} note="on disk" />
		<Kpi
			label="Languages"
			value={String(languageCount)}
			note={languages[0] ? `${languages[0].language} largest` : 'none detected'}
		/>
		<Kpi
			label="Symbols"
			value={symbolCount(combined).toLocaleString('en-GB')}
			note="graph nodes of kind symbol"
		/>
		<Kpi label="Nodes" value={combined.nodes.toLocaleString('en-GB')} note="in the combined graph" />
		<Kpi label="Edges" value={combined.edges.toLocaleString('en-GB')} note="in the combined graph" />
		<Kpi label="Density" value={formatDensity(combined.density)} note="edges / n(n-1)" />
	</section>

	<div class="grid g2">
		<Card title="Languages" sub="Files and bytes by language across all repositories.">
			{#if languages.length === 0}
				<p class="empty">No files were reported for this project.</p>
			{:else}
				<div class="barsh">
					{#each languages as row (row.language)}
						<div class="bar-row">
							<span class="bar-label" title={row.language}>{row.language}</span>
							<span class="bar-track s-tool">
								<i
									style={`width:${maxLanguageBytes > 0 ? Math.max(1, (row.bytes / maxLanguageBytes) * 100) : 0}%`}
								></i>
							</span>
							<span class="bar-val">
								{row.files.toLocaleString('en-GB')} files · {formatBytes(row.bytes)}
							</span>
						</div>
					{/each}
				</div>
			{/if}
		</Card>

		<Card title="Graph composition" sub="Nodes and edges by kind in the combined graph.">
			<div class="stack">
				<div>
					<span class="label">Nodes by kind</span>
					{#if nodeKinds.length === 0}
						<p class="empty">No nodes reported.</p>
					{:else}
						<div class="chips kind-chips">
							{#each nodeKinds as row (row.kind)}
								<span class="chip accent">{row.kind} · {row.count.toLocaleString('en-GB')}</span>
							{/each}
						</div>
					{/if}
				</div>
				<div>
					<span class="label">Edges by kind</span>
					{#if edgeKinds.length === 0}
						<p class="empty">No edges reported.</p>
					{:else}
						<div class="chips kind-chips">
							{#each edgeKinds as row (row.kind)}
								<span class="chip tool">{row.kind} · {row.count.toLocaleString('en-GB')}</span>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		</Card>
	</div>

	{#if topIn.length > 0 || topOut.length > 0}
		<div class="grid g2">
			{#if topIn.length > 0}
				<Card title="Highest in-degree" sub="Most referenced nodes in the combined graph." cls="flush">
					<div class="tbl-wrap">
						<table class="tbl dense">
							<thead>
								<tr>
									<th>Node</th>
									<th>Kind</th>
									<th>Repo</th>
									<th class="r">Degree</th>
								</tr>
							</thead>
							<tbody>
								{#each topIn as rank (rank.id)}
									<tr>
										<td class="mono" title={rank.name}>{rank.name}</td>
										<td><span class="chip muted">{rank.kind}</span></td>
										<td class="mono">{rank.repo}</td>
										<td class="r">{rank.degree.toLocaleString('en-GB')}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</Card>
			{/if}
			{#if topOut.length > 0}
				<Card title="Highest out-degree" sub="Nodes that reference the most others." cls="flush">
					<div class="tbl-wrap">
						<table class="tbl dense">
							<thead>
								<tr>
									<th>Node</th>
									<th>Kind</th>
									<th>Repo</th>
									<th class="r">Degree</th>
								</tr>
							</thead>
							<tbody>
								{#each topOut as rank (rank.id)}
									<tr>
										<td class="mono" title={rank.name}>{rank.name}</td>
										<td><span class="chip muted">{rank.kind}</span></td>
										<td class="mono">{rank.repo}</td>
										<td class="r">{rank.degree.toLocaleString('en-GB')}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</Card>
			{/if}
		</div>
	{/if}

	<Card title="Repositories" sub="Per-repository statistics and source workspaces.">
		{#snippet actions()}
			<a class="btn sm" href={reposHref}>Manage repositories</a>
		{/snippet}
		{#if repos.length === 0}
			<p class="empty" data-testid="overview-no-repos">
				No repositories are attached yet. <a href={reposHref}>Add a repository</a> to see stats.
			</p>
		{:else}
			<div class="grid g2">
				{#each repos as repo (repo.workspace_id)}
					{const stat = $derived(repoStatsFor(data.stats, repo.name))}
					{const failure = $derived(repoErrorFor(data.stats, repo.name))}
					{const repoLanguages = $derived(languageRows(stat, 3))}
					<Card title={repo.name} sub={repoSourceLabel(repo)}>
						{#if failure}
							<Callout kind="err" title="Analysis failed">{failure}</Callout>
						{:else}
							<dl class="kvs">
								<dt>Workspace</dt>
								<dd class="mono">{repo.workspace_id}</dd>
								<dt>Revision</dt>
								<dd>r{repo.revision}</dd>
								<dt>Files / bytes</dt>
								<dd>{repo.files.toLocaleString('en-GB')} · {formatBytes(repo.bytes)}</dd>
								{#if stat}
									<dt>Graph</dt>
									<dd>
										{stat.nodes.toLocaleString('en-GB')} nodes · {stat.edges.toLocaleString('en-GB')} edges
									</dd>
									<dt>Symbols</dt>
									<dd>{symbolCount(stat).toLocaleString('en-GB')}</dd>
									<dt>Languages</dt>
									<dd>
										{#if repoLanguages.length > 0}
											<span class="chips">
												{#each repoLanguages as row (row.language)}
													<span class="chip muted">{row.language} · {formatBytes(row.bytes)}</span>
												{/each}
											</span>
										{:else}
											<span class="muted">None reported</span>
										{/if}
									</dd>
								{/if}
							</dl>
							{#if stat}
								<p class="note">{statsSummary(stat)}</p>
							{/if}
						{/if}
					</Card>
				{/each}
			</div>
		{/if}
	</Card>
{/if}

<style>
	.err-list {
		margin: 4px 0 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		overflow-wrap: anywhere;
	}
	.kind-chips {
		margin-top: 6px;
	}
	.empty {
		margin: 0;
	}
</style>
