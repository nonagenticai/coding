<script lang="ts">
	import Card from '$lib/ui/Card.svelte';
	import Kpi from '$lib/ui/Kpi.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import { formatBytes } from '$lib/helpers';
	import { fmt } from '$lib/format';
	import { getProjectStats } from '$lib/api/client';
	import { ApiError } from '$lib/api/errors';
	import type { ProjectMeta, ProjectStatsResponse, RepoStats } from '$lib/api/types';
	import type { NormalizedArchitecture } from '$lib/projects/architecture';
	import { fetchProjectArchitecture } from '$lib/projects/graph-api';
	import ArchitecturePanel from '$lib/projects/architecture-panel.svelte';
	import { errorMessage, projectPath, projectRepos } from '$lib/projects/model';
	import {
		formatDensity,
		kindRows,
		languageRows,
		projectErrors,
		repoErrorFor,
		repoStatsFor,
		repoStatsRows,
		symbolCount,
	} from '$lib/projects/stats';

	interface Data {
		project: ProjectMeta;
		stats: ProjectStatsResponse | null;
		statsError: string | null;
		architecture: NormalizedArchitecture | null;
		architectureError: string | null;
	}
	let { data }: { data: Data } = $props();

	let local = $state<{
		stats: ProjectStatsResponse | null;
		statsError: string | null;
		architecture: NormalizedArchitecture | null;
		architectureError: string | null;
	} | null>(null);
	let refreshing = $state(false);
	let refreshError = $state<string | null>(null);

	const stats = $derived(local ? local.stats : data.stats);
	const statsError = $derived(local ? local.statsError : data.statsError);
	const architecture = $derived(local ? local.architecture : data.architecture);
	const architectureError = $derived(local ? local.architectureError : data.architectureError);
	const repos = $derived(projectRepos(data.project));
	const graphHref = $derived(projectPath(data.project.id, 'graph'));
	const combined = $derived(stats?.combined ?? null);
	const errors = $derived(projectErrors(stats));
	const languages = $derived(languageRows(combined));
	const nodeKinds = $derived(kindRows(combined?.nodes_by_kind));
	const edgeKinds = $derived(kindRows(combined?.edges_by_kind));
	const maxLanguageBytes = $derived(languages[0]?.bytes ?? 0);
	const maxNodeKindCount = $derived(nodeKinds[0]?.count ?? 0);
	const maxEdgeKindCount = $derived(edgeKinds[0]?.count ?? 0);
	const topIn = $derived(combined?.top_in_degree ?? []);
	const topOut = $derived(combined?.top_out_degree ?? []);

	interface InsightRepoRow {
		name: string;
		workspace_id: string;
		stat: RepoStats | null;
		failure: string | null;
	}

	const repoRows = $derived.by((): InsightRepoRow[] => {
		const rows: InsightRepoRow[] = projectRepos(data.project).map((repo) => ({
			name: repo.name,
			workspace_id: repo.workspace_id,
			stat: repoStatsFor(stats, repo.name),
			failure: repoErrorFor(stats, repo.name),
		}));
		const seen = new Set(rows.map((row) => row.name));
		for (const stat of repoStatsRows(stats)) {
			if (seen.has(stat.repo)) continue;
			seen.add(stat.repo);
			rows.push({
				name: stat.repo,
				workspace_id: '',
				stat,
				failure: repoErrorFor(stats, stat.repo),
			});
		}
		return rows;
	});

	async function refresh() {
		if (refreshing) return;
		refreshing = true;
		refreshError = null;
		try {
			const [nextStats, nextArchitecture] = await Promise.all([
				getProjectStats(data.project.id),
				fetchProjectArchitecture(data.project.id),
			]);
			local = {
				stats: nextStats,
				statsError: null,
				architecture: nextArchitecture,
				architectureError: null,
			};
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) return;
			refreshError = errorMessage(err, 'Could not refresh statistics or architecture.');
		} finally {
			refreshing = false;
		}
	}
</script>

<svelte:head><title>Insights · {data.project.name} · Coding</title></svelte:head>

<div class="row tools-row">
	<div class="row">
		<a class="btn sm" href={graphHref}>Open graph &amp; architecture</a>
	</div>
	<button class="btn sm" type="button" disabled={refreshing} onclick={() => void refresh()}>
		{refreshing ? 'Refreshing…' : 'Refresh'}
	</button>
</div>

{#if refreshError}
	<Callout kind="err" title="Refresh failed">{refreshError}</Callout>
{/if}

{#if statsError}
	<Unavailable reason={statsError} retry={() => void refresh()} />
{:else if !stats || !combined}
	<Unavailable reason="The statistics response was empty." retry={() => void refresh()} />
{:else}
	{#if stats.truncated}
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
			value={String(languages.length)}
			note={languages[0] ? `${languages[0].language} largest` : 'none detected'}
		/>
		<Kpi
			label="Symbols"
			value={symbolCount(combined).toLocaleString('en-GB')}
			note="graph nodes of kind symbol"
		/>
		<Kpi label="Nodes" value={combined.nodes.toLocaleString('en-GB')} note="combined graph" />
		<Kpi label="Edges" value={combined.edges.toLocaleString('en-GB')} note="combined graph" />
		<Kpi label="Density" value={formatDensity(combined.density)} note="edges / n(n-1)" />
		<Kpi
			label="Repositories"
			value={String(repoRows.length)}
			note={`${stats.repos?.length ?? 0} with stats`}
		/>
	</section>

	<Card
		title="Repositories"
		sub={`Per-repository statistics from POST /api/projects/stats${stats.schema ? ` (${stats.schema})` : ''}.`}
		cls="flush"
	>
		{#if repoRows.length === 0}
			<p class="empty pad">No repositories are attached to this project yet.</p>
		{:else}
			<div class="tbl-wrap">
				<table class="tbl dense">
					<thead>
						<tr>
							<th>Repository</th>
							<th>Workspace</th>
							<th class="r">Files</th>
							<th class="r">Bytes</th>
							<th>Languages</th>
							<th class="r">Symbols</th>
							<th class="r">Nodes</th>
							<th class="r">Edges</th>
							<th class="r">Density</th>
							<th>Status</th>
						</tr>
					</thead>
					<tbody>
						{#each repoRows as row (row.name)}
							{@const repoLanguages = row.stat ? languageRows(row.stat, 3) : []}
							<tr>
								<td>
									<span class="cell-title">{row.name}</span>
								</td>
								<td class="mono">{row.workspace_id || '—'}</td>
								{#if row.failure}
									<td colspan="8" class="s-err">{row.failure}</td>
								{:else if row.stat}
									<td class="r">{row.stat.files.toLocaleString('en-GB')}</td>
									<td class="r">{formatBytes(row.stat.bytes)}</td>
									<td>
										{#if repoLanguages.length === 0}
											<span class="muted">—</span>
										{:else}
											<span class="chips">
												{#each repoLanguages as language (language.language)}
													<span class="chip muted">{language.language} · {formatBytes(language.bytes)}</span>
												{/each}
												{#if Object.keys(row.stat.languages ?? {}).length > repoLanguages.length}
													<span class="chip">
														+{Object.keys(row.stat.languages ?? {}).length - repoLanguages.length}
													</span>
												{/if}
											</span>
										{/if}
									</td>
									<td class="r">{symbolCount(row.stat).toLocaleString('en-GB')}</td>
									<td class="r">{row.stat.nodes.toLocaleString('en-GB')}</td>
									<td class="r">{row.stat.edges.toLocaleString('en-GB')}</td>
									<td class="r">{formatDensity(row.stat.density)}</td>
									<td><span class="chip ok">ok</span></td>
								{:else}
									<td colspan="8" class="muted">No statistics were reported for this repository.</td>
								{/if}
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</Card>

	<div class="grid g2">
		<Card title="Language mix" sub="Combined files and bytes by language across all repositories.">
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
								{row.files.toLocaleString('en-GB')} files · {formatBytes(row.bytes)} · {fmt.pct(row.share)}
							</span>
						</div>
					{/each}
				</div>
			{/if}
		</Card>

		<Card title="Graph composition" sub="Combined nodes and edges by kind.">
			<div class="stack">
				<div class="kind-block">
					<span class="label">Nodes by kind</span>
					{#if nodeKinds.length === 0}
						<p class="empty">No nodes reported.</p>
					{:else}
						<div class="barsh">
							{#each nodeKinds as row (row.kind)}
								<div class="bar-row kind-row">
									<span class="bar-label mono">{row.kind}</span>
									<span class="bar-track s-cust">
										<i
											style={`width:${maxNodeKindCount > 0 ? Math.max(1, (row.count / maxNodeKindCount) * 100) : 0}%`}
										></i>
									</span>
									<span class="bar-val">{row.count.toLocaleString('en-GB')}</span>
								</div>
							{/each}
						</div>
					{/if}
				</div>
				<div class="kind-block">
					<span class="label">Edges by kind</span>
					{#if edgeKinds.length === 0}
						<p class="empty">No edges reported.</p>
					{:else}
						<div class="barsh">
							{#each edgeKinds as row (row.kind)}
								<div class="bar-row kind-row">
									<span class="bar-label mono">{row.kind}</span>
									<span class="bar-track s-work">
										<i
											style={`width:${maxEdgeKindCount > 0 ? Math.max(1, (row.count / maxEdgeKindCount) * 100) : 0}%`}
										></i>
									</span>
									<span class="bar-val">{row.count.toLocaleString('en-GB')}</span>
								</div>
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

	<Card title="Largest files" sub="Per-file size ranking.">
		<Callout kind="info" title="Largest files not reported">
			POST /api/projects/stats returns file counts, total bytes, language totals and graph statistics, but not
			a per-file size list yet. No largest-file ranking is shown rather than estimating one.
		</Callout>
	</Card>

	<ArchitecturePanel
		response={architecture}
		error={architectureError}
		projectId={data.project.id}
		{repos}
		onRefresh={() => void refresh()}
	/>

	<section class="stack" aria-label="Planned insight sections">
		<h2 class="section-title">Later backend waves</h2>
		<div class="grid g2">
			<Card title="Analyses" sub="Module cycles, coupling, routes, dead code and boundary rules.">
				<Callout kind="info" title="Coming in the next wave">
					Project-level analyses are not returned by POST /api/projects/graph yet: the request accepts
					analysis names (cycles, coupling, routes, dead_code, boundaries) but the project response carries no
					analyses field. No analysis results are shown here.
					<span class="block"><a href={graphHref}>Open the graph &amp; architecture tabs</a></span>
				</Callout>
			</Card>
			<Card title="Validation" sub="Rule and policy validation summaries.">
				<Callout kind="info" title="Coming in the next wave">
					Project-level validation endpoints are not available on this service yet.
				</Callout>
			</Card>
			<Card title="Security" sub="Findings, secrets and dependency-risk summaries.">
				<Callout kind="info" title="Coming in the next wave">
					Project-level security summaries are not available on this service yet.
				</Callout>
			</Card>
			<Card title="Contracts" sub="API contract checks and compatibility results.">
				<Callout kind="info" title="Coming in the next wave">
					Project-level contract results are not available on this service yet.
				</Callout>
			</Card>
			<Card title="Testing &amp; quality" sub="Test discovery, coverage and quality summaries.">
				<Callout kind="info" title="Coming in the next wave">
					Project-level testing and quality summaries are not available on this service yet.
				</Callout>
			</Card>
		</div>
	</section>
{/if}

<style>
	.tools-row {
		justify-content: space-between;
	}
	.err-list {
		margin: 4px 0 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		overflow-wrap: anywhere;
	}
	.pad {
		padding: 12px 16px;
	}
	.empty {
		margin: 0;
	}
	.kind-block {
		display: grid;
		gap: 6px;
	}
	.kind-row {
		grid-template-columns: minmax(100px, 160px) minmax(0, 1fr) auto;
	}
	.section-title {
		margin: 0;
		font: 600 17px/1.25 var(--cond);
		letter-spacing: 0.01em;
	}
	.block {
		display: block;
		margin-top: 4px;
	}
</style>
