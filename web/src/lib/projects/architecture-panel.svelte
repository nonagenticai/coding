<script lang="ts">
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';
	import type { ProjectRepo } from '$lib/api/types';
	import {
		ARCHITECTURE_LAYER_NOTE,
		architectureSourceHref,
		architectureTotals,
		boundaryEdges,
		componentLabel,
		fileLineLabel,
		projectRuleValidation,
		type NormalizedArchitecture,
	} from './architecture';

	const MAX_ROWS = 100;

	let {
		response,
		error,
		projectId,
		repos,
		onRefresh,
	}: {
		response: NormalizedArchitecture | null;
		error: string | null;
		projectId: string;
		repos: ProjectRepo[];
		onRefresh?: () => void;
	} = $props();

	const ruleValidation = $derived(projectRuleValidation(response));
	const ruleCalloutKind = $derived<'gap' | 'info'>(ruleValidation.status === 'not_computed' ? 'gap' : 'info');

	function fileHref(repoName: string, file: string): string | null {
		return file ? architectureSourceHref(projectId, repos, repoName, file) : null;
	}
</script>

{#if error}
	<Unavailable reason={error} retry={onRefresh} />
{:else}
	<div class="stack">
		<Card
			title="Architecture"
			sub={`Per-repository bundles from POST /api/projects/architecture${response?.schema ? ` (${response.schema})` : ''}.`}
		>
			{#if response && response.errors.length > 0}
				<Callout kind="err" title="Some repositories could not be analysed">
					<ul class="err-list">
						{#each response.errors as entry (`${entry.repo}:${entry.error}`)}
							<li><span class="mono">{entry.repo}</span>: {entry.error}</li>
						{/each}
					</ul>
				</Callout>
			{/if}

			<div class="stack">
				<Callout kind={ruleCalloutKind} title={ruleValidation.title}>
					{ruleValidation.detail}
				</Callout>
				<Callout kind="info" title="Layers and boundaries">{ARCHITECTURE_LAYER_NOTE}</Callout>
			</div>
		</Card>

		{#if !response}
			<Unavailable reason="The architecture response was empty." retry={onRefresh} />
		{:else if response.repos.length === 0}
			<Card title="Repositories" sub="No architecture bundles were returned.">
				<p class="empty">
					No repository architecture could be built. Check the repository parse errors above.
				</p>
			</Card>
		{:else}
			{#each response.repos as entry (entry.repo)}
				{@const bundle = entry.bundle}
				{@const totals = architectureTotals(bundle)}
				{@const boundaries = boundaryEdges(bundle)}
				<Card
					title={entry.repo}
					sub={`${bundle.schema || 'unknown schema'} · digest ${bundle.digest ? bundle.digest.slice(0, 16) : '—'}`}
				>
					<div class="stack">
						<div class="chips totals">
							<span class="chip accent">components · {totals.components}</span>
							<span class="chip tool">interfaces · {totals.interfaces}</span>
							<span class="chip cust">data entities · {totals.data}</span>
							<span class="chip muted">external deps · {totals.externalDependencies}</span>
							<span class="chip muted">integrations · {totals.integrations}</span>
							<span class="chip muted">entrypoints · {totals.entrypoints}</span>
							<span class="chip work">dependency edges · {totals.dependencyEdges}</span>
						</div>

						<section class="arch-section">
							<h3>Components · {bundle.components.length}</h3>
							{#if bundle.components.length === 0}
								<p class="empty">No module components were found.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Component</th>
												<th>Path</th>
												<th>Kind</th>
												<th>Languages</th>
												<th class="r">Files</th>
												<th class="r">Symbols</th>
												<th class="r">Outgoing deps</th>
											</tr>
										</thead>
										<tbody>
											{#each bundle.components.slice(0, MAX_ROWS) as component (component.id)}
												<tr>
													<td class="mono" title={component.id}>{component.name}</td>
													<td class="mono">{component.path || '—'}</td>
													<td>
														<span
															class="chip"
															class:accent={component.kind === 'component'}
															class:muted={component.kind !== 'component'}
														>
															{component.kind || 'unknown'}
														</span>
													</td>
													<td>
														{#if component.languages.length === 0}
															<span class="muted">—</span>
														{:else}
															<span class="chips">
																{#each component.languages as language (language)}
																	<span class="chip muted">{language}</span>
																{/each}
															</span>
														{/if}
													</td>
													<td class="r">{component.files.toLocaleString('en-GB')}</td>
													<td class="r">{component.symbols.toLocaleString('en-GB')}</td>
													<td class="r">{component.dependencies.length.toLocaleString('en-GB')}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if bundle.components.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {bundle.components.length} components.</p>
								{/if}
							{/if}
						</section>

						<section class="arch-section">
							<h3>Boundaries · component dependency edges · {boundaries.length}</h3>
							{#if boundaries.length === 0}
								<p class="empty">No cross-module import dependency edges were reported.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>From component</th>
												<th>To component</th>
												<th>Module ids</th>
											</tr>
										</thead>
										<tbody>
											{#each boundaries.slice(0, MAX_ROWS) as edge (edge.key)}
												<tr>
													<td>
														<span class="mono">{edge.fromLabel}</span>
														{#if !edge.knownFrom}<span class="chip warn">unknown id</span>{/if}
													</td>
													<td>
														<span class="mono">{edge.toLabel}</span>
														{#if !edge.knownTo}<span class="chip warn">unknown id</span>{/if}
													</td>
													<td class="mono muted">{edge.from} → {edge.to}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if boundaries.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {boundaries.length} dependency edges.</p>
								{/if}
							{/if}
						</section>

						<section class="arch-section">
							<h3>Interfaces · {bundle.interfaces.length}</h3>
							{#if bundle.interfaces.length === 0}
								<p class="empty">No HTTP interfaces were detected.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Method</th>
												<th>Route</th>
												<th>Framework</th>
												<th>Handler</th>
												<th>Component</th>
												<th>Source</th>
											</tr>
										</thead>
										<tbody>
											{#each bundle.interfaces.slice(0, MAX_ROWS) as iface (iface.id)}
												{@const href = fileHref(entry.repo, iface.file)}
												<tr>
													<td><span class="chip work">{iface.method || 'ANY'}</span></td>
													<td class="mono">{iface.route || '—'}</td>
													<td>{iface.framework || '—'}</td>
													<td class="mono">{iface.handler ?? '—'}</td>
													<td class="mono">
														{iface.component ? componentLabel(bundle, iface.component) : '—'}
													</td>
													<td class="mono">
														{#if href}
															<a {href}>{fileLineLabel(iface.file, iface.line)}</a>
														{:else}
															{fileLineLabel(iface.file, iface.line) || '—'}
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if bundle.interfaces.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {bundle.interfaces.length} interfaces.</p>
								{/if}
							{/if}
						</section>

						<section class="arch-section">
							<h3>Data entities · {bundle.data.length}</h3>
							{#if bundle.data.length === 0}
								<p class="empty">No SQL data entities were detected.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Entity</th>
												<th class="r">Columns</th>
												<th>Source</th>
												<th>File</th>
											</tr>
										</thead>
										<tbody>
											{#each bundle.data.slice(0, MAX_ROWS) as entity (entity.id)}
												{@const href = fileHref(entry.repo, entity.file)}
												<tr>
													<td class="mono">{entity.name}</td>
													<td
														class="r"
														title={entity.columns
															.map((column) => `${column.name} ${column.type_hint}`)
															.join(', ')}
													>
														{entity.columns.length.toLocaleString('en-GB')}
													</td>
													<td>{entity.source || '—'}</td>
													<td class="mono">
														{#if href}
															<a {href}>{fileLineLabel(entity.file, entity.line)}</a>
														{:else}
															{fileLineLabel(entity.file, entity.line) || '—'}
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if bundle.data.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {bundle.data.length} data entities.</p>
								{/if}
							{/if}
						</section>

						<section class="arch-section">
							<h3>External dependencies · {bundle.external_dependencies.length}</h3>
							{#if bundle.external_dependencies.length === 0}
								<p class="empty">No manifest dependencies were detected.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Package</th>
												<th>Ecosystem</th>
												<th>Manifest</th>
											</tr>
										</thead>
										<tbody>
											{#each bundle.external_dependencies.slice(0, MAX_ROWS) as dep (dep.id)}
												{@const href = dep.manifest ? fileHref(entry.repo, dep.manifest) : null}
												<tr>
													<td class="mono">{dep.name}</td>
													<td>{dep.ecosystem || '—'}</td>
													<td class="mono">
														{#if href && dep.manifest}
															<a {href}>{dep.manifest}</a>
														{:else}
															{dep.manifest ?? '—'}
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if bundle.external_dependencies.length > MAX_ROWS}
									<p class="note">
										Showing {MAX_ROWS} of {bundle.external_dependencies.length} external dependencies.
									</p>
								{/if}
							{/if}
						</section>

						<section class="arch-section">
							<h3>Integrations · {bundle.integrations.length}</h3>
							{#if bundle.integrations.length === 0}
								<p class="empty">No environment-variable integrations were detected.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Name</th>
												<th>Kind</th>
												<th>Source</th>
											</tr>
										</thead>
										<tbody>
											{#each bundle.integrations.slice(0, MAX_ROWS) as integration (integration.id)}
												{@const href = fileHref(entry.repo, integration.file)}
												<tr>
													<td class="mono">{integration.name}</td>
													<td>{integration.kind || '—'}</td>
													<td class="mono">
														{#if href}
															<a {href}>{fileLineLabel(integration.file, integration.line)}</a>
														{:else}
															{fileLineLabel(integration.file, integration.line) || '—'}
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if bundle.integrations.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {bundle.integrations.length} integrations.</p>
								{/if}
							{/if}
						</section>

						<section class="arch-section">
							<h3>Entrypoints · {bundle.entrypoints.length}</h3>
							{#if bundle.entrypoints.length === 0}
								<p class="empty">No route or main entrypoints were reported.</p>
							{:else}
								<div class="tbl-wrap">
									<table class="tbl dense">
										<thead>
											<tr>
												<th>Name</th>
												<th>Kind</th>
												<th>Source</th>
											</tr>
										</thead>
										<tbody>
											{#each bundle.entrypoints.slice(0, MAX_ROWS) as point (point.id)}
												{@const href = fileHref(entry.repo, point.file)}
												<tr>
													<td class="mono">{point.name}</td>
													<td><span class="chip muted">{point.kind || '—'}</span></td>
													<td class="mono">
														{#if href}
															<a {href}>{fileLineLabel(point.file, point.line)}</a>
														{:else}
															{fileLineLabel(point.file, point.line) || '—'}
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								{#if bundle.entrypoints.length > MAX_ROWS}
									<p class="note">Showing {MAX_ROWS} of {bundle.entrypoints.length} entrypoints.</p>
								{/if}
							{/if}
						</section>
					</div>
				</Card>
			{/each}
		{/if}
	</div>
{/if}

<style>
	.err-list {
		margin: 4px 0 0;
		padding-left: 18px;
		display: grid;
		gap: 3px;
		overflow-wrap: anywhere;
	}
	.totals {
		gap: 6px;
	}
	.arch-section {
		display: grid;
		gap: 6px;
		min-width: 0;
	}
	.arch-section h3 {
		margin: 0;
		font: 600 12px/1.3 var(--cond);
		letter-spacing: 0.06em;
		text-transform: uppercase;
		color: var(--muted);
	}
	.empty {
		margin: 0;
	}
</style>
