<script lang="ts">
	import ActionForm from '$lib/actions/ActionForm.svelte';
	import {
		filterActions,
		groupActions,
		parseActionCatalog,
		targetChipVariant,
		targetLabel,
	} from '$lib/actions/catalog';
	import type { Capabilities, ProjectMeta } from '$lib/api/types';
	import Card from '$lib/ui/Card.svelte';
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import Unavailable from '$lib/ui/Unavailable.svelte';

	interface Data {
		actions: unknown;
		actionsError: string | null;
		project: ProjectMeta;
		capabilities?: Capabilities | null;
	}

	let { data }: { data: Data } = $props();

	let query = $state('');
	let targetFilter = $state('');
	let selectedId = $state('');

	const catalog = $derived(parseActionCatalog(data.actions));
	const actions = $derived(catalog?.actions ?? []);
	const targets = $derived.by(() => {
		const out: string[] = [];
		for (const action of actions) {
			const target = action.target.toLowerCase();
			if (target && !out.includes(target)) out.push(target);
		}
		return out;
	});
	const filtered = $derived(filterActions(actions, query, targetFilter));
	const groups = $derived(groupActions(filtered));
	const selected = $derived(actions.find((action) => action.id === selectedId) ?? null);
</script>

<svelte:head><title>Actions · {data.project.name} · Coding</title></svelte:head>

{#if data.actionsError}
	<Card title="Actions" sub="Project-level actions catalogued by the coding service (GET /api/actions).">
		<div class="stack">
			<Unavailable reason={data.actionsError} />
			<Callout kind="info" title="Actions catalogue unavailable">
				The grouped action catalogue is being merged into this service. Until GET /api/actions is available
				this page reports an honest unavailable state instead of failing or inventing actions.
			</Callout>
		</div>
	</Card>
{:else if !catalog}
	<Card title="Actions" sub="Project-level actions catalogued by the coding service (GET /api/actions).">
		<div class="stack">
			<Unavailable reason="The actions catalogue response was not in the expected version/actions shape." />
		</div>
	</Card>
{:else if actions.length === 0}
	<Card title="Actions" sub="Project-level actions catalogued by the coding service (GET /api/actions).">
		<p class="empty" data-testid="actions-empty">
			The actions catalogue is available (version {catalog.version}) but lists no actions yet.
		</p>
	</Card>
{:else}
	<div class="stack">
		<Card
			title="Actions"
			sub="Typed actions from GET /api/actions, grouped by capability. Forms are rendered from the field descriptors and built by POST /api/actions/build."
		>
			<div class="toolbar">
				<div class="field search-field">
					<label for="action-search">Search actions</label>
					<input
						id="action-search"
						class="input"
						type="search"
						bind:value={query}
						placeholder="Search by title, description, id or field"
						autocomplete="off"
					/>
				</div>
				<div class="field target-field">
					<label for="action-target">Target</label>
					<select id="action-target" class="input" bind:value={targetFilter}>
						<option value="">All targets</option>
						{#each targets as target (target)}
							<option value={target}>{targetLabel(target)}</option>
						{/each}
					</select>
				</div>
				<p class="muted count-line" data-testid="action-count">
					{filtered.length} of {actions.length} actions
				</p>
			</div>

			{#if groups.length === 0}
				<p class="empty" data-testid="actions-no-match">
					No actions match “{query}”{targetFilter ? ` for target ${targetLabel(targetFilter)}` : ''}. Clear
					the search or target filter to see the full catalogue.
				</p>
			{/if}
		</Card>

		<div class="actions-layout">
			<Card title="Catalogue" sub="Choose an action to open its typed form.">
				{#each groups as group (group.key)}
					<section class="group" data-testid={`action-group-${group.key}`}>
						<h3>
							{group.label}
							<span class="count">{group.actions.length}</span>
						</h3>
						<ul class="action-list">
							{#each group.actions as action (action.id)}
								<li>
									<button
										type="button"
										class="action-item"
										class:on={selectedId === action.id}
										aria-pressed={selectedId === action.id}
										data-testid={`action-${action.id}`}
										onclick={() => (selectedId = action.id)}
									>
										<span class="action-head">
											<span class="cell-title">{action.title}</span>
											<span class="chips">
												<Chip text={targetLabel(action.target)} variant={targetChipVariant(action.target)} />
												{#if action.destructive}
													<Chip text="destructive" variant="err" />
												{/if}
											</span>
										</span>
										<span class="action-desc">{action.description}</span>
										<span class="action-id mono">{action.id}</span>
									</button>
								</li>
							{/each}
						</ul>
					</section>
				{/each}
			</Card>

			<div class="detail">
				{#if selected}
					{#key selected.id}
						<ActionForm action={selected} project={data.project} capabilities={data.capabilities ?? null} />
					{/key}
				{:else}
					<Card title="Action form">
						<p class="empty" data-testid="action-none">
							Choose an action from the catalogue to fill its typed form.
						</p>
					</Card>
				{/if}
			</div>
		</div>
	</div>
{/if}

<style>
	.toolbar {
		display: flex;
		gap: 12px;
		align-items: flex-end;
		flex-wrap: wrap;
	}
	.search-field {
		flex: 1 1 240px;
		min-width: 0;
	}
	.target-field {
		flex: 0 1 180px;
		min-width: 140px;
	}
	.count-line {
		margin: 0 0 7px;
		font-size: 12.5px;
		white-space: nowrap;
	}
	.actions-layout {
		display: grid;
		grid-template-columns: minmax(260px, 360px) minmax(0, 1fr);
		gap: 16px;
		align-items: start;
	}
	.group {
		min-width: 0;
	}
	.group + .group {
		margin-top: 14px;
		padding-top: 12px;
		border-top: 1px solid var(--line-2);
	}
	.group h3 {
		margin: 0 0 8px;
		font: 600 13px/1.3 var(--cond);
		letter-spacing: 0.05em;
		text-transform: uppercase;
		color: var(--muted);
		display: flex;
		align-items: center;
		gap: 6px;
	}
	.group .count {
		font: 500 11px var(--mono);
		padding: 2px 6px;
		border-radius: 999px;
		background: var(--sunk);
		color: var(--muted);
		letter-spacing: 0;
	}
	.action-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 6px;
	}
	.action-item {
		width: 100%;
		text-align: left;
		display: grid;
		gap: 4px;
		padding: 9px 10px;
		border: 1px solid var(--line-2);
		border-radius: 6px;
		background: var(--panel);
		color: inherit;
		cursor: pointer;
		font: inherit;
		min-width: 0;
	}
	.action-item:hover {
		border-color: var(--muted);
	}
	.action-item.on {
		border-color: var(--accent);
		background: color-mix(in srgb, var(--accent) 7%, var(--panel));
	}
	.action-head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: 8px;
		flex-wrap: wrap;
		min-width: 0;
	}
	.action-desc {
		font-size: 12.5px;
		color: var(--muted);
		line-height: 1.4;
		overflow-wrap: anywhere;
	}
	.action-id {
		font-size: 11.5px;
		color: var(--faint);
		overflow-wrap: anywhere;
	}
	.detail {
		min-width: 0;
	}
	@media (max-width: 980px) {
		.actions-layout {
			grid-template-columns: minmax(0, 1fr);
		}
	}
</style>
