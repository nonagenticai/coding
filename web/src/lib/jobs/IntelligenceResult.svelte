<script lang="ts">
	import Callout from '$lib/ui/Callout.svelte';
	import Chip from '$lib/ui/Chip.svelte';
	import JsonView from '$lib/ui/JsonView.svelte';
	import { fmt } from '$lib/format';
	import { shortId } from '$lib/helpers';
	import type { IntelligenceResultView } from './results';

	let { view }: { view: IntelligenceResultView } = $props();

	const MAX_ROWS = 100;

	function kindLabel(kind: string): string {
		switch (kind) {
			case 'graph':
				return 'Code graph';
			case 'diagram':
				return 'Diagrams';
			case 'architecture':
				return 'Architecture';
			case 'traceability':
				return 'Traceability';
			case 'impact':
				return 'Impact analysis';
			default:
				return kind;
		}
	}
</script>

<section class="result-view" data-testid="intelligence-result" data-intelligence-kind={view.kind}>
	<header class="view-head">
		<h3>{kindLabel(view.kind)}</h3>
		{#if view.schema}<span class="mono schema">{view.schema}</span>{/if}
		{#if view.digest}<span class="mono muted" title={view.digest}>
				digest {shortId(view.digest, 12)}
			</span>{/if}
	</header>

	{#if view.workspaces.length > 0}
		<p class="muted">
			Workspaces:
			{view.workspaces
				.map((workspace) =>
					workspace.revision === null ? workspace.id : `${workspace.id} (revision ${workspace.revision})`,
				)
				.join(', ')}
		</p>
	{/if}

	{#if view.kind === 'graph' && view.graph}
		{const graph = $derived(view.graph)}
		<dl class="kvs">
			<dt>Files parsed</dt>
			<dd>{fmt.n(graph.files_parsed)}</dd>
			<dt>Files skipped</dt>
			<dd>{fmt.n(graph.files_skipped)}</dd>
			<dt>Nodes</dt>
			<dd>{fmt.n(graph.nodes.length)}</dd>
			<dt>Edges</dt>
			<dd>{fmt.n(graph.edges.length)}</dd>
		</dl>
		{#if graph.truncated}
			<Callout kind="gap" title="Graph truncated">
				A file, node or edge cap cut the graph short; the raw JSON carries the bounded document.
			</Callout>
		{/if}
		{#if Object.keys(graph.nodes_by_kind).length > 0}
			<p class="muted">
				Nodes by kind:
				{Object.entries(graph.nodes_by_kind)
					.map(([kind, count]) => `${kind} (${fmt.n(count)})`)
					.join(', ')}
			</p>
		{/if}
		{#if Object.keys(graph.edges_by_kind).length > 0}
			<p class="muted">
				Edges by kind:
				{Object.entries(graph.edges_by_kind)
					.map(([kind, count]) => `${kind} (${fmt.n(count)})`)
					.join(', ')}
			</p>
		{/if}
		{#if graph.nodes.length > 0}
			<div class="sub-block">
				<h4>Nodes</h4>
				<ul class="plain-list" aria-label="Graph nodes">
					{#each graph.nodes.slice(0, MAX_ROWS) as node, index (index)}
						<li>
							<span>
								<Chip text={node.kind} variant="muted" />
								<span class="mono">{node.name || node.id || '—'}</span>
								{#if node.language}<span class="muted"> · {node.language}</span>{/if}
							</span>
							<span class="mono muted">
								{node.path ??
									''}{#if node.start_line !== null}:{node.start_line}{#if node.end_line !== null && node.end_line !== node.start_line}–{node.end_line}{/if}{/if}
							</span>
						</li>
					{/each}
				</ul>
				{#if graph.nodes.length > MAX_ROWS}
					<p class="muted hint">
						Showing first {MAX_ROWS} of {fmt.n(graph.nodes.length)} nodes; see raw JSON for the rest.
					</p>
				{/if}
			</div>
		{/if}
		{#if graph.edges.length > 0}
			<div class="sub-block">
				<h4>Edges</h4>
				<ul class="plain-list" aria-label="Graph edges">
					{#each graph.edges.slice(0, MAX_ROWS) as edge, index (index)}
						<li>
							<span class="mono">
								{edge.from || '—'} → {edge.to || '—'}
								<span class="muted"> ({edge.kind}{edge.confidence ? `, ${edge.confidence}` : ''})</span>
							</span>
							<span class="mono muted">
								{edge.path ?? ''}{#if edge.line !== null}:{edge.line}{/if}
							</span>
						</li>
					{/each}
				</ul>
				{#if graph.edges.length > MAX_ROWS}
					<p class="muted hint">
						Showing first {MAX_ROWS} of {fmt.n(graph.edges.length)} edges; see raw JSON for the rest.
					</p>
				{/if}
			</div>
		{/if}
		{#if graph.analyses}
			{const analyses = $derived(graph.analyses)}
			<div class="sub-block" data-testid="graph-analyses">
				<h4>Graph analyses</h4>
				{#if analyses.requested.length > 0}
					<p class="muted">Requested: {analyses.requested.join(', ')}</p>
				{/if}
				{#if analyses.truncated}
					<Callout kind="gap" title="Graph analyses truncated">
						A cap cut the analyses short; the raw JSON carries the bounded report.
					</Callout>
				{/if}
				{#if analyses.cycles}
					{const cycles = $derived(analyses.cycles)}
					<p class="muted">
						Cycles: {fmt.n(cycles.cycles.length)} over {fmt.n(cycles.modules)} modules and {fmt.n(
							cycles.edges,
						)} edges
						{#if cycles.method}· method {cycles.method}{/if}
					</p>
					{#if cycles.cycles.length > 0}
						<ul class="plain-list" aria-label="Module cycles">
							{#each cycles.cycles.slice(0, MAX_ROWS) as cycle, index (index)}
								<li><code>{cycle.join(' → ')}</code></li>
							{/each}
						</ul>
					{/if}
				{/if}
				{#if analyses.coupling.length > 0}
					<ul class="plain-list" aria-label="Module coupling">
						{#each analyses.coupling.slice(0, MAX_ROWS) as row, index (index)}
							<li>
								<span><code>{row.module || '—'}</code></span>
								<span class="muted">
									{fmt.n(row.files)} files · {fmt.n(row.symbols)} symbols · afferent {fmt.n(row.afferent)}
									· efferent {fmt.n(row.efferent)} · instability {row.instability_permille}/1000
								</span>
							</li>
						{/each}
					</ul>
				{/if}
				{#if analyses.routes.length > 0}
					<ul class="plain-list" aria-label="Graph routes">
						{#each analyses.routes.slice(0, MAX_ROWS) as route, index (index)}
							<li>
								<span>
									<code>{route.method || '—'} {route.route || '—'}</code>
									<span class="muted">
										· {route.framework || 'route'}{route.handler ? ` · ${route.handler}` : ''}
									</span>
								</span>
								<span class="mono muted">
									{route.file || '—'}{#if route.line !== null}:{route.line}{/if}
								</span>
							</li>
						{/each}
					</ul>
					{#if analyses.routes.length > MAX_ROWS}
						<p class="muted hint">Showing first {MAX_ROWS} of {fmt.n(analyses.routes.length)} routes.</p>
					{/if}
				{/if}
				{#if analyses.dead_code}
					{const dead = $derived(analyses.dead_code)}
					<p class="muted">
						Dead-code candidates: {fmt.n(dead.total)} ({dead.candidates.length} shown)
						{#if dead.method}· method {dead.method}{/if}
					</p>
					{#if dead.truncated}
						<Callout kind="gap" title="Dead-code list truncated">
							Only the first bounded candidates are listed.
						</Callout>
					{/if}
					{#if dead.candidates.length > 0}
						<ul class="plain-list" aria-label="Dead-code candidates">
							{#each dead.candidates.slice(0, MAX_ROWS) as candidate, index (index)}
								<li>
									<span>
										<code>{candidate.name || candidate.id || '—'}</code>
										<span class="muted">
											· {candidate.kind || 'symbol'}{candidate.reason ? ` · ${candidate.reason}` : ''}
										</span>
									</span>
									<span class="mono muted">
										{candidate.path || '—'}{#if candidate.line !== null}:{candidate.line}{/if}
									</span>
								</li>
							{/each}
						</ul>
					{/if}
				{/if}
				{#if analyses.boundaries}
					{const boundaries = $derived(analyses.boundaries)}
					<p class="muted">
						Boundary rules checked: {fmt.n(boundaries.rules_checked)} · violations: {fmt.n(
							boundaries.violations.length,
						)}
						· config {boundaries.config_found ? 'found' : 'missing'}
						{#if boundaries.method}· method {boundaries.method}{/if}
					</p>
					{#if boundaries.violations.length > 0}
						<ul class="plain-list" aria-label="Boundary violations">
							{#each boundaries.violations.slice(0, MAX_ROWS) as violation, index (index)}
								<li>
									<span>
										<Chip text={violation.rule || 'rule'} variant="err" />
										{violation.from_module || '—'} → {violation.to_module || '—'}
									</span>
									<span class="mono muted">
										{violation.from_file || '—'} → {violation.to_file || '—'}
									</span>
								</li>
							{/each}
						</ul>
					{/if}
				{/if}
			</div>
		{/if}
	{/if}

	{#if view.kind === 'diagram' && view.diagram}
		{const diagrams = $derived(view.diagram.diagrams)}
		{#if diagrams.length === 0}
			<p class="muted empty">No diagrams were generated.</p>
		{/if}
		{#each diagrams as diagram, index (index)}
			<article class="report" data-testid="diagram-item">
				<header class="report-head">
					<h4>{diagram.kind}</h4>
					{#if diagram.method}<span class="muted">method {diagram.method}</span>{/if}
					<Chip text={`${diagram.nodes.length} nodes`} variant="muted" />
					<Chip text={`${diagram.edges.length} edges`} variant="muted" />
					{#if diagram.digest}
						<span class="mono muted" title={diagram.digest}>digest {shortId(diagram.digest, 12)}</span>
					{/if}
				</header>
				{#if diagram.truncated}
					<Callout kind="gap" title="Diagram truncated">An element cap cut this diagram short.</Callout>
				{/if}
				{#if diagram.nodes.length > 0}
					<ul class="plain-list" aria-label="Diagram nodes">
						{#each diagram.nodes.slice(0, MAX_ROWS) as node, nodeIndex (nodeIndex)}
							<li>
								<span>
									<Chip text={node.kind || 'node'} variant="muted" />
									{node.label || node.id || '—'}
								</span>
								<span class="mono muted">
									{node.path ?? ''}{#if node.line !== null}:{node.line}{/if}
								</span>
							</li>
						{/each}
					</ul>
				{/if}
				{#if diagram.edges.length > 0}
					<ul class="plain-list" aria-label="Diagram edges">
						{#each diagram.edges.slice(0, MAX_ROWS) as edge, edgeIndex (edgeIndex)}
							<li>
								<span class="mono">{edge.from || '—'} → {edge.to || '—'}</span>
								<span class="muted">
									{edge.kind}{edge.label ? ` · ${edge.label}` : ''}
								</span>
							</li>
						{/each}
					</ul>
				{/if}
				{#each Object.entries(diagram.formats) as [format, text] (format)}
					<details class="format-render">
						<summary>{format}</summary>
						<pre class="code">{text}</pre>
					</details>
				{/each}
			</article>
		{/each}
	{/if}

	{#if view.kind === 'architecture' && view.architecture}
		{const arch = $derived(view.architecture)}
		<dl class="kvs">
			<dt>Components</dt>
			<dd>{fmt.n(arch.components.length)}</dd>
			<dt>Interfaces</dt>
			<dd>{fmt.n(arch.interfaces.length)}</dd>
			<dt>Data entities</dt>
			<dd>{fmt.n(arch.data.length)}</dd>
			<dt>External dependencies</dt>
			<dd>{fmt.n(arch.external_dependencies.length)}</dd>
			<dt>Integrations</dt>
			<dd>{fmt.n(arch.integrations.length)}</dd>
			<dt>Entrypoints</dt>
			<dd>{fmt.n(arch.entrypoints.length)}</dd>
		</dl>
		{#if arch.components.length > 0}
			<div class="sub-block">
				<h4>Components</h4>
				<ul class="plain-list" aria-label="Architecture components">
					{#each arch.components as component, index (index)}
						<li>
							<span>
								<code>{component.name || component.id || '—'}</code>
								<span class="muted">
									· {component.kind || 'component'}{component.path ? ` · ${component.path}` : ''}
								</span>
							</span>
							<span class="muted">
								{fmt.n(component.files)} files · {fmt.n(component.symbols)} symbols
								{#if component.languages.length > 0}
									· {component.languages.join(', ')}{/if}
							</span>
						</li>
					{/each}
				</ul>
			</div>
		{/if}
		{#if arch.interfaces.length > 0}
			<div class="sub-block">
				<h4>Interfaces</h4>
				<ul class="plain-list" aria-label="Architecture interfaces">
					{#each arch.interfaces.slice(0, MAX_ROWS) as iface, index (index)}
						<li>
							<span>
								<code>{iface.method || '—'} {iface.route || iface.id || ''}</code>
								<span class="muted">
									· {iface.kind || 'interface'}{iface.framework ? ` · ${iface.framework}` : ''}{iface.handler
										? ` · ${iface.handler}`
										: ''}
								</span>
							</span>
							<span class="mono muted">
								{iface.file || '—'}{#if iface.line !== null}:{iface.line}{/if}
							</span>
						</li>
					{/each}
				</ul>
				{#if arch.interfaces.length > MAX_ROWS}
					<p class="muted hint">Showing first {MAX_ROWS} of {fmt.n(arch.interfaces.length)} interfaces.</p>
				{/if}
			</div>
		{/if}
		{#if arch.data.length > 0}
			<div class="sub-block">
				<h4>Data entities</h4>
				<ul class="plain-list" aria-label="Data entities">
					{#each arch.data as entity, index (index)}
						<li>
							<span>
								<code>{entity.name || entity.id || '—'}</code>
								<span class="muted">
									· {entity.columns.length} column{entity.columns.length === 1 ? '' : 's'}
								</span>
							</span>
							<span class="mono muted">
								{entity.file || '—'}{#if entity.line !== null}:{entity.line}{/if}
							</span>
						</li>
					{/each}
				</ul>
			</div>
		{/if}
		{#if arch.external_dependencies.length > 0}
			<div class="sub-block">
				<h4>External dependencies</h4>
				<ul class="plain-list" aria-label="External dependencies">
					{#each arch.external_dependencies.slice(0, MAX_ROWS) as dep, index (index)}
						<li>
							<span>
								<code>{dep.name || dep.id || '—'}</code>
								<span class="muted"> · {dep.ecosystem || 'dependency'}</span>
							</span>
							<span class="mono muted">{dep.manifest ?? ''}</span>
						</li>
					{/each}
				</ul>
				{#if arch.external_dependencies.length > MAX_ROWS}
					<p class="muted hint">
						Showing first {MAX_ROWS} of {fmt.n(arch.external_dependencies.length)} dependencies.
					</p>
				{/if}
			</div>
		{/if}
		{#if arch.integrations.length > 0}
			<div class="sub-block">
				<h4>Integrations</h4>
				<ul class="plain-list" aria-label="Integrations">
					{#each arch.integrations as item, index (index)}
						<li>
							<span>
								<code>{item.name || item.id || '—'}</code>
								<span class="muted"> · {item.kind || 'integration'}</span>
							</span>
							<span class="mono muted">
								{item.file || '—'}{#if item.line !== null}:{item.line}{/if}
							</span>
						</li>
					{/each}
				</ul>
			</div>
		{/if}
		{#if arch.entrypoints.length > 0}
			<div class="sub-block">
				<h4>Entrypoints</h4>
				<ul class="plain-list" aria-label="Entrypoints">
					{#each arch.entrypoints as item, index (index)}
						<li>
							<span>
								<code>{item.name || item.id || '—'}</code>
								<span class="muted"> · {item.kind || 'entrypoint'}</span>
							</span>
							<span class="mono muted">
								{item.file || '—'}{#if item.line !== null}:{item.line}{/if}
							</span>
						</li>
					{/each}
				</ul>
			</div>
		{/if}
		{#if arch.dependency_edges.length > 0}
			<div class="sub-block">
				<h4>Component dependencies</h4>
				<ul class="plain-list" aria-label="Component dependency edges">
					{#each arch.dependency_edges.slice(0, MAX_ROWS) as edge, index (index)}
						<li><span class="mono">{edge.from || '—'} → {edge.to || '—'}</span></li>
					{/each}
				</ul>
				{#if arch.dependency_edges.length > MAX_ROWS}
					<p class="muted hint">Showing first {MAX_ROWS} of {fmt.n(arch.dependency_edges.length)} edges.</p>
				{/if}
			</div>
		{/if}
		{#if arch.rules !== null && arch.rules !== undefined}
			<details class="format-render">
				<summary>Architecture rules</summary>
				<JsonView value={arch.rules} />
			</details>
		{/if}
	{/if}

	{#if view.kind === 'traceability' && view.traceability}
		{const trace = $derived(view.traceability)}
		<dl class="kvs">
			<dt>Scenarios</dt>
			<dd>{fmt.n(trace.counts.scenarios)}</dd>
			<dt>Scenarios without test</dt>
			<dd>{fmt.n(trace.counts.scenarios_without_test)}</dd>
			<dt>Anchors matched</dt>
			<dd>{fmt.n(trace.counts.anchors_matched)}</dd>
			<dt>Anchors missing</dt>
			<dd>{fmt.n(trace.counts.anchors_missing)}</dd>
			<dt>Anchors ambiguous</dt>
			<dd>{fmt.n(trace.counts.anchors_ambiguous)}</dd>
			<dt>Gaps</dt>
			<dd>{fmt.n(trace.counts.gaps)}</dd>
			<dt>Unmapped components</dt>
			<dd>{fmt.n(trace.counts.unmapped_components)}</dd>
			<dt>Unmapped routes</dt>
			<dd>{fmt.n(trace.counts.unmapped_routes)}</dd>
		</dl>
		{#if trace.gaps.length > 0}
			<div class="sub-block">
				<h4>Gaps</h4>
				<ul class="plain-list" aria-label="Traceability gaps">
					{#each trace.gaps as gap, index (index)}
						<li>
							<span><Chip text={gap.kind || 'gap'} variant="warn" /> <code>{gap.id || '—'}</code></span>
							<span class="muted">{gap.detail}</span>
						</li>
					{/each}
				</ul>
			</div>
		{/if}
		{#if trace.scenarios.length > 0}
			<div class="sub-block">
				<h4>Scenarios</h4>
				<ul class="plain-list" aria-label="Traceability scenarios">
					{#each trace.scenarios.slice(0, MAX_ROWS) as scenario, index (index)}
						<li>
							<span>
								<Chip text={scenario.status || 'unknown'} variant="muted" />
								<code>{scenario.name || scenario.id || '—'}</code>
								{#if scenario.feature}<span class="muted"> · {scenario.feature}</span>{/if}
							</span>
							<span class="mono muted">
								{scenario.path || '—'}{#if scenario.line !== null}:{scenario.line}{/if}
								{#if scenario.tests.length > 0}
									· tests {scenario.tests.join(', ')}{/if}
							</span>
						</li>
					{/each}
				</ul>
				{#if trace.scenarios.length > MAX_ROWS}
					<p class="muted hint">Showing first {MAX_ROWS} of {fmt.n(trace.scenarios.length)} scenarios.</p>
				{/if}
			</div>
		{/if}
		{#if trace.anchors.length > 0}
			<div class="sub-block">
				<h4>Anchors</h4>
				<ul class="plain-list" aria-label="Traceability anchors">
					{#each trace.anchors.slice(0, MAX_ROWS) as anchor, index (index)}
						<li>
							<span>
								<Chip text={anchor.status || 'unknown'} variant="muted" />
								<code>{anchor.id || '—'}</code>
								{#if anchor.kind}<span class="muted"> · {anchor.kind}</span>{/if}
							</span>
							<span class="muted">
								{anchor.matches.length} match{anchor.matches.length === 1 ? '' : 'es'}
							</span>
						</li>
					{/each}
				</ul>
				{#if trace.anchors.length > MAX_ROWS}
					<p class="muted hint">Showing first {MAX_ROWS} of {fmt.n(trace.anchors.length)} anchors.</p>
				{/if}
			</div>
		{/if}
		{#if trace.unmapped.components.length > 0 || trace.unmapped.routes.length > 0}
			<div class="sub-block">
				<h4>Unmapped code</h4>
				{#if trace.unmapped.components.length > 0}
					<p class="muted">Components: <span class="mono">{trace.unmapped.components.join(', ')}</span></p>
				{/if}
				{#if trace.unmapped.routes.length > 0}
					<p class="muted">Routes: <span class="mono">{trace.unmapped.routes.join(', ')}</span></p>
				{/if}
			</div>
		{/if}
	{/if}

	{#if view.kind === 'impact' && view.impact}
		{const impact = $derived(view.impact)}
		<dl class="kvs">
			<dt>Changed paths</dt>
			<dd>{fmt.n(impact.counts.changed_paths)}</dd>
			<dt>Affected files</dt>
			<dd>{fmt.n(impact.counts.files)}</dd>
			<dt>Affected symbols</dt>
			<dd>{fmt.n(impact.counts.symbols)}</dd>
			<dt>Affected components</dt>
			<dd>{fmt.n(impact.counts.components)}</dd>
			<dt>Affected routes</dt>
			<dd>{fmt.n(impact.counts.routes)}</dd>
			<dt>Affected tests</dt>
			<dd>{fmt.n(impact.counts.tests)}</dd>
			<dt>Affected scenarios</dt>
			<dd>{fmt.n(impact.counts.scenarios)}</dd>
		</dl>
		{#if impact.truncated}
			<Callout kind="gap" title="Impact report truncated">A closure cap cut the affected set short.</Callout>
		{/if}
		{#if impact.changed_paths.length > 0}
			<div class="sub-block">
				<h4>Changed paths</h4>
				<ul class="plain-list">
					{#each impact.changed_paths as path, index (index)}
						<li><code>{path}</code></li>
					{/each}
				</ul>
			</div>
		{/if}
		{#each Object.entries(impact.affected) as [group, items] (group)}
			{#if items.length > 0}
				<div class="sub-block">
					<h4>Affected {group}</h4>
					<ul class="plain-list" aria-label={`Affected ${group}`}>
						{#each items as item, index (index)}
							<li><code>{item}</code></li>
						{/each}
					</ul>
				</div>
			{/if}
		{/each}
	{/if}
</section>

<style>
	.result-view,
	.sub-block,
	.report {
		display: grid;
		gap: 10px;
		min-width: 0;
	}
	.view-head,
	.report-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 5px 10px;
		min-width: 0;
	}
	.view-head h3 {
		margin: 0;
		font: 600 15px/1.3 var(--cond);
	}
	.sub-block h4,
	.report-head h4 {
		margin: 0;
		font: 600 13px/1.3 var(--cond);
	}
	.schema {
		font-size: 11.5px;
		color: var(--muted);
	}
	.report {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 12px;
		background: var(--panel);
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
	code {
		font-family: var(--mono);
		font-size: 11.5px;
	}
	.format-render summary {
		cursor: pointer;
		font-size: 12.5px;
		color: var(--muted);
	}
	.format-render[open] summary {
		margin-bottom: 6px;
	}
	.format-render pre {
		margin: 0;
		max-height: 360px;
		overflow: auto;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	.empty,
	.hint {
		margin: 0;
	}
	p.muted {
		margin: 0;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
</style>
