// Pure derivations over the `POST /api/projects/architecture` response.
// Real contract (src/routes/projects.rs, src/intelligence/architecture.rs):
//   { schema: "coding.project_architecture/1",
//     repos: [{ repo: string, architecture: ArchitectureBundle }],
//     errors: [{ repo, error }] }
// ArchitectureBundle (`coding.architecture/1`) has components, interfaces, data,
// external_dependencies, integrations, entrypoints, dependency_edges and digest.
// It carries NO boundary-rule validation results yet; that gap is reported explicitly.

import type { ProjectRepo, ProjectRepoError } from '$lib/api/types';
import { sourceFileHref } from './graph';

export const PROJECT_ARCHITECTURE_SCHEMA = 'coding.project_architecture/1';
export const ARCHITECTURE_SCHEMA = 'coding.architecture/1';

export const RULE_VALIDATION_TITLE = 'Rule validation not computed';
export const RULE_VALIDATION_NOTE =
	'The project architecture bundle (coding.architecture/1) does not include boundary-rule validation results yet. ' +
	'Boundary rules are evaluated by the boundaries analysis on POST /api/workspaces/graph for one workspace at a time ' +
	'and are not aggregated by POST /api/projects/architecture. No pass/fail result is shown because none was returned.';

export const ARCHITECTURE_LAYER_NOTE =
	'Components are labelled by the bundle as component (manifest root) or directory. The bundle carries no separate layer model.';

export interface ArchitectureComponent {
	id: string;
	name: string;
	path: string;
	kind: string;
	languages: string[];
	files: number;
	symbols: number;
	dependencies: string[];
}

export interface ArchitectureInterface {
	id: string;
	kind: string;
	method: string;
	route: string;
	framework: string;
	handler: string | null;
	component: string | null;
	file: string;
	line: number;
}

export interface ArchitectureColumn {
	name: string;
	type_hint: string;
}

export interface ArchitectureDataEntity {
	id: string;
	name: string;
	columns: ArchitectureColumn[];
	file: string;
	line: number;
	source: string;
}

export interface ArchitectureExternalDependency {
	id: string;
	name: string;
	ecosystem: string;
	manifest?: string;
}

export interface ArchitectureIntegration {
	id: string;
	kind: string;
	name: string;
	file: string;
	line: number;
}

export interface ArchitectureEntrypoint {
	id: string;
	name: string;
	kind: string;
	file: string;
	line: number;
}

export interface ComponentDependency {
	from: string;
	to: string;
}

export interface ArchitectureBundle {
	schema: string;
	components: ArchitectureComponent[];
	interfaces: ArchitectureInterface[];
	data: ArchitectureDataEntity[];
	external_dependencies: ArchitectureExternalDependency[];
	integrations: ArchitectureIntegration[];
	entrypoints: ArchitectureEntrypoint[];
	dependency_edges: ComponentDependency[];
	digest: string;
}

export interface RepoArchitecture {
	repo: string;
	bundle: ArchitectureBundle;
}

export interface NormalizedArchitecture {
	schema: string;
	repos: RepoArchitecture[];
	errors: ProjectRepoError[];
}

function asRecord(value: unknown): Record<string, unknown> | null {
	return value !== null && typeof value === 'object' && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

const str = (value: unknown): string => (typeof value === 'string' ? value : '');
const strArray = (value: unknown): string[] =>
	Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
const finiteNumber = (value: unknown): number | undefined =>
	typeof value === 'number' && Number.isFinite(value) ? value : undefined;
const optionalString = (value: unknown): string | null =>
	typeof value === 'string' && value !== '' ? value : null;

function normalizeComponent(raw: unknown): ArchitectureComponent | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const id = str(rec.id);
	if (!id) return null;
	const path = str(rec.path);
	const name = str(rec.name) || path || id;
	return {
		id,
		name,
		path,
		kind: str(rec.kind),
		languages: strArray(rec.languages),
		files: finiteNumber(rec.files) ?? 0,
		symbols: finiteNumber(rec.symbols) ?? 0,
		dependencies: strArray(rec.dependencies),
	};
}

function normalizeInterface(raw: unknown): ArchitectureInterface | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const id = str(rec.id);
	if (!id) return null;
	return {
		id,
		kind: str(rec.kind),
		method: str(rec.method),
		route: str(rec.route),
		framework: str(rec.framework),
		handler: optionalString(rec.handler),
		component: optionalString(rec.component),
		file: str(rec.file),
		line: finiteNumber(rec.line) ?? 0,
	};
}

function normalizeDataEntity(raw: unknown): ArchitectureDataEntity | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const id = str(rec.id);
	if (!id) return null;
	const columns: ArchitectureColumn[] = [];
	for (const item of Array.isArray(rec.columns) ? rec.columns : []) {
		const col = asRecord(item);
		const name = str(col?.name);
		if (col && name) columns.push({ name, type_hint: str(col.type_hint) });
	}
	return {
		id,
		name: str(rec.name) || id,
		columns,
		file: str(rec.file),
		line: finiteNumber(rec.line) ?? 0,
		source: str(rec.source),
	};
}

function normalizeExternalDependency(raw: unknown): ArchitectureExternalDependency | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const id = str(rec.id);
	if (!id) return null;
	const out: ArchitectureExternalDependency = {
		id,
		name: str(rec.name) || id,
		ecosystem: str(rec.ecosystem),
	};
	const manifest = optionalString(rec.manifest);
	if (manifest) out.manifest = manifest;
	return out;
}

function normalizeIntegration(raw: unknown): ArchitectureIntegration | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const id = str(rec.id);
	if (!id) return null;
	return {
		id,
		kind: str(rec.kind),
		name: str(rec.name) || id,
		file: str(rec.file),
		line: finiteNumber(rec.line) ?? 0,
	};
}

function normalizeEntrypoint(raw: unknown): ArchitectureEntrypoint | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const id = str(rec.id);
	if (!id) return null;
	return {
		id,
		name: str(rec.name) || id,
		kind: str(rec.kind),
		file: str(rec.file),
		line: finiteNumber(rec.line) ?? 0,
	};
}

function normalizeDependencyEdge(raw: unknown): ComponentDependency | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const from = str(rec.from);
	const to = str(rec.to);
	if (!from || !to) return null;
	return { from, to };
}

function mapDefined<T>(value: unknown, map: (raw: unknown) => T | null): T[] {
	if (!Array.isArray(value)) return [];
	const out: T[] = [];
	for (const item of value) {
		const mapped = map(item);
		if (mapped !== null) out.push(mapped);
	}
	return out;
}

export function normalizeBundle(raw: unknown): ArchitectureBundle | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	return {
		schema: str(rec.schema),
		components: mapDefined(rec.components, normalizeComponent),
		interfaces: mapDefined(rec.interfaces, normalizeInterface),
		data: mapDefined(rec.data, normalizeDataEntity),
		external_dependencies: mapDefined(rec.external_dependencies, normalizeExternalDependency),
		integrations: mapDefined(rec.integrations, normalizeIntegration),
		entrypoints: mapDefined(rec.entrypoints, normalizeEntrypoint),
		dependency_edges: mapDefined(rec.dependency_edges, normalizeDependencyEdge),
		digest: str(rec.digest),
	};
}

/** Leniently normalise a `POST /api/projects/architecture` response. */
export function normalizeArchitectureResponse(raw: unknown): NormalizedArchitecture {
	const root = asRecord(raw);
	const repos: RepoArchitecture[] = [];
	for (const item of Array.isArray(root?.repos) ? root.repos : []) {
		const rec = asRecord(item);
		const repo = str(rec?.repo);
		if (!rec || !repo) continue;
		const bundle = normalizeBundle(rec.architecture);
		if (bundle) repos.push({ repo, bundle });
	}
	const errors: ProjectRepoError[] = [];
	for (const item of Array.isArray(root?.errors) ? root.errors : []) {
		const rec = asRecord(item);
		const repo = str(rec?.repo);
		const message = str(rec?.error);
		if (repo && message) errors.push({ repo, error: message });
	}
	return { schema: str(root?.schema), repos, errors };
}

// ── Boundaries / dependencies / summaries ──

export interface ArchitectureTotals {
	components: number;
	interfaces: number;
	data: number;
	externalDependencies: number;
	integrations: number;
	entrypoints: number;
	dependencyEdges: number;
}

export function architectureTotals(bundle: ArchitectureBundle): ArchitectureTotals {
	return {
		components: bundle.components.length,
		interfaces: bundle.interfaces.length,
		data: bundle.data.length,
		externalDependencies: bundle.external_dependencies.length,
		integrations: bundle.integrations.length,
		entrypoints: bundle.entrypoints.length,
		dependencyEdges: boundaryEdges(bundle).length,
	};
}

export function componentLabel(bundle: ArchitectureBundle, id: string): string {
	const component = bundle.components.find((item) => item.id === id);
	if (!component) return id;
	return component.path || component.name || component.id;
}

export interface BoundaryEdgeRow {
	key: string;
	from: string;
	to: string;
	fromLabel: string;
	toLabel: string;
	knownFrom: boolean;
	knownTo: boolean;
}

/** Component dependency edges from `dependency_edges` and each component's `dependencies`. */
export function boundaryEdges(bundle: ArchitectureBundle): BoundaryEdgeRow[] {
	const ids = new Set(bundle.components.map((component) => component.id));
	const pairs = new Map<string, ComponentDependency>();
	for (const edge of bundle.dependency_edges) {
		pairs.set(`${edge.from}\u0000${edge.to}`, edge);
	}
	for (const component of bundle.components) {
		for (const target of component.dependencies) {
			if (!target) continue;
			pairs.set(`${component.id}\u0000${target}`, { from: component.id, to: target });
		}
	}
	return [...pairs.values()]
		.map((edge) => ({
			key: `${edge.from} -> ${edge.to}`,
			from: edge.from,
			to: edge.to,
			fromLabel: componentLabel(bundle, edge.from),
			toLabel: componentLabel(bundle, edge.to),
			knownFrom: ids.has(edge.from),
			knownTo: ids.has(edge.to),
		}))
		.sort(
			(a, b) =>
				a.fromLabel.localeCompare(b.fromLabel) ||
				a.toLabel.localeCompare(b.toLabel) ||
				a.from.localeCompare(b.from) ||
				a.to.localeCompare(b.to),
		);
}

export interface RuleValidationView {
	status: 'not_computed' | 'unavailable';
	title: string;
	detail: string;
}

/** Honest rule-validation state: the current bundle contract has no rule results. */
export function projectRuleValidation(
	architecture: NormalizedArchitecture | null | undefined,
): RuleValidationView {
	if (!architecture) {
		return {
			status: 'unavailable',
			title: 'Rule validation unavailable',
			detail: 'The architecture response was not available, so no rule-validation state can be shown.',
		};
	}
	return { status: 'not_computed', title: RULE_VALIDATION_TITLE, detail: RULE_VALIDATION_NOTE };
}

/** Files-page link for an architecture artifact anchored at a repository-relative path. */
export function architectureSourceHref(
	projectId: string,
	repos: Pick<ProjectRepo, 'name' | 'workspace_id'>[] | null | undefined,
	repoName: string,
	filePath: string,
): string {
	return sourceFileHref(projectId, repos, repoName, filePath);
}

/** `file:line` label; just `file` when line is missing/zero. */
export function fileLineLabel(file: string, line?: number | null): string {
	if (!file) return '';
	return line && line > 0 ? `${file}:${line}` : file;
}
