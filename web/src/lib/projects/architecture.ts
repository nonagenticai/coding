// Pure derivations over the `POST /api/projects/architecture` response.
// Real contract (src/routes/projects.rs, src/intelligence/architecture.rs):
//   { schema: "coding.project_architecture/1",
//     repos: [{ repo: string, architecture: ArchitectureBundle }],
//     errors: [{ repo, error }] }
// ArchitectureBundle (`coding.architecture/1`) has components, interfaces, data,
// external_dependencies, integrations, entrypoints, dependency_edges, an optional `rules`
// report (`coding.architecture_rules/1`, present when the graph was evaluated) and digest.
// When `rules` is absent the UI reports the not-computed state explicitly instead of
// inventing a pass/fail result.

import type { ProjectRepo, ProjectRepoError } from '$lib/api/types';
import { sourceFileHref } from './graph';

export const PROJECT_ARCHITECTURE_SCHEMA = 'coding.project_architecture/1';
export const ARCHITECTURE_SCHEMA = 'coding.architecture/1';
export const RULES_SCHEMA = 'coding.architecture_rules/1';

export const RULE_VALIDATION_TITLE = 'Rule validation not computed';
export const RULE_VALIDATION_NOTE =
	'No architecture rules report (ArchitectureBundle.rules) was returned with this bundle, so no boundary-rule ' +
	'pass/fail result is shown. Rules are evaluated from .coding/architecture.json when the service builds the graph; ' +
	'no result is shown because none was returned.';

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

/** One graph import edge that violates an architecture rule (`RuleOffendingEdge`). */
export interface RuleOffendingEdge {
	from: string;
	to: string;
	from_file?: string;
	to_file?: string;
	path?: string;
	line?: number;
}

/** One evaluated architecture rule (`RuleEvaluation`). */
export interface RuleEvaluation {
	index: number;
	name: string;
	kind: string;
	/** `pass`, `fail` or `not_computed` (any other value is treated as not computed). */
	status: string;
	reason?: string;
	unit: string;
	checked_edges: number;
	offending_total: number;
	offending_edges: RuleOffendingEdge[];
	violating_units: string[];
	cycles: string[][];
	truncated: boolean;
}

/** The architecture-rules report (`RulesReport`) carried on an ArchitectureBundle. */
export interface RulesReport {
	schema: string;
	method: string;
	graph_digest: string;
	graph_truncated: boolean;
	rules: RuleEvaluation[];
	passed: number;
	failed: number;
	not_computed: number;
	offending_total: number;
	truncated: boolean;
	config_error?: string;
	digest: string;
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
	rules?: RulesReport;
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

function normalizeOffendingEdge(raw: unknown): RuleOffendingEdge | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const from = str(rec.from);
	const to = str(rec.to);
	if (!from || !to) return null;
	const edge: RuleOffendingEdge = { from, to };
	const fromFile = optionalString(rec.from_file);
	if (fromFile) edge.from_file = fromFile;
	const toFile = optionalString(rec.to_file);
	if (toFile) edge.to_file = toFile;
	const path = optionalString(rec.path);
	if (path) edge.path = path;
	const line = finiteNumber(rec.line);
	if (line !== undefined) edge.line = line;
	return edge;
}

function normalizeStringMatrix(raw: unknown): string[][] {
	if (!Array.isArray(raw)) return [];
	const out: string[][] = [];
	for (const item of raw) {
		const cycle = strArray(item);
		if (cycle.length > 0) out.push(cycle);
	}
	return out;
}

function normalizeRuleEvaluation(raw: unknown): RuleEvaluation | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const name = str(rec.name);
	const kind = str(rec.kind);
	const status = str(rec.status);
	if (!name && !kind && !status) return null;
	const evaluation: RuleEvaluation = {
		index: finiteNumber(rec.index) ?? 0,
		name: name || kind || 'unnamed rule',
		kind,
		status: status || 'not_computed',
		unit: str(rec.unit),
		checked_edges: finiteNumber(rec.checked_edges) ?? 0,
		offending_total: finiteNumber(rec.offending_total) ?? 0,
		offending_edges: mapDefined(rec.offending_edges, normalizeOffendingEdge),
		violating_units: strArray(rec.violating_units),
		cycles: normalizeStringMatrix(rec.cycles),
		truncated: rec.truncated === true,
	};
	const reason = optionalString(rec.reason);
	if (reason) evaluation.reason = reason;
	return evaluation;
}

function normalizeRulesReport(raw: unknown): RulesReport | undefined {
	const rec = asRecord(raw);
	if (!rec) return undefined;
	const report: RulesReport = {
		schema: str(rec.schema),
		method: str(rec.method),
		graph_digest: str(rec.graph_digest),
		graph_truncated: rec.graph_truncated === true,
		rules: mapDefined(rec.rules, normalizeRuleEvaluation),
		passed: finiteNumber(rec.passed) ?? 0,
		failed: finiteNumber(rec.failed) ?? 0,
		not_computed: finiteNumber(rec.not_computed) ?? 0,
		offending_total: finiteNumber(rec.offending_total) ?? 0,
		truncated: rec.truncated === true,
		digest: str(rec.digest),
	};
	const configError = optionalString(rec.config_error);
	if (configError) report.config_error = configError;
	return report;
}

export function normalizeBundle(raw: unknown): ArchitectureBundle | null {
	const rec = asRecord(raw);
	if (!rec) return null;
	const bundle: ArchitectureBundle = {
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
	const rules = normalizeRulesReport(rec.rules);
	if (rules) bundle.rules = rules;
	return bundle;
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

export interface RuleReportCounts {
	passed: number;
	failed: number;
	notComputed: number;
	total: number;
}

/**
 * Count rule evaluations by status. Any status other than `pass` or `fail` (including an
 * unknown value) is counted as not computed — a rule that could not be evaluated never passes.
 */
export function ruleReportCounts(report: RulesReport): RuleReportCounts {
	if (report.rules.length === 0) {
		const passed = report.passed;
		const failed = report.failed;
		const notComputed = report.not_computed;
		return { passed, failed, notComputed, total: passed + failed + notComputed };
	}
	let passed = 0;
	let failed = 0;
	let notComputed = 0;
	for (const rule of report.rules) {
		if (rule.status === 'pass') passed += 1;
		else if (rule.status === 'fail') failed += 1;
		else notComputed += 1;
	}
	return { passed, failed, notComputed, total: passed + failed + notComputed };
}

export interface RuleValidationView {
	status: 'not_computed' | 'unavailable' | 'computed';
	title: string;
	detail: string;
	passed: number;
	failed: number;
	notComputed: number;
	offendingTotal: number;
	truncated: boolean;
	configErrors: string[];
}

/** Readable location for one offending import edge, when the report carries one. */
export function offendingEdgeDetail(edge: RuleOffendingEdge): string {
	const parts: string[] = [];
	if (edge.path) parts.push(fileLineLabel(edge.path, edge.line));
	else if (edge.line !== undefined) parts.push(`line ${edge.line}`);
	if (edge.from_file) parts.push(`from ${edge.from_file}`);
	if (edge.to_file) parts.push(`to ${edge.to_file}`);
	return parts.join(' · ');
}

/** Honest rule-validation state across every repository bundle in the response. */
export function projectRuleValidation(
	architecture: NormalizedArchitecture | null | undefined,
): RuleValidationView {
	if (!architecture) {
		return {
			status: 'unavailable',
			title: 'Rule validation unavailable',
			detail: 'The architecture response was not available, so no rule-validation state can be shown.',
			passed: 0,
			failed: 0,
			notComputed: 0,
			offendingTotal: 0,
			truncated: false,
			configErrors: [],
		};
	}
	let passed = 0;
	let failed = 0;
	let notComputed = 0;
	let offendingTotal = 0;
	let truncated = false;
	let reportCount = 0;
	const configErrors: string[] = [];
	for (const entry of architecture.repos) {
		const rules = entry.bundle.rules;
		if (!rules) continue;
		reportCount += 1;
		const counts = ruleReportCounts(rules);
		passed += counts.passed;
		failed += counts.failed;
		notComputed += counts.notComputed;
		offendingTotal += rules.offending_total;
		truncated = truncated || rules.truncated || rules.graph_truncated;
		if (rules.config_error) configErrors.push(`${entry.repo}: ${rules.config_error}`);
	}
	const repoCount = architecture.repos.length;
	if (reportCount === 0) {
		return {
			status: 'not_computed',
			title: RULE_VALIDATION_TITLE,
			detail:
				repoCount === 0
					? 'No repository architecture bundles were returned, so no rule-validation state can be shown.'
					: RULE_VALIDATION_NOTE,
			passed: 0,
			failed: 0,
			notComputed: 0,
			offendingTotal: 0,
			truncated: false,
			configErrors: [],
		};
	}
	const total = passed + failed + notComputed;
	let title: string;
	if (failed > 0) {
		title = `Rule validation failed · ${failed} of ${total} rule${total === 1 ? '' : 's'} failed`;
	} else if (notComputed > 0) {
		title = `Rule validation incomplete · ${passed} passed, ${notComputed} not computed`;
	} else if (total === 0) {
		title = 'Rule validation computed · no rules configured';
	} else {
		title = `Rule validation passed · ${passed} rule${passed === 1 ? '' : 's'}`;
	}
	const parts = [
		`${reportCount} of ${repoCount} repositor${repoCount === 1 ? 'y' : 'ies'} returned architecture rules results (${passed} pass, ${failed} fail, ${notComputed} not computed).`,
	];
	if (reportCount < repoCount) {
		const missing = repoCount - reportCount;
		parts.push(`${missing} repositor${missing === 1 ? 'y' : 'ies'} returned no rules report.`);
	}
	if (truncated) {
		parts.push('Some rule offending-edge or graph results were truncated at the service caps.');
	}
	if (configErrors.length > 0) parts.push(`Configuration errors: ${configErrors.join('; ')}.`);
	return {
		status: 'computed',
		title,
		detail: parts.join(' '),
		passed,
		failed,
		notComputed,
		offendingTotal,
		truncated,
		configErrors,
	};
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
