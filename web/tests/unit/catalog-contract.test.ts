import { describe, expect, it } from 'vitest';
import {
	ACTION_GROUPS,
	FIELD_KINDS,
	isKnownFieldKind,
	isSupportedListItemKind,
	parseActionCatalog,
	type ActionEntry,
	type FieldDescriptor,
} from '../../src/lib/actions/catalog';
import {
	FIXTURE_FIELD_KINDS,
	FIXTURE_GROUPS,
	FIXTURE_TARGETS,
	RAW_CATALOG_FIXTURE,
} from '../../src/lib/actions/catalog-fixture';

const parsed = parseActionCatalog(RAW_CATALOG_FIXTURE);
if (!parsed) throw new Error('catalog fixture did not parse');
const actions: ActionEntry[] = parsed.actions;

const GROUP_COUNTS: Record<string, number> = {
	execution: 30,
	analysis: 36,
	security: 14,
	github: 117,
	workspace: 27,
	contracts: 6,
	testing: 31,
	quality: 3,
	sessions: 10,
	packages: 13,
	annotations: 10,
	projects: 9,
	dev_env: 19,
};

const ENTRY_KEYS = [
	'binding',
	'description',
	'destructive',
	'endpoint',
	'fields',
	'group',
	'id',
	'requires_repo',
	'requires_source',
	'target',
	'title',
];
const FIELD_KEYS = [
	'default',
	'description',
	'enum_values',
	'item_kind',
	'kind',
	'limits',
	'name',
	'required',
	'title',
];
const LIMIT_KEYS = ['max', 'max_items', 'max_length', 'min', 'min_items', 'pattern'];
const BINDING_SURFACES = ['job', 'analyze', 'scan', 'github', 'gateway', 'workspace', 'session', 'route'];

function rawActions(): Record<string, unknown>[] {
	return RAW_CATALOG_FIXTURE.actions;
}

function rawFields(entry: Record<string, unknown>): Record<string, unknown>[] {
	return entry.fields as Record<string, unknown>[];
}

describe('action catalog fixture covers the Rust serialized contract', () => {
	it('parses into the documented catalog shape', () => {
		expect(parsed).not.toBeNull();
		expect(parsed?.version).toBe('1');
		expect(actions).toHaveLength(325);
		expect(rawActions()).toHaveLength(actions.length);
	});

	it('contains every group, target and field kind exactly once in the fixture vocabulary', () => {
		expect(FIXTURE_GROUPS).toEqual(ACTION_GROUPS.map((group) => group.key));
		expect([...FIXTURE_FIELD_KINDS].sort()).toEqual([...FIELD_KINDS].sort());
		expect(FIXTURE_TARGETS).toEqual(['job', 'github', 'workspace', 'session']);
		expect(actions.filter((entry) => !FIXTURE_GROUPS.includes(entry.group as never))).toEqual([]);
		expect(actions.filter((entry) => !FIXTURE_TARGETS.includes(entry.target as never))).toEqual([]);
		for (const target of FIXTURE_TARGETS) {
			expect(actions.some((entry) => entry.target === target)).toBe(true);
		}
		for (const kind of FIXTURE_FIELD_KINDS) {
			expect(actions.some((entry) => entry.fields.some((field) => field.kind === kind))).toBe(true);
		}
	});

	it('matches the per-group entry count of src/action_catalog/*.rs', () => {
		const counts: Record<string, number> = {};
		for (const entry of actions) counts[entry.group] = (counts[entry.group] ?? 0) + 1;
		expect(counts).toEqual(GROUP_COUNTS);
	});

	it('emits the exact serde key sets and omits absent optional members', () => {
		for (const raw of rawActions()) {
			expect(Object.keys(raw).sort(), String(raw.id)).toEqual(ENTRY_KEYS);
			expect(raw.requires_repo, String(raw.id)).toBeTypeOf('boolean');
			expect(raw.requires_source, String(raw.id)).toBeTypeOf('boolean');
			expect(raw.destructive, String(raw.id)).toBeTypeOf('boolean');
			expect(typeof raw.title, String(raw.id)).toBe('string');
			expect(typeof raw.description, String(raw.id)).toBe('string');
			const endpoint = raw.endpoint as Record<string, unknown>;
			expect(Object.keys(endpoint).sort(), String(raw.id)).toEqual(['method', 'path']);
			expect(endpoint.method, String(raw.id)).toBe('POST');
			expect(String(endpoint.path), String(raw.id)).toMatch(/^\/api\//);
			for (const field of rawFields(raw)) {
				const where = `${raw.id}.${field.name}`;
				const keys = Object.keys(field).sort();
				expect(
					keys.every((key) => FIELD_KEYS.includes(key)),
					where,
				).toBe(true);
				for (const requiredKey of ['name', 'title', 'description', 'kind', 'required']) {
					expect(keys, `${where} missing ${requiredKey}`).toContain(requiredKey);
				}
				expect(field.required, where).toBeTypeOf('boolean');
				if (field.kind === 'enum') {
					expect(Array.isArray(field.enum_values) && field.enum_values.length > 0, where).toBe(true);
				}
				if (field.kind !== 'enum' && field.enum_values === undefined) {
					expect(field.enum_values, where).toBeUndefined();
				}
				if (field.kind === 'list') {
					expect(typeof field.item_kind, where).toBe('string');
				} else {
					expect(field.item_kind, where).toBeUndefined();
				}
				if (field.limits !== undefined) {
					const limits = field.limits as Record<string, unknown>;
					expect(limits, where).toBeTypeOf('object');
					expect(
						Object.keys(limits).every((key) => LIMIT_KEYS.includes(key)),
						where,
					).toBe(true);
					for (const value of Object.values(limits)) {
						expect(value, where).not.toBeUndefined();
					}
				}
				if (field.required === true) {
					// Rust invariant: a required field never carries a default.
					expect(field.default, where).toBeUndefined();
				}
			}
		}
	});

	it('has unique ids and binding/target/endpoint consistency', () => {
		const ids = new Set<string>();
		const workspaceEndpoints: Record<string, string> = {
			create: '/api/workspaces',
			status: '/api/workspaces/status',
			tree: '/api/workspaces/tree',
			read: '/api/workspaces/read',
			blob: '/api/workspaces/blob',
			search: '/api/workspaces/search',
			apply: '/api/workspaces/apply',
			import: '/api/workspaces/import',
			list: '/api/workspaces/list',
			delete: '/api/workspaces/delete',
			restore: '/api/workspaces/restore',
			revisions: '/api/workspaces/revisions',
			checkpoint: '/api/workspaces/checkpoint',
			diff: '/api/workspaces/diff',
			symbols: '/api/workspaces/symbols',
			graph: '/api/workspaces/graph',
			architecture: '/api/workspaces/architecture',
			diagrams: '/api/workspaces/diagrams',
			traceability: '/api/workspaces/traceability',
			impact: '/api/workspaces/impact',
			op_write: '/api/workspaces/apply',
			op_edit: '/api/workspaces/apply',
			op_patch: '/api/workspaces/apply',
			op_mkdir: '/api/workspaces/apply',
			op_delete: '/api/workspaces/apply',
			op_move: '/api/workspaces/apply',
			op_copy: '/api/workspaces/apply',
		};
		for (const raw of rawActions()) {
			const id = String(raw.id);
			expect(ids.has(id), `duplicate id ${id}`).toBe(false);
			ids.add(id);
			const binding = raw.binding as Record<string, unknown>;
			const surface = String(binding.surface);
			expect(BINDING_SURFACES, id).toContain(surface);
			expect(typeof binding.operation, id).toBe(surface === 'route' ? 'object' : 'string');
			const endpoint = raw.endpoint as { method: string; path: string };
			if (surface === 'route') {
				const operation = binding.operation as { method: string; path: string };
				expect(operation.method, id).toBe('POST');
				expect(operation.path, id).toBe(endpoint.path);
			} else if (surface === 'job' || surface === 'analyze' || surface === 'scan' || surface === 'github') {
				expect(raw.target, id).toBe('job');
				expect(
					['/api/jobs', '/api/testing/tests/run', '/api/testing/coverage/run', '/api/testing/tests/list'],
					id,
				).toContain(endpoint.path);
			} else if (surface === 'gateway') {
				expect(raw.target, id).toBe('github');
				expect(endpoint.path, id).toBe('/api/github');
			} else if (surface === 'workspace') {
				expect(raw.target, id).toBe('workspace');
				const operation = String(binding.operation);
				expect(endpoint.path, id).toBe(workspaceEndpoints[operation]);
			} else if (surface === 'session') {
				expect(raw.target, id).toBe('session');
				expect(endpoint.path, id).toMatch(/^\/api\/sessions\//);
			}
			for (const field of rawFields(raw)) {
				const where = `${id}.${String(field.name)}`;
				const kind = String(field.kind);
				expect(isKnownFieldKind(kind), where).toBe(true);
				if (kind === 'list') {
					expect(isSupportedListItemKind(String(field.item_kind)), where).toBe(true);
				}
			}
		}
		expect(ids.size).toBe(325);
	});

	it('covers every execution target and destructive flag in all four target classes', () => {
		const destructive = actions.filter((entry) => entry.destructive);
		expect(destructive.length).toBeGreaterThanOrEqual(50);
		for (const target of FIXTURE_TARGETS) {
			expect(
				actions.some((entry) => entry.target === target && entry.destructive),
				target,
			).toBe(true);
			expect(
				actions.some((entry) => entry.target === target && !entry.destructive),
				target,
			).toBe(true);
		}
	});

	it('parses field normalization without losing limits, defaults or item kinds', () => {
		const byId = new Map(actions.map((entry) => [entry.id, entry]));
		const timeout = byId.get('job.test')?.fields.find((field) => field.name === 'timeout_seconds');
		expect(timeout?.kind).toBe('integer');
		expect(timeout?.default).toBe(900);
		expect(timeout?.limits).toEqual({ min: 1, max: 86_400 });
		const families = byId.get('job.analyze')?.fields.find((field) => field.name === 'families');
		expect(families?.kind).toBe('list');
		expect(families?.item_kind).toBe('enum');
		expect(families?.enum_values).toEqual([
			'structure',
			'complexity',
			'duplication',
			'dependency',
			'quality',
			'hunts',
			'documentation',
			'design',
			'tests',
			'data_architecture',
		]);
		const edits = byId.get('workspace.apply')?.fields.find((field) => field.name === 'ops');
		expect(edits?.kind).toBe('edits');
		expect(edits?.required).toBe(true);
		expect(edits?.limits?.max_items).toBe(200);
		const sources = byId.get('job.parity_openapi')?.fields.find((field) => field.name === 'sources');
		expect(sources?.kind).toBe('named_sources');
		const ref = byId.get('github.gateway.pulls_create')?.fields.find((field) => field.name === 'head');
		expect(ref?.kind).toBe('ref');
		const file = byId.get('workspace.read')?.fields.find((field) => field.name === 'path');
		expect(file?.kind).toBe('file');
		const symbol = byId.get('validation.syntax')?.fields.find((field) => field.name === 'symbol');
		expect(symbol?.kind).toBe('symbol');
		const snippet = byId.get('validation.snippet')?.fields.find((field) => field.name === 'code');
		expect(snippet?.kind).toBe('snippet');
		const cases = byId.get('testing.history_record')?.fields.find((field) => field.name === 'cases');
		expect(cases?.kind).toBe('test_cases');
		expect(cases?.required).toBe(true);
		expect(cases?.item_kind).toBeUndefined();
		expect(cases?.limits).toEqual({ min_items: 1, max_items: 500 });
		const filters = byId.get('testing.batch')?.fields.find((field) => field.name === 'filters');
		expect(filters?.limits).toEqual({ min_items: 1, max_items: 16 });
		const graph = byId.get('projects.graph');
		expect(graph?.group).toBe('projects');
		expect(graph?.target).toBe('workspace');
		expect(graph?.endpoint.path).toBe('/api/projects/graph');
		expect(byId.get('webhooks.github.receive')).toBeUndefined();
		const revision = byId.get('workspace.read')?.fields.find((field) => field.name === 'revision');
		expect(revision?.kind).toBe('integer');
		expect(revision?.required).toBe(false);
		expect(revision?.limits).toEqual({ min: 0, max: 9_223_372_036_854_775_807 });
		const blobRevision = byId.get('workspace.blob')?.fields.find((field) => field.name === 'revision');
		expect(blobRevision?.limits).toEqual({ min: 0, max: 9_223_372_036_854_775_807 });
	});

	it('keeps every raw field descriptor assigned to a known widget kind', () => {
		for (const raw of rawActions()) {
			for (const field of rawFields(raw)) {
				const descriptor = field as unknown as FieldDescriptor;
				expect(isKnownFieldKind(descriptor.kind), `${raw.id}.${descriptor.name}`).toBe(true);
			}
		}
	});
});
