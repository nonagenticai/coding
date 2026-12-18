import { describe, expect, it } from 'vitest';
import {
	ARCHITECTURE_LAYER_NOTE,
	ARCHITECTURE_SCHEMA,
	PROJECT_ARCHITECTURE_SCHEMA,
	RULE_VALIDATION_NOTE,
	RULE_VALIDATION_TITLE,
	architectureSourceHref,
	architectureTotals,
	boundaryEdges,
	componentLabel,
	fileLineLabel,
	normalizeArchitectureResponse,
	normalizeBundle,
	projectRuleValidation,
	type ArchitectureBundle,
	type NormalizedArchitecture,
} from '../../src/lib/projects/architecture';

const bundleFixture: ArchitectureBundle = {
	schema: 'coding.architecture/1',
	components: [
		{
			id: 'module:crates/svc',
			name: 'crates/svc',
			path: 'crates/svc',
			kind: 'component',
			languages: ['Rust'],
			files: 2,
			symbols: 3,
			dependencies: ['module:shared'],
		},
		{
			id: 'module:shared',
			name: 'shared',
			path: 'shared',
			kind: 'directory',
			languages: ['Rust'],
			files: 1,
			symbols: 1,
			dependencies: [],
		},
	],
	interfaces: [
		{
			id: 'route:GET:/api/items',
			kind: 'http',
			method: 'GET',
			route: '/api/items',
			framework: 'axum',
			handler: 'list_items',
			component: 'module:crates/svc',
			file: 'crates/svc/src/routes.rs',
			line: 3,
		},
	],
	data: [
		{
			id: 'table:items',
			name: 'items',
			columns: [
				{ name: 'id', type_hint: 'UUID' },
				{ name: 'name', type_hint: 'TEXT' },
			],
			file: 'migrations/0001.sql',
			line: 1,
			source: 'sql_migration',
		},
	],
	external_dependencies: [
		{
			id: 'dependency:cargo:serde',
			name: 'serde',
			ecosystem: 'cargo',
			manifest: 'crates/svc/Cargo.toml',
		},
		{ id: 'dependency:cargo:axum', name: 'axum', ecosystem: 'cargo' },
	],
	integrations: [
		{
			id: 'env:DATABASE_URL:crates/svc/src/main.rs:3',
			kind: 'env_var',
			name: 'DATABASE_URL',
			file: 'crates/svc/src/main.rs',
			line: 3,
		},
	],
	entrypoints: [
		{
			id: 'route:GET:/api/items',
			name: 'GET /api/items',
			kind: 'route',
			file: 'crates/svc/src/routes.rs',
			line: 3,
		},
		{
			id: 'entrypoint:symbol:crates/svc/src/main.rs#main:function',
			name: 'main',
			kind: 'main',
			file: 'crates/svc/src/main.rs',
			line: 2,
		},
	],
	dependency_edges: [{ from: 'module:crates/svc', to: 'module:shared' }],
	digest: 'archdigest',
};

const responseFixture = {
	schema: 'coding.project_architecture/1',
	repos: [
		{ repo: 'svc', architecture: bundleFixture },
		{
			repo: 'web',
			architecture: {
				schema: 'coding.architecture/1',
				components: [],
				interfaces: [
					{
						id: 'route:POST:/api/run',
						kind: 'http',
						method: 'POST',
						route: '/api/run',
						framework: 'express/fastify',
						handler: null,
						component: null,
						file: 'src/server.ts',
						line: 10,
					},
				],
				data: [],
				external_dependencies: [],
				integrations: [],
				entrypoints: [],
				dependency_edges: [],
				digest: 'webdigest',
			},
		},
	],
	errors: [{ repo: 'broken', error: 'workspace_not_found' }],
};

describe('normalizeArchitectureResponse', () => {
	it('normalises the real project architecture bundle shape', () => {
		const normalized = normalizeArchitectureResponse(responseFixture);
		expect(normalized.schema).toBe(PROJECT_ARCHITECTURE_SCHEMA);
		expect(normalized.repos).toHaveLength(2);
		expect(normalized.errors).toEqual([{ repo: 'broken', error: 'workspace_not_found' }]);

		const svc = normalized.repos[0]!;
		expect(svc.repo).toBe('svc');
		expect(svc.bundle.schema).toBe(ARCHITECTURE_SCHEMA);
		expect(svc.bundle.components).toHaveLength(2);
		expect(svc.bundle.interfaces[0]).toMatchObject({
			method: 'GET',
			route: '/api/items',
			handler: 'list_items',
			component: 'module:crates/svc',
			file: 'crates/svc/src/routes.rs',
			line: 3,
		});
		expect(svc.bundle.data[0]?.columns).toEqual([
			{ name: 'id', type_hint: 'UUID' },
			{ name: 'name', type_hint: 'TEXT' },
		]);
		expect(svc.bundle.external_dependencies[0]?.manifest).toBe('crates/svc/Cargo.toml');
		expect(svc.bundle.external_dependencies[1]?.manifest).toBeUndefined();
		expect(svc.bundle.integrations[0]?.kind).toBe('env_var');
		expect(svc.bundle.entrypoints.map((e) => e.kind)).toEqual(['route', 'main']);
		expect(svc.bundle.dependency_edges).toEqual([{ from: 'module:crates/svc', to: 'module:shared' }]);
		expect(svc.bundle.digest).toBe('archdigest');

		const web = normalized.repos[1]!;
		expect(web.bundle.interfaces[0]?.handler).toBeNull();
		expect(web.bundle.interfaces[0]?.component).toBeNull();
	});

	it('degrades honestly on malformed entries and missing fields', () => {
		const normalized = normalizeArchitectureResponse({
			repos: [
				{
					repo: 'r',
					architecture: {
						components: [{ id: 'c', name: 'C' }, { id: '' }, 'bad'],
						interfaces: [{ id: 'i' }, { route: '/no-id' }],
						data: [{ id: 'd' }],
						external_dependencies: [{ id: 'dep' }],
						integrations: [{ id: 'int' }],
						entrypoints: [{ id: 'ep' }],
						dependency_edges: [{ from: 'a' }, { from: 'a', to: 'b' }],
					},
				},
				{ repo: '', architecture: bundleFixture },
				{ repo: 'empty', architecture: null },
				'not an object',
			],
			errors: [{ repo: 'x' }, { error: 'y' }, { repo: 'z', error: 'boom' }],
		});
		expect(normalized.schema).toBe('');
		expect(normalized.repos).toHaveLength(1);
		const bundle = normalized.repos[0]!.bundle;
		expect(bundle.schema).toBe('');
		expect(bundle.components).toHaveLength(1);
		expect(bundle.components[0]).toEqual({
			id: 'c',
			name: 'C',
			path: '',
			kind: '',
			languages: [],
			files: 0,
			symbols: 0,
			dependencies: [],
		});
		expect(bundle.interfaces).toHaveLength(1);
		expect(bundle.interfaces[0]).toMatchObject({ id: 'i', handler: null, component: null });
		expect(bundle.data[0]).toMatchObject({ id: 'd', name: 'd', columns: [], line: 0 });
		expect(bundle.external_dependencies[0]).toEqual({
			id: 'dep',
			name: 'dep',
			ecosystem: '',
		});
		expect(bundle.integrations[0]?.name).toBe('int');
		expect(bundle.entrypoints[0]?.name).toBe('ep');
		expect(bundle.dependency_edges).toEqual([{ from: 'a', to: 'b' }]);
		expect(normalized.errors).toEqual([{ repo: 'z', error: 'boom' }]);
		expect(normalizeBundle(null)).toBeNull();
	});

	it('returns an empty structure for null or non-object responses', () => {
		const normalized = normalizeArchitectureResponse(null);
		expect(normalized).toEqual({ schema: '', repos: [], errors: [] });
	});
});

describe('architecture helpers', () => {
	it('counts bundle contents and labels components with path fallback', () => {
		expect(architectureTotals(bundleFixture)).toEqual({
			components: 2,
			interfaces: 1,
			data: 1,
			externalDependencies: 2,
			integrations: 1,
			entrypoints: 2,
			dependencyEdges: 1,
		});
		expect(componentLabel(bundleFixture, 'module:crates/svc')).toBe('crates/svc');
		expect(componentLabel(bundleFixture, 'module:missing')).toBe('module:missing');
		const unnamed: ArchitectureBundle = {
			...bundleFixture,
			components: [
				{
					id: 'module:only-name',
					name: 'Only Name',
					path: '',
					kind: 'directory',
					languages: [],
					files: 0,
					symbols: 0,
					dependencies: [],
				},
			],
		};
		expect(componentLabel(unnamed, 'module:only-name')).toBe('Only Name');
	});

	it('unions dependency_edges and component dependencies, flagging unknown ids', () => {
		const bundle: ArchitectureBundle = {
			...bundleFixture,
			components: [
				{
					id: 'module:b',
					name: 'b',
					path: 'b',
					kind: 'component',
					languages: [],
					files: 0,
					symbols: 0,
					dependencies: ['module:a', 'module:ghost'],
				},
				{
					id: 'module:a',
					name: 'a',
					path: 'a',
					kind: 'component',
					languages: [],
					files: 0,
					symbols: 0,
					dependencies: [],
				},
			],
			dependency_edges: [
				{ from: 'module:b', to: 'module:a' },
				{ from: 'module:a', to: 'module:unknown' },
			],
		};
		const edges = boundaryEdges(bundle);
		expect(edges).toHaveLength(3);
		expect(edges.map((e) => `${e.fromLabel}->${e.toLabel}`)).toEqual([
			'a->module:unknown',
			'b->a',
			'b->module:ghost',
		]);
		expect(edges.find((e) => e.to === 'module:ghost')).toMatchObject({
			knownFrom: true,
			knownTo: false,
		});
		expect(edges.find((e) => e.to === 'module:unknown')).toMatchObject({
			knownFrom: true,
			knownTo: false,
		});
		expect(edges[0]?.key).toBe('module:a -> module:unknown');
	});

	it('reports rule validation as not computed rather than inventing pass/fail', () => {
		const withResponse: NormalizedArchitecture = {
			schema: PROJECT_ARCHITECTURE_SCHEMA,
			repos: [{ repo: 'svc', bundle: bundleFixture }],
			errors: [],
		};
		const view = projectRuleValidation(withResponse);
		expect(view).toEqual({
			status: 'not_computed',
			title: RULE_VALIDATION_TITLE,
			detail: RULE_VALIDATION_NOTE,
		});
		expect(view.status).not.toBe('pass');
		expect(view.status).not.toBe('fail');
		expect(view.detail).toContain('does not include boundary-rule validation results');
		expect(view.detail).toContain('No pass/fail result is shown');
		expect(RULE_VALIDATION_TITLE).toBe('Rule validation not computed');
		expect(ARCHITECTURE_LAYER_NOTE).toContain('no separate layer model');

		const unavailable = projectRuleValidation(null);
		expect(unavailable.status).toBe('unavailable');
		expect(unavailable.detail).toContain('not available');
	});

	it('builds Files links and file:line labels', () => {
		const href = architectureSourceHref(
			'p-1',
			[{ name: 'svc', workspace_id: 'ws-svc' }],
			'svc',
			'crates/svc/src/routes.rs',
		);
		expect(href).toBe('/projects/p-1/files?path=crates%2Fsvc%2Fsrc%2Froutes.rs&workspace=ws-svc');
		expect(architectureSourceHref('p-1', [{ name: 'svc', workspace_id: 'ws-svc' }], 'ghost', 'a.rs')).toBe(
			'/projects/p-1/files?path=a.rs',
		);
		expect(fileLineLabel('src/a.rs', 12)).toBe('src/a.rs:12');
		expect(fileLineLabel('src/a.rs', 0)).toBe('src/a.rs');
		expect(fileLineLabel('', 3)).toBe('');
	});
});
