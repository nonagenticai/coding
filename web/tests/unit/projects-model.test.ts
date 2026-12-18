import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	ACTIONS_UNAVAILABLE_NOTE,
	DELETE_PROJECT_NOTE,
	MAX_PROJECT_REPOS,
	PROJECT_TABS,
	REMOVE_REPO_NOTE,
	activeProjectTab,
	addRepoName,
	buildEmptyWorkspaceRequest,
	buildGitWorkspaceRequest,
	buildUploadWorkspaceRequest,
	errorMessage,
	nameError,
	projectNameError,
	projectPath,
	projectRepos,
	repoNameError,
	repoSourceLabel,
} from '../../src/lib/projects/model';
import {
	formatDensity,
	kindRows,
	languageRows,
	projectErrors,
	repoErrorFor,
	repoStatsFor,
	statsSummary,
	symbolCount,
} from '../../src/lib/projects/stats';
import type { ProjectMeta, ProjectRepo, ProjectStatsResponse } from '../../src/lib/api/types';

const repo = (overrides: Partial<ProjectRepo> = {}): ProjectRepo => ({
	workspace_id: 'ws-1',
	name: 'api',
	position: 0,
	revision: 2,
	files: 10,
	bytes: 1000,
	base_kind: 'upload',
	...overrides,
});

describe('project paths and tabs', () => {
	it('lists the six project tabs in order with overview at the project root', () => {
		expect(PROJECT_TABS.map((t) => t.id)).toEqual([
			'overview',
			'repositories',
			'graph',
			'insights',
			'actions',
			'files',
		]);
		expect(PROJECT_TABS[0]?.segment).toBe('');
		expect(projectPath('p-1')).toBe('/projects/p-1');
		expect(projectPath('p-1', 'overview')).toBe('/projects/p-1');
		expect(projectPath('p-1', 'repositories')).toBe('/projects/p-1/repositories');
		expect(projectPath('a b/c', 'graph')).toBe('/projects/a%20b%2Fc/graph');
	});

	it('detects the active project tab from a pathname', () => {
		expect(activeProjectTab('/projects/p-1', 'p-1')).toBe('overview');
		expect(activeProjectTab('/projects/p-1/', 'p-1')).toBe('overview');
		expect(activeProjectTab('/projects/p-1/repositories', 'p-1')).toBe('repositories');
		expect(activeProjectTab('/projects/p-1/actions', 'p-1')).toBe('actions');
		expect(activeProjectTab('/projects/p-2/graph', 'p-1')).toBeNull();
		expect(activeProjectTab('/projects/p-1/unknown', 'p-1')).toBeNull();
		expect(activeProjectTab('/projects', 'p-1')).toBeNull();
	});

	it('validates project and repository names', () => {
		expect(projectNameError('')).toBe('Project name is required.');
		expect(projectNameError('   ')).toBe('Project name is required.');
		expect(projectNameError('x'.repeat(201))).toBe('Project name must be at most 200 characters.');
		expect(projectNameError('x'.repeat(200))).toBeNull();
		expect(projectNameError(' demo ')).toBeNull();
		expect(repoNameError('')).toBe('Repository name is required.');
		expect(nameError('', 'Label')).toBe('Label is required.');
	});

	it('exposes the documented notes and repository cap', () => {
		expect(MAX_PROJECT_REPOS).toBe(32);
		expect(REMOVE_REPO_NOTE).toContain('workspace');
		expect(REMOVE_REPO_NOTE).toMatch(/not deleted/i);
		expect(DELETE_PROJECT_NOTE).toMatch(/workspaces/i);
		expect(ACTIONS_UNAVAILABLE_NOTE).toContain('/api/actions');
	});
});

describe('repository helpers and workspace request builders', () => {
	it('labels repository sources', () => {
		expect(repoSourceLabel(repo({ base_kind: 'upload' }))).toBe('uploaded archive');
		expect(repoSourceLabel(repo({ base_kind: 'empty' }))).toBe('empty workspace');
		expect(repoSourceLabel(repo({ base_kind: 'git', base_repo: 'org/app', base_ref: 'main' }))).toBe(
			'org/app@main',
		);
		expect(repoSourceLabel(repo({ base_kind: 'git', base_repo: 'org/app' }))).toBe('org/app');
		expect(repoSourceLabel(repo({ base_kind: 'git' }))).toBe('git workspace');
		expect(repoSourceLabel(repo({ base_kind: 'custom' }))).toBe('custom');
	});

	it('treats a missing repos array as empty', () => {
		expect(projectRepos({ id: 'p', name: 'P', created_at: '', updated_at: '' })).toEqual([]);
		expect(
			projectRepos({ id: 'p', name: 'P', created_at: '', updated_at: '', repos: [repo()] }),
		).toHaveLength(1);
		expect(projectRepos(null)).toEqual([]);
	});

	it('builds upload and empty workspace requests with trimmed names', () => {
		expect(buildUploadWorkspaceRequest(' api ', 'src-1')).toEqual({
			name: 'api',
			from: { kind: 'upload', id: 'src-1' },
		});
		expect(buildUploadWorkspaceRequest('   ', 'src-1')).toEqual({
			from: { kind: 'upload', id: 'src-1' },
		});
		expect(buildEmptyWorkspaceRequest(' empty ')).toEqual({
			name: 'empty',
			from: { kind: 'empty' },
		});
	});

	it('builds a git workspace request from owner/repo and ref (defaulting blank ref to main)', () => {
		const ok = buildGitWorkspaceRequest(' app ', 'nonagenticai/coding', 'main');
		expect(ok.errors).toEqual([]);
		expect(ok.request).toEqual({
			name: 'app',
			from: { kind: 'git', repo: 'nonagenticai/coding', ref: 'main' },
		});
		const blankRef = buildGitWorkspaceRequest('app', 'org/repo', '   ');
		expect(blankRef.request?.from).toEqual({ kind: 'git', repo: 'org/repo', ref: 'main' });
		const bad = buildGitWorkspaceRequest('app', 'not a repo', 'main');
		expect(bad.request).toBeNull();
		expect(bad.errors.length).toBeGreaterThan(0);
	});

	it('omits a blank add_repo name', () => {
		expect(addRepoName(' api ')).toBe('api');
		expect(addRepoName('   ')).toBeUndefined();
	});

	it('extracts messages from thrown values', () => {
		expect(errorMessage(new Error('boom'), 'fallback')).toBe('boom');
		expect(errorMessage({ message: ' coded ' }, 'fallback')).toBe('coded');
		expect(errorMessage(null, 'fallback')).toBe('fallback');
	});
});

describe('project statistics derivations', () => {
	const stats: ProjectStatsResponse = {
		schema: 'coding.project_stats/1',
		truncated: true,
		repos: [
			{
				repo: 'api',
				files: 2,
				bytes: 300,
				languages: { Rust: { files: 2, bytes: 300 } },
				nodes: 5,
				edges: 4,
				nodes_by_kind: { symbol: 3, file: 2 },
				edges_by_kind: { calls: 4 },
				density: 0.2,
			},
		],
		combined: {
			files: 3,
			bytes: 600,
			languages: {
				TypeScript: { files: 2, bytes: 400 },
				Rust: { files: 1, bytes: 200 },
				Markdown: { files: 1, bytes: 0 },
			},
			nodes: 10,
			edges: 8,
			nodes_by_kind: { symbol: 4, file: 5, test: 1 },
			edges_by_kind: { calls: 6, imports: 2 },
			density: 0.0889,
			top_in_degree: [{ id: 'a', name: 'a', kind: 'symbol', repo: 'api', degree: 3 }],
		},
		errors: [{ repo: 'web', error: 'workspace_snapshot_missing' }],
	};

	it('sorts language rows by bytes and computes shares', () => {
		const rows = languageRows(stats.combined);
		expect(rows.map((r) => r.language)).toEqual(['TypeScript', 'Rust', 'Markdown']);
		expect(rows[0]?.share).toBeCloseTo(400 / 600);
		expect(rows[2]?.share).toBe(0);
		expect(languageRows(stats.combined, 1)).toHaveLength(1);
		expect(languageRows(null)).toEqual([]);
	});

	it('sorts kind counts and derives symbol count and density', () => {
		expect(kindRows(stats.combined?.nodes_by_kind).map((k) => k.kind)).toEqual(['file', 'symbol', 'test']);
		expect(kindRows(undefined)).toEqual([]);
		expect(symbolCount(stats.combined)).toBe(4);
		expect(symbolCount(null)).toBe(0);
		expect(formatDensity(0.0889)).toBe('0.0889');
		expect(formatDensity(0)).toBe('0');
		expect(formatDensity(Number.NaN)).toBe('—');
		expect(formatDensity(undefined)).toBe('—');
	});

	it('finds per-repo stats and failures', () => {
		expect(repoStatsFor(stats, 'api')?.nodes).toBe(5);
		expect(repoStatsFor(stats, 'missing')).toBeNull();
		expect(repoErrorFor(stats, 'web')).toBe('workspace_snapshot_missing');
		expect(repoErrorFor(stats, 'api')).toBeNull();
		expect(projectErrors(stats)).toEqual([{ repo: 'web', error: 'workspace_snapshot_missing' }]);
		expect(projectErrors({ errors: [{ repo: 1 } as unknown as { repo: string; error: string }] })).toEqual(
			[],
		);
		expect(statsSummary(stats.repos?.[0])).toContain('2 files');
		expect(statsSummary(null)).toBe('Statistics unavailable.');
	});
});

describe('API client project helpers', () => {
	afterEach(() => vi.unstubAllGlobals());

	function mockFetch(body: unknown = { ok: true }, status = 200) {
		const calls: { url: string; init: RequestInit }[] = [];
		const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
			calls.push({ url: String(input), init });
			return new Response(JSON.stringify(body), {
				status,
				headers: { 'content-type': 'application/json' },
			});
		});
		vi.stubGlobal('fetch', fn);
		return calls;
	}

	it('sends the exact project POST bodies and paths', async () => {
		const client = await import('../../src/lib/api/client');
		let calls = mockFetch({ id: 'p1', name: 'Demo', created_at: '', updated_at: '' }, 201);
		await client.createProject('Demo');
		expect(calls[0]?.url).toBe('/api/projects');
		expect(calls[0]?.init.method).toBe('POST');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ name: 'Demo' });

		calls = mockFetch({ projects: [] });
		await client.listProjects(25);
		expect(calls[0]?.url).toBe('/api/projects/list');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ limit: 25 });

		calls = mockFetch({ id: 'p1' });
		await client.getProject('p1');
		expect(calls[0]?.url).toBe('/api/projects/get');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ id: 'p1' });

		calls = mockFetch({ deleted: true });
		await client.deleteProject('p1');
		expect(calls[0]?.url).toBe('/api/projects/delete');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ id: 'p1' });
	});

	it('sends add_repo/remove_repo/stats/workspace/source payloads', async () => {
		const client = await import('../../src/lib/api/client');
		let calls = mockFetch({});
		await client.addProjectRepo('p1', 'ws-1', ' api ');
		expect(calls[0]?.url).toBe('/api/projects/add_repo');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({
			id: 'p1',
			workspace_id: 'ws-1',
			name: 'api',
		});

		calls = mockFetch({});
		await client.addProjectRepo('p1', 'ws-1', '   ');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ id: 'p1', workspace_id: 'ws-1' });

		calls = mockFetch({});
		await client.removeProjectRepo('p1', 'ws-1');
		expect(calls[0]?.url).toBe('/api/projects/remove_repo');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ id: 'p1', workspace_id: 'ws-1' });

		calls = mockFetch({});
		await client.getProjectStats('p1');
		expect(calls[0]?.url).toBe('/api/projects/stats');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ id: 'p1' });

		calls = mockFetch({});
		await client.createWorkspace({ name: 'api', from: { kind: 'upload', id: 'src-1' } });
		expect(calls[0]?.url).toBe('/api/workspaces');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({
			name: 'api',
			from: { kind: 'upload', id: 'src-1' },
		});

		calls = mockFetch({ id: 'src-1', sha256: 'abc', bytes: 3, files: 1 }, 201);
		await client.uploadSourceArchive(new Uint8Array([1, 2, 3]));
		expect(calls[0]?.url).toBe('/api/sources');
		expect((calls[0]?.init.headers as Record<string, string>)['content-type']).toBe('application/gzip');

		calls = mockFetch({ actions: [] });
		await client.getActions();
		expect(calls[0]?.url).toBe('/api/actions');
		expect(calls[0]?.init.method).toBeUndefined();
	});
});
