import { existsSync, readFileSync } from 'node:fs';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ProjectsPage from '../../src/routes/projects/+page.svelte';
import ProjectOverviewPage from '../../src/routes/projects/[id]/+page.svelte';
import RepositoriesPage from '../../src/routes/projects/[id]/repositories/+page.svelte';

vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
	invalidateAll: vi.fn(async () => {}),
}));

const clientApi = vi.hoisted(() => ({
	addProjectRepo: vi.fn(),
	createWorkspace: vi.fn(),
	removeProjectRepo: vi.fn(),
	uploadSourceArchive: vi.fn(),
	createProject: vi.fn(),
	deleteProject: vi.fn(),
}));

vi.mock('$lib/api/client', () => ({
	addProjectRepo: clientApi.addProjectRepo,
	createWorkspace: clientApi.createWorkspace,
	removeProjectRepo: clientApi.removeProjectRepo,
	uploadSourceArchive: clientApi.uploadSourceArchive,
	createProject: clientApi.createProject,
	deleteProject: clientApi.deleteProject,
}));

afterEach(cleanup);

const read = (path: string) => readFileSync(path, 'utf8');

async function settle() {
	for (let i = 0; i < 30; i += 1) {
		await Promise.resolve();
		await tick();
	}
}

describe('console navigation and root routing', () => {
	it('puts Projects first in the main navigation, followed by Jobs and Access', () => {
		const layout = read('src/routes/+layout.svelte');
		const nav = layout.slice(layout.indexOf('aria-label="Main navigation"'));
		const links = [...nav.matchAll(/<a href="([^"]+)"[^>]*>([^<]+)<\/a>/g)].map((m) => ({
			href: m[1],
			label: (m[2] ?? '').trim(),
		}));
		expect(links.map((l) => l.label)).toEqual(expect.arrayContaining(['Projects', 'Jobs', 'Access']));
		const labels = links.map((l) => l.label);
		expect(labels.indexOf('Projects')).toBeLessThan(labels.indexOf('Jobs'));
		expect(labels.indexOf('Jobs')).toBeLessThan(labels.indexOf('Access'));
		expect(links.find((l) => l.label === 'Projects')?.href).toBe('/projects');
		expect(layout).toContain("pathname === '/projects' || pathname.startsWith('/projects/')");
		expect(layout).not.toContain('>Overview<');
	});

	it('protects / and redirects signed-in users to /projects', () => {
		const root = read('src/routes/+page.server.ts');
		expect(root).toMatch(/requireSession/);
		expect(root).toMatch(/from '\$lib\/server\/session'/);
		expect(root).toMatch(/redirect\(\s*303\s*,\s*'\/projects'\s*\)/);
		// The old overview component is gone: / is a pure redirect.
		expect(existsSync('src/routes/+page.svelte')).toBe(false);
	});
});

describe('project routes and contracts', () => {
	it('has a project shell with all six tabs and protected layout loads', () => {
		for (const path of [
			'src/routes/projects/+page.server.ts',
			'src/routes/projects/+page.svelte',
			'src/routes/projects/[id]/+layout.server.ts',
			'src/routes/projects/[id]/+layout.svelte',
			'src/routes/projects/[id]/+page.server.ts',
			'src/routes/projects/[id]/+page.svelte',
			'src/routes/projects/[id]/repositories/+page.svelte',
			'src/routes/projects/[id]/graph/+page.svelte',
			'src/routes/projects/[id]/insights/+page.svelte',
			'src/routes/projects/[id]/actions/+page.server.ts',
			'src/routes/projects/[id]/actions/+page.svelte',
			'src/routes/projects/[id]/files/+page.svelte',
		]) {
			expect(existsSync(path), path).toBe(true);
		}
		const layoutServer = read('src/routes/projects/[id]/+layout.server.ts');
		expect(layoutServer).toMatch(/requireSession/);
		expect(layoutServer).toMatch(/\/api\/projects\/get/);
		const layout = read('src/routes/projects/[id]/+layout.svelte');
		expect(layout).toMatch(/PROJECT_TABS/);
		expect(layout).toMatch(/activeProjectTab/);
	});

	it('loads projects list and combined stats from the real POST endpoints', () => {
		expect(read('src/routes/projects/+page.server.ts')).toMatch(/\/api\/projects\/list/);
		expect(read('src/routes/projects/[id]/+page.server.ts')).toMatch(/\/api\/projects\/stats/);
		const overview = read('src/routes/projects/[id]/+page.svelte');
		expect(overview).toMatch(/combined/);
		expect(overview).toMatch(/repoStatsFor/);
		expect(overview).toMatch(/repoErrorFor/);
		expect(overview).toMatch(/truncated/);
	});

	it('reuses the source upload + workspace creation path for adding repositories', () => {
		const repos = read('src/routes/projects/[id]/repositories/+page.svelte');
		expect(repos).toMatch(/uploadSourceArchive/);
		expect(repos).toMatch(/createWorkspace/);
		expect(repos).toMatch(/addProjectRepo/);
		expect(repos).toMatch(/removeProjectRepo/);
		expect(repos).toMatch(/buildUploadWorkspaceRequest/);
		expect(repos).toMatch(/buildGitWorkspaceRequest/);
		expect(repos).toMatch(/buildEmptyWorkspaceRequest/);
		expect(repos).toMatch(/REMOVE_REPO_NOTE/);
		expect(repos).toMatch(/upload-limits/);
		expect(repos).toMatch(/GitHub clone unavailable/);
		expect(repos).not.toMatch(/\bfetch\s*\(/);
	});

	it('implements the project tabs and guards their upstream routes', () => {
		const graphServer = read('src/routes/projects/[id]/graph/+page.server.ts');
		expect(graphServer).toMatch(/requireSession/);
		expect(graphServer).toContain('/api/projects/graph');
		expect(graphServer).toContain('/api/projects/architecture');
		const graphPage = read('src/routes/projects/[id]/graph/+page.svelte');
		expect(graphPage).toMatch(/fetchProjectGraph/);
		expect(graphPage).toMatch(/GraphView/);

		const insightsServer = read('src/routes/projects/[id]/insights/+page.server.ts');
		expect(insightsServer).toMatch(/requireSession/);
		expect(insightsServer).toContain('/api/projects/stats');
		expect(insightsServer).toContain('/api/projects/architecture');

		const filesServer = read('src/routes/projects/[id]/files/+page.server.ts');
		expect(filesServer).toMatch(/requireSession/);
		const filesPage = read('src/routes/projects/[id]/files/+page.svelte');
		expect(filesPage).toMatch(/FilesTree/);
		expect(filesPage).toMatch(/FilesViewer/);
		const filesApi = read('src/lib/projects/files-api.ts');
		expect(filesApi).toContain('/api/workspaces/tree');
		expect(filesApi).toContain('/api/workspaces/apply');

		const actionsServer = read('src/routes/projects/[id]/actions/+page.server.ts');
		expect(actionsServer).toMatch(/requireSession/);
		expect(actionsServer).toMatch(/\/api\/actions/);
		const actionsPage = read('src/routes/projects/[id]/actions/+page.svelte');
		expect(actionsPage).toMatch(/ActionForm|actions/);
	});
});

describe('projects list page', () => {
	it('shows the empty state and create form when there are no projects', () => {
		render(ProjectsPage, { data: { projects: [], listError: null } });
		expect(screen.getByTestId('projects-empty').textContent).toContain('No projects yet');
		expect(screen.getByLabelText('Project name')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Create project' })).toBeTruthy();
	});

	it('lists projects with links and a two-step delete control', async () => {
		render(ProjectsPage, {
			data: {
				projects: [
					{
						id: 'p-1',
						name: 'Console',
						created_at: '2026-12-17T10:00:00Z',
						updated_at: '2026-12-17T10:00:00Z',
						repos: [
							{
								workspace_id: 'ws-1',
								name: 'web',
								position: 0,
								revision: 1,
								files: 4,
								bytes: 2048,
								base_kind: 'upload',
							},
						],
					},
				],
				listError: null,
			},
		});
		expect(screen.getByRole('link', { name: 'Console' }).getAttribute('href')).toBe('/projects/p-1');
		expect(screen.getByRole('link', { name: 'Open' }).getAttribute('href')).toBe('/projects/p-1');
		const del = screen.getByRole('button', { name: 'Delete' });
		del.click();
		await Promise.resolve();
		expect(document.body.textContent).toContain('Deleting a project removes the grouping only');
		expect(screen.getByRole('button', { name: 'Confirm delete' })).toBeTruthy();
	});
});

describe('project overview and repositories pages', () => {
	const project = {
		id: 'p-1',
		name: 'Demo',
		created_at: '2026-12-17T10:00:00Z',
		updated_at: '2026-12-17T10:00:00Z',
		repos: [
			{
				workspace_id: 'ws-1',
				name: 'api',
				position: 0,
				revision: 1,
				files: 2,
				bytes: 120,
				base_kind: 'upload',
			},
		],
	};

	it('renders combined and per-repository statistics on overview', () => {
		render(ProjectOverviewPage, {
			data: {
				project,
				capabilities: null,
				capabilitiesMessage: null,
				statsError: null,
				stats: {
					truncated: false,
					errors: [],
					combined: {
						files: 2,
						bytes: 120,
						languages: { Rust: { files: 2, bytes: 120 } },
						nodes: 5,
						edges: 3,
						nodes_by_kind: { symbol: 2, file: 3 },
						edges_by_kind: { calls: 3 },
						density: 0.15,
					},
					repos: [
						{
							repo: 'api',
							files: 2,
							bytes: 120,
							languages: { Rust: { files: 2, bytes: 120 } },
							nodes: 5,
							edges: 3,
							nodes_by_kind: { symbol: 2, file: 3 },
							edges_by_kind: { calls: 3 },
							density: 0.15,
						},
					],
				},
			},
		});
		const text = document.body.textContent ?? '';
		expect(text).toContain('Languages');
		expect(text).toContain('Symbols');
		expect(text).toContain('api');
		expect(text).toContain('Rust');
	});

	it('renders repositories with the removal note and the add-repository modes', async () => {
		render(RepositoriesPage, {
			data: {
				project,
				capabilities: { sources: { git: { enabled: true, host: 'github.com' } } },
				capabilitiesMessage: null,
			},
		});
		const text = document.body.textContent ?? '';
		expect(text).toContain('uploaded archive');
		expect(text).toContain('not deleted');
		expect(text).toContain('Visible limits');
		const gitTab = screen.getByRole('button', { name: 'GitHub clone' });
		gitTab.click();
		await Promise.resolve();
		expect(document.body.textContent).toContain('Cloned shallow');
	});

	it('resets the file input value after a successful archive upload so the same file can be re-selected', async () => {
		clientApi.uploadSourceArchive.mockResolvedValue({ id: 'src-1', files: 1, bytes: 8 });
		clientApi.createWorkspace.mockResolvedValue({ id: 'ws-new', name: 'api2' });
		clientApi.addProjectRepo.mockResolvedValue(project);
		render(RepositoriesPage, {
			data: {
				project,
				capabilities: { sources: { git: { enabled: true, host: 'github.com' } } },
				capabilitiesMessage: null,
			},
		});
		await settle();
		const nameInput = screen.getByLabelText('Repository name') as HTMLInputElement;
		await fireEvent.input(nameInput, { target: { value: 'api2' } });
		const fileInput = document.querySelector('#repo-archive') as HTMLInputElement;
		expect(fileInput).toBeTruthy();
		const file = new File([new Uint8Array([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0])], 'repo.tar.gz', {
			type: 'application/gzip',
		});
		Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
		Object.defineProperty(fileInput, 'value', {
			value: 'C:\\fakepath\\repo.tar.gz',
			writable: true,
			configurable: true,
		});
		await fireEvent.change(fileInput);
		await settle();
		const uploadButton = screen.getByRole('button', { name: 'Upload archive and add repository' });
		await fireEvent.click(uploadButton);
		await settle();
		expect(clientApi.uploadSourceArchive).toHaveBeenCalledTimes(1);
		expect(clientApi.createWorkspace).toHaveBeenCalledTimes(1);
		expect(clientApi.addProjectRepo).toHaveBeenCalledTimes(1);
		expect(fileInput.value).toBe('');
	});
});
