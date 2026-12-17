import { readFileSync } from 'node:fs';
import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import InsightsPage from '../../src/routes/projects/[id]/insights/+page.svelte';
import type { ProjectMeta, ProjectStatsResponse } from '../../src/lib/api/types';
import type { RepoInsights } from '../../src/lib/insights/model';

vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
	invalidateAll: vi.fn(async () => {}),
}));

afterEach(cleanup);

const read = (path: string) => readFileSync(path, 'utf8');

const project: ProjectMeta = {
	id: 'p-1',
	name: 'Console',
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

const stats: ProjectStatsResponse = {
	schema: 'coding.project_stats/1',
	truncated: false,
	errors: [],
	repos: [],
	combined: {
		files: 2,
		bytes: 120,
		languages: { Rust: { files: 2, bytes: 120 } },
		nodes: 0,
		edges: 0,
		nodes_by_kind: {},
		edges_by_kind: {},
		density: 0,
		top_in_degree: [],
		top_out_degree: [],
	},
};

function makeRow(): RepoInsights {
	return {
		repo: 'api',
		workspace_id: 'ws-1',
		analyses: {
			apiSurface: { data: null, error: null },
			entrypoints: { data: null, error: null },
			rules: {
				data: {
					passed: 1,
					failed: 0,
					not_computed: 0,
					offending_total: 0,
					rules: [{ name: 'no_cycles', kind: 'no_cycles', status: 'pass', unit: 'module' }],
				},
				error: null,
			},
			dataModels: { data: null, error: null },
			serviceGraph: { data: null, error: null },
			callGraph: { data: null, error: null },
		},
		validation: {
			consistency: { data: null, error: null },
			references: { data: null, error: null },
			stats: { data: null, error: null },
		},
		security: {
			report: { data: null, error: null },
			dependencies: { data: null, error: null },
		},
		contracts: { data: [], error: null },
		testing: {
			discover: { data: null, error: null },
			metrics: { data: null, error: null },
			runs: { data: null, error: null },
			flaky: { data: null, error: null },
			quality: { data: null, error: null },
		},
		annotations: {
			data: {
				annotations: [
					{
						id: 'a-1',
						kind: 'note',
						title: 'Live annotation',
						author: 'analyst',
						status: 'active',
						target_kind: 'workspace_revision',
						revision: 1,
						created_at: '2026-12-17T10:00:00Z',
					},
				],
			},
			error: null,
		},
	};
}

describe('project Insights page', () => {
	it('renders live route-backed sections instead of the placeholder wave cards', () => {
		render(InsightsPage, {
			data: {
				project,
				stats,
				statsError: null,
				architecture: null,
				architectureError: null,
				insights: { rows: [makeRow()] },
			},
		});
		const body = (document.body.textContent ?? '').replace(/\s+/g, ' ');
		expect(body).toContain('Language mix');
		expect(body).toContain('Graph composition');
		expect(body).toContain('Analyses');
		expect(body).toContain('Validation');
		expect(body).toContain('Security');
		expect(body).toContain('Contracts');
		expect(body).toContain('Testing & quality');
		expect(body).toContain('Annotations');
		expect(body).toContain('no_cycles');
		expect(body).toContain('Live annotation');
		expect(body).not.toContain('Later backend waves');
		expect(body).not.toContain('Coming in the next wave');
		expect(screen.getByTestId('insights-analyses')).toBeTruthy();
		expect(screen.getByTestId('insights-validation')).toBeTruthy();
		expect(screen.getByTestId('insights-security')).toBeTruthy();
		expect(screen.getByTestId('insights-contracts')).toBeTruthy();
		expect(screen.getByTestId('insights-testing')).toBeTruthy();
		expect(screen.getByTestId('insights-annotations')).toBeTruthy();
		const actionLinks = [...document.body.querySelectorAll('a[href="/projects/p-1/actions"]')];
		expect(actionLinks.length).toBeGreaterThan(0);
	});

	it('shows clear empty states for every section when there are no repositories', () => {
		render(InsightsPage, {
			data: {
				project,
				stats,
				statsError: null,
				architecture: null,
				architectureError: null,
				insights: { rows: [] },
			},
		});
		expect(screen.getByTestId('insights-analyses-empty').textContent).toContain('No repositories');
		expect(screen.getByTestId('insights-validation-empty').textContent).toContain('No repositories');
		expect(screen.getByTestId('insights-security-empty').textContent).toContain('No repositories');
		expect(screen.getByTestId('insights-contracts-empty').textContent).toContain('No repositories');
		expect(screen.getByTestId('insights-testing-empty').textContent).toContain('No repositories');
		expect(screen.getByTestId('insights-annotations-empty').textContent).toContain('No repositories');
	});

	it('still renders the insight sections when the statistics response is unavailable', () => {
		render(InsightsPage, {
			data: {
				project,
				stats: null,
				statsError: 'Coding service unavailable',
				architecture: null,
				architectureError: null,
				insights: { rows: [makeRow()] },
			},
		});
		expect(document.body.textContent).toContain('Coding service unavailable');
		expect(document.body.textContent).toContain('no_cycles');
		expect(screen.getByTestId('insights-analyses')).toBeTruthy();
	});
});

describe('project Insights server loader wiring', () => {
	it('protects the insights load and keeps stats, architecture and per-repo insights on the server', () => {
		const server = read('src/routes/projects/[id]/insights/+page.server.ts');
		expect(server).toMatch(/requireSession/);
		expect(server).toContain('/api/projects/stats');
		expect(server).toContain('/api/projects/architecture');
		expect(server).toMatch(/loadProjectInsights/);
		expect(server).toMatch(/await parent\(\)/);
		expect(server).not.toMatch(/\bfetch\s*\(/);
	});

	it('calls every documented route for the six sections through pageUpstream', () => {
		const loader = read('src/lib/insights/loader.server.ts');
		for (const path of [
			'/api/analysis/api-surface',
			'/api/analysis/entrypoints',
			'/api/validation/architecture-rules',
			'/api/analysis/data-models',
			'/api/analysis/service-graph',
			'/api/analysis/call-graph',
			'/api/validation/consistency',
			'/api/validation/references',
			'/api/validation/stats',
			'/api/security/report',
			'/api/dependencies/report',
			'/api/testing/discover',
			'/api/testing/metrics',
			'/api/testing/history/list',
			'/api/testing/flaky',
			'/api/quality/history',
			'/api/annotations/list',
			'/api/jobs/list',
		]) {
			expect(loader, path).toContain(path);
		}
		expect(loader).toMatch(/pageUpstream/);
		expect(loader).not.toMatch(/\bfetch\s*\(/);
	});

	it('keeps the browser page free of the retired placeholder and direct fetch calls', () => {
		const page = read('src/routes/projects/[id]/insights/+page.svelte');
		expect(page).not.toContain('Later backend waves');
		expect(page).not.toContain('Coming in the next wave');
		expect(page).toMatch(/AnalysesSection/);
		expect(page).toMatch(/ValidationSection/);
		expect(page).toMatch(/SecuritySection/);
		expect(page).toMatch(/ContractsSection/);
		expect(page).toMatch(/TestingSection/);
		expect(page).toMatch(/AnnotationsSection/);
		expect(page).not.toMatch(/\bfetch\s*\(/);
	});
});
