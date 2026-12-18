import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it } from 'vitest';
import JobsPage from '../../src/routes/jobs/+page.svelte';
import type { Capabilities, Job, ProjectMeta } from '../../src/lib/api/types';

afterEach(cleanup);

const PROJECTS: ProjectMeta[] = [
	{
		id: 'p-1',
		name: 'Console',
		created_at: '2026-12-17T10:00:00Z',
		updated_at: '2026-12-17T10:00:00Z',
		repos: [],
	},
];

const CAPS: Capabilities = {
	job_kinds: [{ name: 'lint' }, { name: 'test' }, { name: 'analyze' }],
	profiles: [{ name: 'rust' }],
};

const JOBS: Job[] = [
	{
		id: 'job-abc123456789',
		kind: 'lint',
		status: 'running',
		timings: { queued_at: '2026-12-17T10:00:00Z', duration_ms: 1500 },
		context: {
			project_id: 'p-1',
			project_name: 'Console',
			repo: 'nonagenticai/coding',
			action_id: 'job.lint',
			workspace_id: 'ws-1',
		},
	} as Job & { context: Record<string, unknown> },
	{
		id: 'job-plain',
		kind: 'test',
		status: 'succeeded',
		timings: { queued_at: '2026-12-17T09:00:00Z', duration_ms: 2000 },
	},
];

function baseData(overrides: Record<string, unknown> = {}) {
	return {
		capabilities: CAPS,
		capabilitiesMessage: null,
		jobs: JOBS,
		next: 'cursor-2',
		after: null,
		trail: [],
		filters: { kind: '', status: '' },
		listError: null,
		projects: PROJECTS,
		projectsMessage: null,
		...overrides,
	};
}

describe('jobs history page', () => {
	it('lists runs from the job list with filters, context and a cursor link, and retires the composer', () => {
		render(JobsPage, { data: baseData() });

		expect(document.body.textContent).toContain('lint');
		expect(document.body.textContent).toContain('test');
		expect(screen.getByTestId('jobs-table')).toBeTruthy();

		// Job context metadata renders when present; absent context shows a dash.
		expect(screen.getByTestId('job-row-job-abc123456789').textContent).toContain(
			'project Console · repo nonagenticai/coding · action job.lint · workspace ws-1',
		);
		const contextLink = screen
			.getByTestId('job-row-job-abc123456789')
			.querySelector('a[href="/projects/p-1/actions"]');
		expect(contextLink?.textContent).toContain('project Console');
		expect(screen.getByTestId('job-row-job-plain').textContent).toContain('—');

		// Pagination follows the API cursor and preserves filters/trail.
		const older = screen.getByRole('link', { name: /Older/ });
		const href = older.getAttribute('href') ?? '';
		expect(href).toContain('after=cursor-2');
		expect(href).toContain('trail=');

		// Filters are a GET form on /jobs with the API's kind/status names.
		const kindSelect = document.querySelector('#filter-kind') as HTMLSelectElement;
		const statusSelect = document.querySelector('#filter-status') as HTMLSelectElement;
		expect([...kindSelect.options].map((option) => option.value)).toEqual(['', 'lint', 'test', 'analyze']);
		expect([...statusSelect.options].map((option) => option.value)).toContain('timed_out');

		// The preset composer is gone: no submit button, upload input or request preview.
		expect(screen.queryByRole('button', { name: /Submit job/ })).toBeNull();
		expect(document.querySelector('#source-file')).toBeNull();
		expect(document.querySelector('#job-kind')).toBeNull();
		expect(screen.queryByTestId('request-preview')).toBeNull();
		expect(screen.queryByTestId('scan-summary')).toBeNull();
	});

	it('offers a clear route to Projects → Actions for new runs and maps every former preset', () => {
		render(JobsPage, { data: baseData() });
		const headerLink = screen.getByTestId('new-run-link');
		expect(headerLink.getAttribute('href')).toBe('/projects');
		const card = screen.getByTestId('jobs-new-run');
		expect(card.textContent).toContain('preset composer that used to live here is retired');
		for (const action of [
			'analyze.duplication',
			'job.analyze',
			'job.scan',
			'job.test',
			'job.lint',
			'job.build',
			'job.check',
		]) {
			expect(card.textContent, action).toContain(action);
		}
		const projectLink = screen.getByTestId('project-actions-p-1');
		expect(projectLink.getAttribute('href')).toBe('/projects/p-1/actions');
		expect(card.querySelector('a[href="/projects"]')).toBeTruthy();
	});

	it('shows explicit empty and error states and a projects-unavailable note', () => {
		const empty = render(JobsPage, {
			data: baseData({ jobs: [], next: null, projects: [], projectsMessage: 'projects service down' }),
		});
		expect(screen.getByTestId('jobs-empty').textContent).toContain('No jobs match');
		expect(document.body.textContent).toContain('Projects unavailable');
		expect(document.body.textContent).toContain('projects service down');
		empty.unmount();

		const noProjects = render(JobsPage, {
			data: baseData({ jobs: [], next: null, projects: [], projectsMessage: null }),
		});
		expect(document.body.textContent).toContain('No projects yet');
		noProjects.unmount();

		render(JobsPage, {
			data: baseData({
				jobs: [],
				next: null,
				listError: 'Coding service unavailable',
				filters: { kind: 'lint', status: 'failed' },
			}),
		});
		expect(document.body.textContent).toContain('Coding service unavailable');
		expect(screen.queryByTestId('jobs-empty')).toBeNull();
		const clear = screen.getByRole('link', { name: 'Clear' });
		expect(clear.getAttribute('href')).toBe('/jobs');
		const kindSelect = document.querySelector('#filter-kind') as HTMLSelectElement;
		expect(kindSelect.value).toBe('lint');
		const statusSelect = document.querySelector('#filter-status') as HTMLSelectElement;
		expect(statusSelect.value).toBe('failed');
	});
});
