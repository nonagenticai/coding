import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ActionsPage from '../../src/routes/projects/[id]/actions/+page.svelte';
import { ACTIONS_UNAVAILABLE_NOTE } from '../../src/lib/projects/model';
import { goto } from '$app/navigation';
import type { ProjectMeta } from '../../src/lib/api/types';

vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
}));

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	vi.mocked(goto).mockClear();
});

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

const project: ProjectMeta = {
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
			bytes: 100,
			base_kind: 'git',
			base_repo: 'nonagenticai/coding',
			base_ref: 'main',
		},
	],
};

const catalogue = {
	version: '1',
	actions: [
		{
			id: 'job.test',
			group: 'execution',
			title: 'Run tests',
			description: 'Run the repository test suite.',
			target: 'job',
			requires_repo: false,
			requires_source: true,
			destructive: false,
			endpoint: { method: 'POST', path: '/api/jobs' },
			fields: [
				{
					name: 'source',
					title: 'Source',
					description: 'Where the code comes from.',
					kind: 'source',
					required: true,
				},
				{
					name: 'file',
					title: 'File',
					description: 'Optional file path.',
					kind: 'file',
					required: false,
				},
				{
					name: 'timeout_seconds',
					title: 'Timeout (seconds)',
					description: 'Job timeout in seconds.',
					kind: 'integer',
					required: false,
					default: 900,
					limits: { min: 1, max: 86_400 },
				},
			],
		},
		{
			id: 'workspace.delete',
			group: 'workspace',
			title: 'Delete workspace',
			description: 'Delete a durable workspace.',
			target: 'workspace',
			requires_repo: false,
			requires_source: false,
			destructive: true,
			endpoint: { method: 'POST', path: '/api/workspaces/delete' },
			fields: [
				{
					name: 'id',
					title: 'Workspace id',
					description: 'Workspace to delete.',
					kind: 'string',
					required: true,
				},
			],
		},
	],
};

describe('project Actions page catalogue', () => {
	it('shows an honest unavailable state when GET /api/actions is missing', () => {
		render(ActionsPage, {
			data: {
				actions: null,
				actionsError: ACTIONS_UNAVAILABLE_NOTE,
				project,
				capabilities: null,
			},
		});
		expect(document.body.textContent).toContain('Unavailable');
		expect(document.body.textContent).toContain('GET /api/actions');
		expect(screen.queryByLabelText('Search actions')).toBeNull();
	});

	it('groups actions, shows target and destructive badges, and filters by search and target', async () => {
		render(ActionsPage, {
			data: {
				actions: catalogue,
				actionsError: null,
				project,
				capabilities: null,
			},
		});
		expect(screen.getByTestId('action-group-execution').textContent).toContain('Execution');
		expect(screen.getByTestId('action-group-workspace').textContent).toContain('Workspace');
		expect(screen.getByTestId('action-job.test').textContent).toContain('Job');
		expect(screen.getByTestId('action-workspace.delete').textContent).toContain('destructive');
		expect(screen.getByTestId('action-count').textContent).toContain('2 of 2');

		const search = screen.getByLabelText('Search actions');
		await fireEvent.input(search, { target: { value: 'delete' } });
		expect(screen.getByTestId('action-count').textContent).toContain('1 of 2');
		expect(screen.queryByTestId('action-job.test')).toBeNull();
		expect(screen.getByTestId('action-workspace.delete')).toBeTruthy();

		await fireEvent.input(search, { target: { value: 'zzz-no-match' } });
		expect(screen.getByTestId('actions-no-match')).toBeTruthy();

		await fireEvent.input(search, { target: { value: '' } });
		const target = screen.getByLabelText('Target');
		await fireEvent.change(target, { target: { value: 'workspace' } });
		expect(screen.getByTestId('action-count').textContent).toContain('1 of 2');
		expect(screen.queryByTestId('action-job.test')).toBeNull();
	});

	it('renders a typed form from descriptors with project-repo defaults', async () => {
		render(ActionsPage, {
			data: {
				actions: catalogue,
				actionsError: null,
				project,
				capabilities: null,
			},
		});
		await fireEvent.click(screen.getByTestId('action-job.test'));
		expect(screen.getByLabelText(/Source/)).toBeTruthy();
		const workspaceId = screen.getByLabelText('Workspace id') as HTMLInputElement;
		expect(workspaceId.value).toBe('ws-1');
		const timeout = screen.getByLabelText(/Timeout \(seconds\)/) as HTMLInputElement;
		expect(timeout.value).toBe('900');
		expect(screen.getByText(/Scoped to web \(workspace ws-1\)/)).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Submit action' })).toBeTruthy();
	});
});

describe('project Actions page submission', () => {
	it('submits a job action and opens /jobs/{id}', async () => {
		const calls: { url: string; init: RequestInit }[] = [];
		const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
			const url = String(input);
			calls.push({ url, init });
			if (url === '/api/actions/build') {
				return jsonResponse(200, {
					method: 'POST',
					path: '/api/jobs',
					body: {
						kind: 'test',
						input: { source: { kind: 'workspace', id: 'ws-1' } },
						timeout_seconds: 900,
					},
				});
			}
			if (url === '/api/jobs') return jsonResponse(202, { id: 'job-1', status: 'queued' });
			throw new Error(`unexpected url ${url}`);
		});
		vi.stubGlobal('fetch', fn);

		render(ActionsPage, {
			data: { actions: catalogue, actionsError: null, project, capabilities: null },
		});
		await fireEvent.click(screen.getByTestId('action-job.test'));
		await fireEvent.click(screen.getByRole('button', { name: 'Submit action' }));
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/jobs/job-1'));
		expect(calls.map((call) => call.url)).toEqual(['/api/actions/build', '/api/jobs']);
		expect(JSON.parse(String(calls[1]?.init.body))).toEqual({
			kind: 'test',
			input: { source: { kind: 'workspace', id: 'ws-1' } },
			timeout_seconds: 900,
			context: {
				project_id: 'p-1',
				project_name: 'Console',
				repo: 'nonagenticai/coding',
				action_id: 'job.test',
				workspace_id: 'ws-1',
			},
		});
	});

	it('gates a destructive action behind confirmation naming action, endpoint and targets', async () => {
		const calls: { url: string; init: RequestInit }[] = [];
		const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
			const url = String(input);
			calls.push({ url, init });
			if (url === '/api/actions/build') {
				return jsonResponse(200, {
					method: 'POST',
					path: '/api/workspaces/delete',
					body: { id: 'ws-42' },
				});
			}
			if (url === '/api/workspaces/delete') return jsonResponse(200, { deleted: true });
			throw new Error(`unexpected url ${url}`);
		});
		vi.stubGlobal('fetch', fn);

		render(ActionsPage, {
			data: { actions: catalogue, actionsError: null, project, capabilities: null },
		});
		await fireEvent.click(screen.getByTestId('action-workspace.delete'));
		const input = screen.getByLabelText(/Workspace id/) as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'ws-42' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Review request' }));

		await waitFor(() => expect(screen.getByTestId('destructive-confirm')).toBeTruthy());
		expect(calls).toHaveLength(1);
		expect(calls[0]?.url).toBe('/api/actions/build');
		const confirm = screen.getByTestId('destructive-confirm').textContent ?? '';
		expect(confirm).toContain('Delete workspace');
		expect(confirm).toContain('workspace.delete');
		expect(confirm).toContain('POST /api/workspaces/delete');
		const targets = screen.getByTestId('confirm-targets').textContent ?? '';
		expect(targets).toContain('ws-42');
		expect(screen.getByTestId('confirm-built-body').textContent).toContain('"id"');

		await fireEvent.click(screen.getByRole('button', { name: 'Confirm and send' }));
		await waitFor(() => expect(screen.getByTestId('action-result')).toBeTruthy());
		expect(calls).toHaveLength(2);
		expect(calls[1]?.url).toBe('/api/workspaces/delete');
		expect(calls[1]?.init.method).toBe('POST');
		expect(JSON.parse(String(calls[1]?.init.body))).toEqual({ id: 'ws-42' });
		// Non-job targets never attach job context.
		expect(JSON.parse(String(calls[1]?.init.body))).not.toHaveProperty('context');
		expect(screen.getByTestId('action-result').textContent).toContain('deleted');
	});

	it('cancelling the destructive confirmation sends nothing', async () => {
		const calls: { url: string; init: RequestInit }[] = [];
		const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
			const url = String(input);
			calls.push({ url, init });
			if (url === '/api/actions/build') {
				return jsonResponse(200, {
					method: 'POST',
					path: '/api/workspaces/delete',
					body: { id: 'ws-42' },
				});
			}
			throw new Error(`unexpected url ${url}`);
		});
		vi.stubGlobal('fetch', fn);

		render(ActionsPage, {
			data: { actions: catalogue, actionsError: null, project, capabilities: null },
		});
		await fireEvent.click(screen.getByTestId('action-workspace.delete'));
		await fireEvent.input(screen.getByLabelText(/Workspace id/), { target: { value: 'ws-42' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Review request' }));
		await waitFor(() => expect(screen.getByTestId('destructive-confirm')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByTestId('destructive-confirm')).toBeNull());
		expect(calls).toHaveLength(1);
	});

	it('surfaces server build errors instead of sending the request', async () => {
		const calls: string[] = [];
		const fn = vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			calls.push(url);
			return jsonResponse(400, {
				error: { code: 'invalid_action_fields', message: 'id: must be at most 5 bytes', retryable: false },
			});
		});
		vi.stubGlobal('fetch', fn);

		render(ActionsPage, {
			data: { actions: catalogue, actionsError: null, project, capabilities: null },
		});
		await fireEvent.click(screen.getByTestId('action-workspace.delete'));
		await fireEvent.input(screen.getByLabelText(/Workspace id/), { target: { value: 'ws-42' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Review request' }));
		await waitFor(() => expect(screen.getByTestId('action-error')).toBeTruthy());
		expect(screen.getByTestId('action-error').textContent).toContain('id: must be at most 5 bytes');
		expect(calls).toEqual(['/api/actions/build']);
	});
});
