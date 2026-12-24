import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { goto } from '$app/navigation';
import type { ProjectMeta } from '../../src/lib/api/types';
import ActionField from '../../src/lib/actions/ActionField.svelte';
import ActionForm from '../../src/lib/actions/ActionForm.svelte';
import {
	FIELD_KINDS,
	groupActions,
	parseActionCatalog,
	targetLabel,
	type ActionEntry,
	type FieldDescriptor,
} from '../../src/lib/actions/catalog';
import { RAW_CATALOG_FIXTURE } from '../../src/lib/actions/catalog-fixture';
import type { FieldState } from '../../src/lib/actions/form';

vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
}));

const parsed = parseActionCatalog(RAW_CATALOG_FIXTURE);
if (!parsed) throw new Error('catalog fixture did not parse');
const actions: ActionEntry[] = parsed.actions;
const byId = new Map(actions.map((entry) => [entry.id, entry]));

function action(id: string): ActionEntry {
	const found = byId.get(id);
	if (!found) throw new Error(`missing catalog fixture entry ${id}`);
	return found;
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

function widgetSelector(kind: string): string {
	switch (kind) {
		case 'boolean':
			return 'input[type="checkbox"]';
		case 'list':
			return '.list-widget';
		case 'source':
			return '.source-widget';
		case 'enum':
			return 'select';
		case 'integer':
			return 'input[type="number"]';
		case 'text':
		case 'snippet':
		case 'edits':
		case 'named_sources':
		case 'test_cases':
			return 'textarea';
		case 'string':
		case 'path':
		case 'ref':
		case 'repo':
		case 'file':
		case 'symbol':
			return 'input:not([type="checkbox"]):not([type="number"])';
		default:
			return '';
	}
}

function sampleField(kind: string): FieldDescriptor {
	switch (kind) {
		case 'enum':
			return {
				name: 'choice',
				title: 'Choice',
				description: 'Pick one.',
				kind,
				enum_values: ['alpha', 'beta'],
				required: true,
			};
		case 'list':
			return {
				name: 'items_list',
				title: 'Items',
				description: 'A list.',
				kind,
				item_kind: 'string',
				required: false,
			};
		case 'integer':
			return {
				name: 'count',
				title: 'Count',
				description: 'A number.',
				kind,
				required: false,
				limits: { min: 1, max: 10 },
			};
		case 'source':
			return { name: 'source', title: 'Source', description: 'A source.', kind, required: false };
		default:
			return { name: 'value', title: 'Value', description: 'A value.', kind, required: false };
	}
}

function sampleValue(kind: string): FieldState {
	if (kind === 'boolean') return false;
	if (kind === 'integer') return '1';
	if (kind === 'enum') return 'alpha';
	if (kind === 'list') return [];
	if (kind === 'source') {
		return {
			mode: 'none',
			workspaceId: '',
			uploadId: '',
			gitUrl: '',
			gitRef: 'main',
			inlineFiles: [],
		};
	}
	return '';
}

describe('ActionField renders a typed widget for every field kind', () => {
	for (const kind of FIELD_KINDS) {
		it(`renders the ${kind} widget`, () => {
			const field = sampleField(kind);
			const { container } = render(ActionField, {
				field,
				value: sampleValue(kind),
				error: null,
				idPrefix: 'test',
				repos: [],
				workspaceHint: null,
				onchange: () => {},
			});
			const root = container.querySelector(`[data-testid="field-${field.name}"]`);
			expect(root).not.toBeNull();
			expect(root?.getAttribute('data-kind')).toBe(kind);
			expect(root?.getAttribute('data-unsupported')).toBeNull();
			expect(root?.querySelector(widgetSelector(kind))).not.toBeNull();
			if (kind === 'boolean') {
				// Only the checkbox: the boolean field must not also render a fallback text input.
				expect(root?.querySelectorAll('input')).toHaveLength(1);
			}
		});
	}

	it('shows an explicit unsupported error instead of a text input for an unknown kind', () => {
		const field: FieldDescriptor = {
			name: 'mystery',
			title: 'Mystery',
			description: '',
			kind: 'mystery_widget',
			required: true,
		};
		const { container } = render(ActionField, {
			field,
			value: 'x',
			error: null,
			idPrefix: 'test',
			repos: [],
			workspaceHint: null,
			onchange: () => {},
		});
		const root = container.querySelector('[data-testid="field-mystery"]');
		expect(root?.getAttribute('data-kind')).toBe('mystery_widget');
		expect(root?.getAttribute('data-unsupported')).toBe('true');
		expect(root?.querySelector('input')).toBeNull();
		expect(root?.querySelector('textarea')).toBeNull();
		expect(root?.querySelector('select')).toBeNull();
		const alert = container.querySelector('[data-testid="field-unsupported-mystery"]');
		expect(alert?.textContent).toContain('Unsupported field type');
		expect(alert?.textContent).toContain('mystery_widget');
	});

	it('shows an explicit unsupported error for an unknown list item kind', () => {
		const field: FieldDescriptor = {
			name: 'things',
			title: 'Things',
			description: '',
			kind: 'list',
			item_kind: 'source',
			required: true,
		};
		const { container } = render(ActionField, {
			field,
			value: [],
			error: null,
			idPrefix: 'test',
			repos: [],
			workspaceHint: null,
			onchange: () => {},
		});
		expect(container.querySelector('.list-widget')).toBeNull();
		const alert = container.querySelector('[data-testid="field-unsupported-things"]');
		expect(alert?.textContent).toContain('Unsupported list item type');
	});
});

describe('source field defaults and allowed source modes', () => {
	it('offers only the source modes workspace.create accepts and defaults it to omitted', () => {
		const { container } = render(ActionForm, {
			action: action('workspace.create'),
			project,
			capabilities: null,
		});
		const select = container.querySelector('[data-testid="field-source"] select') as HTMLSelectElement | null;
		expect(select).not.toBeNull();
		expect(Array.from(select?.options ?? []).map((option) => option.value)).toEqual([
			'none',
			'upload',
			'git',
		]);
		expect(select?.value).toBe('none');
	});

	it('defaults image_scan source to omitted so the image request does not send both', () => {
		const { container } = render(ActionForm, {
			action: action('job.image_scan'),
			project,
			capabilities: null,
		});
		const select = container.querySelector('[data-testid="field-source"] select') as HTMLSelectElement | null;
		expect(select).not.toBeNull();
		expect(select?.value).toBe('none');
		// image_scan accepts any source tree when image is omitted, so all modes stay offered.
		expect(Array.from(select?.options ?? []).map((option) => option.value)).toEqual([
			'none',
			'workspace',
			'upload',
			'git',
			'inline',
		]);
	});
});

describe('ActionForm renders a typed form for every catalog entry', () => {
	it('renders the target badge, typed field widgets and submit label for all 307 entries', () => {
		expect(actions).toHaveLength(307);
		for (const entry of actions) {
			const { container } = render(ActionForm, {
				action: entry,
				project,
				capabilities: null,
			});
			const form = container.querySelector('form');
			expect(form, entry.id).not.toBeNull();
			const badges = container.querySelector('[data-testid="action-badges"]')?.textContent ?? '';
			expect(badges, entry.id).toContain(targetLabel(entry.target));
			if (entry.destructive) expect(badges, entry.id).toContain('destructive');
			const slots = container.querySelectorAll('.slot');
			expect(slots.length, entry.id).toBe(entry.fields.length);
			for (const field of entry.fields) {
				const root = container.querySelector(`[data-testid="field-${field.name}"]`);
				expect(root, `${entry.id}.${field.name}`).not.toBeNull();
				expect(root?.getAttribute('data-kind'), `${entry.id}.${field.name}`).toBe(field.kind);
				expect(root?.getAttribute('data-unsupported'), `${entry.id}.${field.name}`).toBeNull();
				expect(root?.querySelector(widgetSelector(field.kind)), `${entry.id}.${field.name}`).not.toBeNull();
				const unsupported = container.querySelector(`[data-testid="field-unsupported-${field.name}"]`);
				expect(unsupported, `${entry.id}.${field.name}`).toBeNull();
			}
			const label = entry.destructive ? 'Review request' : 'Submit action';
			expect(
				Array.from(container.querySelectorAll('button')).some(
					(button) => button.textContent?.trim() === label,
				),
				entry.id,
			).toBe(true);
			cleanup();
		}
	}, 120_000);

	it('renders an honest unsupported state for an unknown field kind in the form', () => {
		const unknownEntry: ActionEntry = {
			...action('job.test'),
			id: 'job.unknown_widget',
			fields: [
				{
					name: 'mystery',
					title: 'Mystery',
					description: '',
					kind: 'mystery_widget',
					required: true,
				},
			],
		};
		const { container } = render(ActionForm, {
			action: unknownEntry,
			project,
			capabilities: null,
		});
		expect(container.querySelector('[data-testid="field-mystery"]')?.getAttribute('data-unsupported')).toBe(
			'true',
		);
		expect(container.querySelector('[data-testid="field-unsupported-mystery"]')).not.toBeNull();
	});
});

describe('ActionForm normalizes job-target response shapes', () => {
	it('unwraps a nested job from packages.install after destructive confirmation', async () => {
		const entry = action('packages.install');
		const calls: string[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = String(input);
				calls.push(url);
				if (url === '/api/actions/build') {
					return jsonResponse(200, {
						method: 'POST',
						path: '/api/packages/install',
						body: { workspace_id: 'ws-1' },
					});
				}
				if (url === '/api/packages/install') {
					return jsonResponse(200, {
						workspace_id: 'ws-1',
						revision: 1,
						state: 'submitted',
						argv: ['cargo', 'fetch'],
						mutates: true,
						job: { id: 'job-9', status: 'queued' },
						note: 'submission does not prove packages installed',
					});
				}
				throw new Error(`unexpected url ${url}`);
			}),
		);
		render(ActionForm, { action: entry, project, capabilities: null });
		await fireEvent.input(screen.getByLabelText(/Workspace/), { target: { value: 'ws-1' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Review request' }));
		await waitFor(() => expect(screen.getByTestId('destructive-confirm')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm and send' }));
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/jobs/job-9'));
		expect(screen.queryByTestId('action-error')).toBeNull();
		expect(calls).toEqual(['/api/actions/build', '/api/packages/install']);
	});

	it('renders a batch jobs list instead of failing without a top-level id', async () => {
		const entry = action('testing.batch');
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = String(input);
				if (url === '/api/actions/build') {
					return jsonResponse(200, {
						method: 'POST',
						path: '/api/testing/tests/batch',
						body: { source: { kind: 'workspace', id: 'ws-1' }, filters: ['test_a'] },
					});
				}
				if (url === '/api/testing/tests/batch') {
					return jsonResponse(200, {
						jobs: [
							{ id: 'job-a', status: 'queued' },
							{ id: 'job-b', status: 'queued' },
						],
					});
				}
				throw new Error(`unexpected url ${url}`);
			}),
		);
		render(ActionForm, { action: entry, project, capabilities: null });
		await fireEvent.click(screen.getByRole('button', { name: 'Add item' }));
		const filter = screen.getByLabelText('Filters item 1');
		await fireEvent.input(filter, { target: { value: 'test_a' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Submit action' }));
		await waitFor(() => expect(screen.getByTestId('action-result')).toBeTruthy());
		expect(goto).not.toHaveBeenCalled();
		expect(screen.queryByTestId('action-error')).toBeNull();
		expect(document.body.textContent).toContain('2 jobs created');
		expect(screen.getByTestId('action-result').textContent).toContain('job-a');
		expect(screen.getByTestId('action-result').textContent).toContain('job-b');
	});

	it('renders an evidence bundle response without reporting a missing job id', async () => {
		const entry = action('evidence.bug_hunt');
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = String(input);
				if (url === '/api/actions/build') {
					return jsonResponse(200, {
						method: 'POST',
						path: '/api/evidence/bug_hunt',
						body: { workspace_id: 'ws-1' },
					});
				}
				if (url === '/api/evidence/bug_hunt') {
					return jsonResponse(200, {
						schema: 'coding.evidence/1',
						bundle: 'bug_hunt',
						workspace_id: 'ws-1',
						revision: 1,
						findings: [],
					});
				}
				throw new Error(`unexpected url ${url}`);
			}),
		);
		render(ActionForm, { action: entry, project, capabilities: null });
		await fireEvent.input(screen.getByLabelText(/Workspace id/), { target: { value: 'ws-1' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Submit action' }));
		await waitFor(() => expect(screen.getByTestId('action-result')).toBeTruthy());
		expect(goto).not.toHaveBeenCalled();
		expect(screen.queryByTestId('action-error')).toBeNull();
		expect(document.body.textContent).toContain('bug_hunt');
		expect(screen.getByTestId('action-result').textContent).toContain('coding.evidence/1');
	});

	it('renders a degraded package submission result without a job id', async () => {
		const entry = action('packages.install');
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = String(input);
				if (url === '/api/actions/build') {
					return jsonResponse(200, {
						method: 'POST',
						path: '/api/packages/install',
						body: { workspace_id: 'ws-1' },
					});
				}
				if (url === '/api/packages/install') {
					return jsonResponse(200, {
						workspace_id: 'ws-1',
						revision: 1,
						state: 'unavailable',
						reason: 'no package manager detected',
						argv: [],
						mutates: true,
						note: 'nothing was submitted',
					});
				}
				throw new Error(`unexpected url ${url}`);
			}),
		);
		render(ActionForm, { action: entry, project, capabilities: null });
		await fireEvent.input(screen.getByLabelText(/Workspace/), { target: { value: 'ws-1' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Review request' }));
		await waitFor(() => expect(screen.getByTestId('destructive-confirm')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm and send' }));
		await waitFor(() => expect(screen.getByTestId('action-result')).toBeTruthy());
		expect(screen.queryByTestId('action-error')).toBeNull();
		expect(screen.getByTestId('action-result').textContent).toContain('unavailable');
	});
});

describe('ActionForm renders the projects catalog group', () => {
	it('groups the nine project actions under Projects, followed by Dev environment', () => {
		const groups = groupActions(actions);
		expect(groups[groups.length - 1]?.key).toBe('dev_env');
		expect(groups[groups.length - 1]?.label).toBe('Dev environment');
		const projects = groups.find((group) => group.key === 'projects')?.actions ?? [];
		expect(groups.find((group) => group.key === 'projects')?.label).toBe('Projects');
		expect(projects.map((entry) => entry.id)).toEqual([
			'projects.create',
			'projects.list',
			'projects.get',
			'projects.delete',
			'projects.add_repo',
			'projects.remove_repo',
			'projects.graph',
			'projects.stats',
			'projects.architecture',
		]);
		expect(projects.every((entry) => entry.target === 'workspace')).toBe(true);
		expect(projects.filter((entry) => entry.destructive).map((entry) => entry.id)).toEqual([
			'projects.create',
			'projects.delete',
			'projects.add_repo',
			'projects.remove_repo',
		]);
		expect(projects.every((entry) => entry.endpoint.path.startsWith('/api/projects'))).toBe(true);
	});

	it('renders project forms with their typed fields and workspace target badge', () => {
		const create = render(ActionForm, { action: action('projects.create'), project, capabilities: null });
		expect(create.container.textContent).toContain('Create project');
		expect(create.container.textContent).toContain('POST /api/projects');
		expect(create.container.querySelector('[data-testid="action-badges"]')?.textContent).toContain(
			'Workspace',
		);
		expect(create.container.querySelector('[data-testid="action-badges"]')?.textContent).toContain(
			'destructive',
		);
		expect(create.container.querySelector('[data-testid="field-name"] input')).not.toBeNull();
		cleanup();

		const graph = render(ActionForm, { action: action('projects.graph'), project, capabilities: null });
		expect(graph.container.textContent).toContain('Project code graph');
		expect(graph.container.textContent).toContain('POST /api/projects/graph');
		expect(graph.container.querySelector('[data-testid="action-badges"]')?.textContent).toContain(
			'Workspace',
		);
		expect(graph.container.querySelector('[data-testid="field-id"] input')).not.toBeNull();
		expect(graph.container.querySelector('[data-testid="field-analyses"] .list-widget')).not.toBeNull();
	});
});
