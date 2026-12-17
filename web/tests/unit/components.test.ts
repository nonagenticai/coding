import { cleanup, render, screen } from '@testing-library/svelte';
import { createRawSnippet, tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import Layout from '../../src/routes/+layout.svelte';
import LoginPage from '../../src/routes/login/+page.svelte';
import AccessPage from '../../src/routes/access/+page.svelte';
import OverviewPage from '../../src/routes/+page.svelte';
import JobsPage from '../../src/routes/jobs/+page.svelte';
import JobDetailPage from '../../src/routes/jobs/[id]/+page.svelte';
import Status from '../../src/lib/ui/Status.svelte';
import Chip from '../../src/lib/ui/Chip.svelte';
import JsonView from '../../src/lib/ui/JsonView.svelte';
import Callout from '../../src/lib/ui/Callout.svelte';

vi.mock('$app/state', () => ({
	page: { url: new URL('http://localhost/jobs') },
}));

afterEach(cleanup);

describe('root layout', () => {
	it('marks the document hydrated on mount and clears the marker on unmount', async () => {
		delete document.documentElement.dataset.hydrated;
		const { unmount } = render(Layout, {
			data: { signedIn: true },
			children: createRawSnippet(() => ({ render: () => '<span>page content</span>' })),
		});
		await tick();
		expect(document.documentElement.dataset.hydrated).toBe('true');
		expect(screen.getByText('page content')).toBeTruthy();
		unmount();
		await tick();
		expect(document.documentElement.dataset.hydrated).toBeUndefined();
	});
});

describe('login page', () => {
	it('renders the licence token field and the error callout from a failed action', () => {
		const { container } = render(LoginPage, {
			data: { next: '/jobs' },
			form: { message: 'Invalid or expired licence token', next: '/jobs' },
		});
		expect(screen.getByText('Invalid or expired licence token')).toBeTruthy();
		const input = container.querySelector('input[name="token"]') as HTMLInputElement;
		expect(input).toBeTruthy();
		expect(input.type).toBe('password');
		expect(input.required).toBe(true);
		const next = container.querySelector('input[name="next"]') as HTMLInputElement;
		expect(next.value).toBe('/jobs');
		const form = container.querySelector('form') as HTMLFormElement;
		expect(form.getAttribute('method')).toBe('POST');
	});

	it('shows no error callout before a failed submission', () => {
		const { container } = render(LoginPage, { data: { next: '/' }, form: null });
		expect(container.textContent).not.toContain('Sign-in failed');
	});
});

describe('access page', () => {
	it('names the API base, MCP endpoint, Bearer header and copyable client config', () => {
		render(AccessPage, {
			data: {
				appName: 'Coding',
				apiBase: 'https://api.nonagentic.ai/coding',
				mcpEndpoint: 'https://api.nonagentic.ai/coding/mcp',
			},
		});
		expect(screen.getByTestId('api-base').textContent).toBe('https://api.nonagentic.ai/coding');
		expect(screen.getByTestId('mcp-endpoint').textContent).toBe('https://api.nonagentic.ai/coding/mcp');
		expect(screen.getByTestId('auth-header').textContent).toBe('Authorization: Bearer <licence-token>');
		const curl = screen.getByTestId('curl-snippet').textContent ?? '';
		expect(curl).toContain('https://api.nonagentic.ai/coding/mcp');
		expect(curl).toContain('Authorization: Bearer <licence-token>');
		expect(curl).toContain('"method":"initialize"');
		expect(curl).toContain('2026-07-28');
		const config = screen.getByTestId('client-config').textContent ?? '';
		const parsed = JSON.parse(config) as { command: string; env: Record<string, string> };
		expect(parsed.command).toBe('coding-mcp');
		expect(parsed.env.CODING_URL).toBe('https://api.nonagentic.ai/coding');
		expect(parsed.env.CODING_TOKEN).toBe('<licence-token>');
		expect(parsed.env.CODING_TENANT).toBe('<tenant-id>');
		expect(parsed.env.CODING_MCP_JOURNAL).toBeTruthy();
		expect(document.body.textContent).toContain('never shown by this console');
		expect(screen.getAllByRole('button', { name: 'Copy' }).length).toBeGreaterThanOrEqual(2);
	});
});

describe('job status and chips', () => {
	it('maps the coding job lifecycle statuses to dot colours', () => {
		const succeeded = render(Status, { word: 'succeeded' });
		expect(succeeded.container.querySelector('.st-ok')).toBeTruthy();
		succeeded.unmount();
		const failed = render(Status, { word: 'failed' });
		expect(failed.container.querySelector('.st-err')).toBeTruthy();
		failed.unmount();
		const timedOut = render(Status, { word: 'timed_out' });
		expect(timedOut.container.querySelector('.st-err')).toBeTruthy();
		expect(timedOut.container.textContent).toContain('timed out');
		timedOut.unmount();
		const queued = render(Status, { word: 'queued' });
		expect(queued.container.querySelector('.st-muted')).toBeTruthy();
		queued.unmount();
		const running = render(Status, { word: 'running' });
		expect(running.container.querySelector('.st-warn')).toBeTruthy();
	});

	it('renders a chip with its variant', () => {
		const { container } = render(Chip, { text: 'lint', variant: 'tool' });
		const chip = container.querySelector('.chip.tool');
		expect(chip?.textContent).toBe('lint');
	});
});

describe('JsonView and Callout', () => {
	it('renders pretty-printed JSON with a Copy button', () => {
		render(JsonView, { value: { status: 'ok', count: 2, nested: true } });
		const pre = document.querySelector('pre.json');
		expect(pre?.textContent).toContain('"status": "ok"');
		expect(pre?.textContent).toContain('"count": 2');
		expect(pre?.textContent).toContain('true');
		expect(screen.getByRole('button', { name: 'Copy' })).toBeTruthy();
	});

	it('renders an error callout with its title and body', () => {
		render(Callout, {
			kind: 'err',
			title: 'Job error',
			children: createRawSnippet(() => ({ render: () => '<span>boom detail</span>' })),
		});
		expect(document.body.textContent).toContain('Job error');
		expect(document.body.textContent).toContain('boom detail');
	});
});

describe('overview, jobs and job detail pages', () => {
	it('overview shows health, capabilities counts and latest jobs', () => {
		render(OverviewPage, {
			data: {
				health: { ok: true, status: 'ok', message: null },
				capabilities: {
					service: 'coding',
					profiles: [{ name: 'rust' }],
					job_kinds: [{ name: 'lint', execution: 'pod' }],
				},
				capabilitiesMessage: null,
				jobs: [
					{
						id: 'job-0123456789',
						kind: 'lint',
						status: 'queued',
						timings: { queued_at: '2026-12-17T10:00:00Z' },
					},
				],
				jobsMessage: null,
			},
		});
		expect(document.body.textContent).toContain('ok');
		expect(document.body.textContent).toContain('lint');
		expect(document.querySelector('a[href="/jobs/job-0123456789"]')).toBeTruthy();
	});

	it('jobs page lists jobs with filters and an Older cursor link', () => {
		render(JobsPage, {
			data: {
				capabilities: { job_kinds: [{ name: 'lint' }], profiles: [{ name: 'rust' }] },
				capabilitiesMessage: null,
				jobs: [
					{
						id: 'job-abc',
						kind: 'lint',
						status: 'running',
						timings: { queued_at: '2026-12-17T10:00:00Z', duration_ms: 1500 },
					},
				],
				next: 'cursor-2',
				after: null,
				trail: [],
				filters: { kind: '', status: '' },
				listError: null,
			},
			form: null,
		});
		expect(document.body.textContent).toContain('lint');
		const older = screen.getByRole('link', { name: /Older/ });
		expect(older.getAttribute('href')).toContain('after=cursor-2');
		expect(older.getAttribute('href')).toContain('trail=');
	});

	it('jobs page keeps a user-selected job kind across option-list mutations', async () => {
		const { container } = render(JobsPage, {
			data: {
				capabilities: {
					job_kinds: [{ name: 'lint' }, { name: 'test' }, { name: 'build' }, { name: 'scan' }],
					profiles: [{ name: 'rust' }, { name: 'javascript' }],
				},
				capabilitiesMessage: null,
				jobs: [],
				next: null,
				after: null,
				trail: [],
				filters: { kind: '', status: '' },
				listError: null,
			},
			form: null,
		});
		const kind = container.querySelector('#job-kind') as HTMLSelectElement;
		const profile = container.querySelector('#job-profile') as HTMLSelectElement;
		kind.value = 'lint';
		kind.dispatchEvent(new Event('change', { bubbles: true }));
		profile.value = 'rust';
		profile.dispatchEvent(new Event('change', { bubbles: true }));
		await Promise.resolve();
		// A late option mutation makes Svelte 5's select mutation observer resync the
		// selection; with bind:value the chosen option must survive.
		kind.querySelector('option[value="lint"]')?.setAttribute('value', 'lint');
		profile.querySelector('option[value="rust"]')?.setAttribute('value', 'rust');
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(kind.value).toBe('lint');
		expect(profile.value).toBe('rust');
	});

	it('jobs page preselects kind and profile from a failed submit', () => {
		const { container } = render(JobsPage, {
			data: {
				capabilities: {
					job_kinds: [{ name: 'lint' }, { name: 'test' }],
					profiles: [{ name: 'rust' }],
				},
				capabilitiesMessage: null,
				jobs: [],
				next: null,
				after: null,
				trail: [],
				filters: { kind: 'lint', status: 'running' },
				listError: null,
			},
			form: { submitMessage: 'Kind not supported', values: { kind: 'lint', profile: 'rust' } },
		});
		expect((container.querySelector('#job-kind') as HTMLSelectElement).value).toBe('lint');
		expect((container.querySelector('#job-profile') as HTMLSelectElement).value).toBe('rust');
		expect((container.querySelector('#filter-kind') as HTMLSelectElement).value).toBe('lint');
		expect((container.querySelector('#filter-status') as HTMLSelectElement).value).toBe('running');
	});

	it('job detail shows timings, result JSON, error callout, events and disabled cancel', () => {
		render(JobDetailPage, {
			data: {
				job: {
					id: 'job-1',
					kind: 'test',
					status: 'succeeded',
					timings: {
						queued_at: '2026-12-17T10:00:00Z',
						started_at: '2026-12-17T10:00:01Z',
						finished_at: '2026-12-17T10:00:03Z',
						duration_ms: 2000,
					},
					result: { passed: 4, failed: 0 },
					error: { code: 'warn_code', message: 'partial result', retryable: false },
				},
				events: [
					{ seq: 1, kind: 'queued', at: '2026-12-17T10:00:00Z', payload: { source: 'upload' } },
					{ seq: 2, kind: 'finished', at: '2026-12-17T10:00:03Z', payload: { ok: true } },
				],
				next: 2,
				eventsError: null,
			},
			form: null,
		});
		expect(document.body.textContent).toContain('job-1');
		expect(document.body.textContent).toContain('succeeded');
		expect(document.body.textContent).toContain('"passed": 4');
		expect(document.body.textContent).toContain('partial result');
		expect(document.body.textContent).toContain('queued');
		expect(document.body.textContent).toContain('finished');
		const cancel = screen.getByRole('button', { name: 'Cancel job' }) as HTMLButtonElement;
		expect(cancel.disabled).toBe(true);
	});
});
