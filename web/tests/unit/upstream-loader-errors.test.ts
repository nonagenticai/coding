// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$lib/server/session', () => ({
	requireSession: vi.fn(async () => ({ user: { sub: 'u1' }, access_token: 'tok' })),
}));

const pageUpstream = vi.fn();
vi.mock('$lib/server/proxy', () => ({
	pageUpstream: (...args: unknown[]) => pageUpstream(...args),
}));

import { load as jobLoad } from '../../src/routes/jobs/[id]/+page.server';
import { load as projectLayoutLoad } from '../../src/routes/projects/[id]/+layout.server';

interface UpstreamResult {
	ok: boolean;
	status: number;
	data: unknown;
}

function envelope(code: string, message: string, retryable = false) {
	return { error: { code, message, retryable } };
}

function thrownError(err: unknown): { status: number; message: string } {
	const rec = err as { status?: number; body?: { message?: string } };
	return { status: rec?.status ?? 0, message: rec?.body?.message ?? String(err) };
}

async function catchThrown(fn: () => unknown): Promise<{ status: number; message: string }> {
	try {
		await fn();
	} catch (err) {
		return thrownError(err);
	}
	throw new Error('expected the load function to throw');
}

function mockJobUpstream(
	job: UpstreamResult,
	events: UpstreamResult = { ok: true, status: 200, data: { events: [], next: 0 } },
) {
	pageUpstream.mockImplementation(async (_cookies: unknown, _url: URL, path: string) => {
		if (path.startsWith('/api/jobs/') && path.endsWith('/events?after=0')) return events;
		if (path.startsWith('/api/jobs/')) return job;
		if (path === '/api/capabilities') return { ok: true, status: 200, data: {} };
		throw new Error(`unexpected path ${path}`);
	});
}

function runJobLoad() {
	return jobLoad({
		params: { id: 'job-1' },
		cookies: {} as never,
		url: new URL('https://coding.nonagentic.ai/jobs/job-1'),
		depends: vi.fn(),
	} as never);
}

beforeEach(() => {
	pageUpstream.mockReset();
});

describe('job detail page load upstream errors', () => {
	it('preserves the upstream error envelope status, message and code instead of a generic 502', async () => {
		mockJobUpstream({
			ok: false,
			status: 503,
			data: envelope('unavailable', 'worker queue unreachable', true),
		});
		const error = await catchThrown(runJobLoad);
		expect(error.status).toBe(503);
		expect(error.message).toContain('worker queue unreachable');
		expect(error.message).toContain('unavailable');
		expect(error.message).not.toBe('Coding service unavailable');
	});

	it('sanitizes internal database errors rather than leaking their text', async () => {
		mockJobUpstream({
			ok: false,
			status: 500,
			data: envelope('internal', 'relation "jobs" does not exist', true),
		});
		const error = await catchThrown(runJobLoad);
		expect(error.status).toBe(500);
		expect(error.message).toContain('internal error');
		expect(error.message).not.toContain('relation');
		expect(error.message).not.toContain('jobs" does not exist');
	});

	it('keeps the generic 502 message when pageUpstream fails without an envelope', async () => {
		mockJobUpstream({ ok: false, status: 502, data: null });
		const error = await catchThrown(runJobLoad);
		expect(error.status).toBe(502);
		expect(error.message).toBe('Coding service unavailable');
	});

	it('keeps 404 as Job not found and returns job data on success', async () => {
		mockJobUpstream({ ok: false, status: 404, data: envelope('job_not_found', 'job missing') });
		const notFound = await catchThrown(runJobLoad);
		expect(notFound).toEqual({ status: 404, message: 'Job not found' });

		pageUpstream.mockReset();
		mockJobUpstream({ ok: true, status: 200, data: { id: 'job-1', kind: 'lint', status: 'queued' } });
		const data = (await runJobLoad()) as { job: { id: string } };
		expect(data.job.id).toBe('job-1');
	});
});

function mockProjectUpstream(project: UpstreamResult) {
	pageUpstream.mockImplementation(async (_cookies: unknown, _url: URL, path: string) => {
		if (path === '/api/projects/get') return project;
		if (path === '/api/capabilities') return { ok: true, status: 200, data: {} };
		throw new Error(`unexpected path ${path}`);
	});
}

function runProjectLayoutLoad() {
	return projectLayoutLoad({
		params: { id: 'p-1' },
		cookies: {} as never,
		url: new URL('https://coding.nonagentic.ai/projects/p-1'),
	} as never);
}

describe('project layout load upstream errors', () => {
	it('preserves the actionable upstream message and status', async () => {
		mockProjectUpstream({
			ok: false,
			status: 403,
			data: envelope('app_route_mismatch', 'route not allowed'),
		});
		const error = await catchThrown(runProjectLayoutLoad);
		expect(error.status).toBe(403);
		expect(error.message).toContain('not authorized for the coding app');
		expect(error.message).toContain('app_route_mismatch');
	});

	it('sanitizes internal errors and keeps 404 as Project not found', async () => {
		mockProjectUpstream({
			ok: false,
			status: 500,
			data: envelope('internal', 'password authentication failed', true),
		});
		const internal = await catchThrown(runProjectLayoutLoad);
		expect(internal.status).toBe(500);
		expect(internal.message).toContain('internal error');
		expect(internal.message).not.toContain('password');

		pageUpstream.mockReset();
		mockProjectUpstream({ ok: false, status: 404, data: envelope('not_found', 'project missing') });
		const notFound = await catchThrown(runProjectLayoutLoad);
		expect(notFound).toEqual({ status: 404, message: 'Project not found' });
	});
});
