// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$lib/server/session', () => ({
	requireSession: vi.fn(async () => ({ user: { sub: 'u1' } })),
}));

const pageUpstream = vi.fn();
vi.mock('$lib/server/proxy', () => ({
	pageUpstream: (...args: unknown[]) => pageUpstream(...args),
}));

import { load } from '../../src/routes/jobs/+page.server';

const CAPS = { job_kinds: [{ name: 'test' }, { name: 'contract' }] };
const JOB = {
	id: 'job-1',
	kind: 'contract',
	status: 'succeeded',
	context: {
		project_id: 'p-1',
		project_name: 'Console',
		repo: 'nonagenticai/coding',
		action_id: 'contract.scan',
		workspace_id: 'ws-1',
	},
	timings: { queued_at: '2026-12-18T00:00:00Z' },
};

function mockUpstream() {
	pageUpstream.mockImplementation(async (_cookies: unknown, _url: URL, path: string) => {
		if (path === '/api/capabilities') return { ok: true, status: 200, data: CAPS };
		if (path === '/api/jobs/list') return { ok: true, status: 200, data: { jobs: [JOB] } };
		if (path === '/api/projects/list') return { ok: true, status: 200, data: { projects: [] } };
		throw new Error(`unexpected path ${path}`);
	});
}

function listBody(): Record<string, unknown> {
	const call = pageUpstream.mock.calls.find((entry) => entry[2] === '/api/jobs/list');
	expect(call, 'jobs list request').toBeDefined();
	return (call?.[3] as { json?: Record<string, unknown> } | undefined)?.json ?? {};
}

beforeEach(() => {
	pageUpstream.mockReset();
	mockUpstream();
});

async function invokeLoad(url: string) {
	return (load as unknown as (event: unknown) => Promise<Record<string, unknown>>)({
		cookies: {},
		url: new URL(`https://coding.nonagentic.ai${url}`),
	});
}

describe('jobs history page loader filters', () => {
	it('forwards project_id and action_id query params to POST /api/jobs/list', async () => {
		const data = await invokeLoad('/jobs?kind=contract&status=failed&project_id=p-1&action_id=contract.scan');
		expect(listBody()).toEqual({
			limit: 50,
			kind: 'contract',
			status: 'failed',
			project_id: 'p-1',
			action_id: 'contract.scan',
		});
		expect(data.filters).toEqual({
			kind: 'contract',
			status: 'failed',
			project_id: 'p-1',
			action_id: 'contract.scan',
		});
		expect(data.jobs).toEqual([JOB]);
	});

	it('omits empty context filters and keeps the existing cursor/kind/status body', async () => {
		await invokeLoad('/jobs?kind=test&after=job-9&project_id=&action_id=%20');
		expect(listBody()).toEqual({ limit: 50, after: 'job-9', kind: 'test' });
		pageUpstream.mockClear();
		const plain = await invokeLoad('/jobs');
		expect(listBody()).toEqual({ limit: 50 });
		expect(plain.filters).toEqual({ kind: '', status: '', project_id: '', action_id: '' });
	});
});
