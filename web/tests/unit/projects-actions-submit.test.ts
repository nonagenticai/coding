import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../src/lib/api/errors';
import type { ActionEntry } from '../../src/lib/actions/catalog';
import {
	buildActionRequest,
	runAction,
	sendBuiltRequest,
	type BuiltRequest,
} from '../../src/lib/actions/run';

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

type Call = { url: string; init: RequestInit };

function installFetch(handler: (url: string, init: RequestInit, index: number) => Response) {
	const calls: Call[] = [];
	const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
		const url = String(input);
		calls.push({ url, init });
		return handler(url, init, calls.length - 1);
	});
	vi.stubGlobal('fetch', fn);
	return { calls, fn };
}

function entry(overrides: Partial<ActionEntry> = {}): ActionEntry {
	return {
		id: 'job.test',
		group: 'execution',
		title: 'Run tests',
		description: 'Run the test suite.',
		target: 'job',
		requires_repo: false,
		requires_source: false,
		destructive: false,
		endpoint: { method: 'POST', path: '/api/jobs' },
		fields: [],
		...overrides,
	};
}

const BUILT_JOB: BuiltRequest = {
	method: 'POST',
	path: '/api/jobs',
	body: {
		kind: 'test',
		input: { source: { kind: 'workspace', id: 'ws-1' }, profile: 'rust' },
		timeout_seconds: 900,
	},
};

const BUILT_DELETE: BuiltRequest = {
	method: 'POST',
	path: '/api/workspaces/delete',
	body: { id: 'ws-1' },
};

afterEach(() => vi.unstubAllGlobals());

describe('action request build and send', () => {
	it('posts action_id and fields to /api/actions/build and returns the typed request', async () => {
		const { calls } = installFetch(() => jsonResponse(200, BUILT_JOB));
		const built = await buildActionRequest('job.test', {
			source: { kind: 'workspace', id: 'ws-1' },
			profile: 'rust',
			timeout_seconds: 900,
		});
		expect(built).toEqual(BUILT_JOB);
		expect(calls).toHaveLength(1);
		expect(calls[0]?.url).toBe('/api/actions/build');
		expect(calls[0]?.init.method).toBe('POST');
		expect(calls[0]?.init.credentials).toBe('same-origin');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({
			action_id: 'job.test',
			fields: {
				source: { kind: 'workspace', id: 'ws-1' },
				profile: 'rust',
				timeout_seconds: 900,
			},
		});
	});

	it('submits a POST built request against its returned path with its returned body', async () => {
		const { calls } = installFetch(() => jsonResponse(202, { id: 'job-1', status: 'queued' }));
		const result = await sendBuiltRequest(BUILT_JOB);
		expect(result).toEqual({ id: 'job-1', status: 'queued' });
		expect(calls[0]?.url).toBe('/api/jobs');
		expect(calls[0]?.init.method).toBe('POST');
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual(BUILT_JOB.body);
	});

	it('supports GET built requests without a body', async () => {
		const { calls } = installFetch(() => jsonResponse(200, { workspaces: [] }));
		await sendBuiltRequest({ method: 'GET', path: '/api/workspaces/list', body: undefined });
		expect(calls[0]?.url).toBe('/api/workspaces/list');
		expect(calls[0]?.init.method).toBe('GET');
		expect(calls[0]?.init.body).toBeUndefined();
	});

	it('rejects an unexpected builder response shape', async () => {
		installFetch(() => jsonResponse(200, { nope: true }));
		await expect(buildActionRequest('job.test', {})).rejects.toThrow('unexpected response');
	});

	it('surfaces server validation messages from /api/actions/build', async () => {
		const { calls } = installFetch(() =>
			jsonResponse(400, {
				error: {
					code: 'invalid_action_fields',
					message: 'repo: is required',
					retryable: false,
				},
			}),
		);
		await expect(buildActionRequest('github.pr_comment', {})).rejects.toMatchObject({
			status: 400,
			code: 'invalid_action_fields',
			message: 'repo: is required',
		});
		expect(calls).toHaveLength(1);
	});

	it('raises ApiError for a failed submit after a successful build', async () => {
		installFetch((url) => {
			if (url === '/api/actions/build') return jsonResponse(200, BUILT_JOB);
			return jsonResponse(404, {
				error: { code: 'source_not_found', message: 'source ws-1 not found', retryable: false },
			});
		});
		const outcome = await runAction(entry(), { source: { kind: 'workspace', id: 'ws-1' } }).catch(
			(err: unknown) => err,
		);
		expect(outcome).toBeInstanceOf(ApiError);
		expect(outcome).toMatchObject({ status: 404, code: 'source_not_found' });
	});
});

describe('action submission sequencing and destructive confirmation gating', () => {
	it('builds then sends a non-destructive action and returns the response', async () => {
		const { calls } = installFetch((url) => {
			if (url === '/api/actions/build') return jsonResponse(200, BUILT_JOB);
			if (url === '/api/jobs') return jsonResponse(202, { id: 'job-7', status: 'queued' });
			throw new Error(`unexpected url ${url}`);
		});
		const outcome = await runAction(entry(), {
			source: { kind: 'workspace', id: 'ws-1' },
			profile: 'rust',
		});
		expect(calls.map((call) => call.url)).toEqual(['/api/actions/build', '/api/jobs']);
		expect(calls.map((call) => call.init.method)).toEqual(['POST', 'POST']);
		expect(JSON.parse(String(calls[0]?.init.body))).toEqual({
			action_id: 'job.test',
			fields: { source: { kind: 'workspace', id: 'ws-1' }, profile: 'rust' },
		});
		expect(JSON.parse(String(calls[1]?.init.body))).toEqual(BUILT_JOB.body);
		expect(calls.every((call) => call.init.credentials === 'same-origin')).toBe(true);
		expect(outcome.status).toBe('done');
		if (outcome.status === 'done') {
			expect(outcome.built).toEqual(BUILT_JOB);
			expect(outcome.result).toEqual({ id: 'job-7', status: 'queued' });
		}
	});

	it('stops after building a destructive action when no confirmation gate is supplied', async () => {
		const { calls } = installFetch(() => jsonResponse(200, BUILT_DELETE));
		const destructive = entry({
			id: 'workspace.delete',
			target: 'workspace',
			destructive: true,
			endpoint: { method: 'POST', path: '/api/workspaces/delete' },
		});
		const outcome = await runAction(destructive, { id: 'ws-1' });
		expect(calls.map((call) => call.url)).toEqual(['/api/actions/build']);
		expect(outcome.status).toBe('needs_confirmation');
		if (outcome.status === 'needs_confirmation') {
			expect(outcome.built).toEqual(BUILT_DELETE);
		}
	});

	it('does not send when the destructive confirmation declines', async () => {
		const { calls } = installFetch(() => jsonResponse(200, BUILT_DELETE));
		const destructive = entry({
			id: 'workspace.delete',
			target: 'workspace',
			destructive: true,
			endpoint: { method: 'POST', path: '/api/workspaces/delete' },
		});
		const gate = vi.fn(() => false);
		const outcome = await runAction(destructive, { id: 'ws-1' }, gate);
		expect(gate).toHaveBeenCalledTimes(1);
		expect(gate).toHaveBeenCalledWith(BUILT_DELETE, destructive);
		expect(calls.map((call) => call.url)).toEqual(['/api/actions/build']);
		expect(outcome.status).toBe('cancelled');
	});

	it('sends only after the destructive confirmation allows it', async () => {
		const { calls } = installFetch((url) => {
			if (url === '/api/actions/build') return jsonResponse(200, BUILT_DELETE);
			if (url === '/api/workspaces/delete') return jsonResponse(200, { deleted: true });
			throw new Error(`unexpected url ${url}`);
		});
		const destructive = entry({
			id: 'workspace.delete',
			target: 'workspace',
			destructive: true,
			endpoint: { method: 'POST', path: '/api/workspaces/delete' },
		});
		const gate = vi.fn(async () => true);
		const outcome = await runAction(destructive, { id: 'ws-1' }, gate);
		expect(gate).toHaveBeenCalledTimes(1);
		expect(calls.map((call) => call.url)).toEqual(['/api/actions/build', '/api/workspaces/delete']);
		expect(JSON.parse(String(calls[1]?.init.body))).toEqual({ id: 'ws-1' });
		expect(outcome.status).toBe('done');
		if (outcome.status === 'done') {
			expect(outcome.result).toEqual({ deleted: true });
		}
	});
});
