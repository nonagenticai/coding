// @vitest-environment node
import { afterEach, describe, expect, it, vi } from 'vitest';
import { GET as artifactGet } from '../../src/routes/jobs/[id]/artifact/+server';
import {
	sealIdToken,
	sealSession,
	splitSessionCookie,
	type CookieJar,
	type SessionInput,
} from '../../src/lib/server/session';
import { ID_COOKIE, sessionChunkCookieName } from '../../src/lib/session';

const TOKEN_URL = 'https://auth.nonagentic.ai/realms/portal/protocol/openid-connect/token';

function sessionInput(overrides: Partial<SessionInput> = {}): SessionInput {
	const now = Date.now();
	return {
		access_token: 'old-token',
		refresh_token: 'refresh-token',
		exp: now + 300_000,
		refresh_exp: now + 1_800_000,
		user: { sub: 'user-1' },
		...overrides,
	};
}

function makeJar(initial: Record<string, string> = {}) {
	const store = new Map(Object.entries(initial));
	const set = vi.fn((name: string, value: string) => {
		store.set(name, value);
	});
	const del = vi.fn((name: string) => {
		store.delete(name);
	});
	const getAll = vi.fn(() => [...store.entries()].map(([name, value]) => ({ name, value })));
	const jar = {
		get: (name: string) => store.get(name),
		set,
		delete: del,
		getAll,
	} as unknown as CookieJar;
	return { jar, store, set, delete: del };
}

function seedSession(sealed: string): Record<string, string> {
	return Object.fromEntries(splitSessionCookie(sealed).map((c) => [c.name, c.value]));
}

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

function eventFor(jar: CookieJar) {
	return {
		params: { id: 'job-1' },
		cookies: jar,
		url: new URL('https://coding.nonagentic.ai/jobs/job-1/artifact?kind=duplication_report'),
	} as never;
}

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe('artifact download route upstream 401 retry', () => {
	it('forces one token refresh and retries the artifact request after an upstream 401', async () => {
		const artifactTokens: string[] = [];
		let tokenCalls = 0;
		const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url === TOKEN_URL) {
				tokenCalls += 1;
				return jsonResponse(200, {
					access_token: 'new-token',
					refresh_token: 'new-refresh',
					expires_in: 300,
					refresh_expires_in: 1800,
				});
			}
			if (url.endsWith('/api/jobs/artifacts')) {
				const auth = new Headers(init?.headers).get('authorization') ?? '';
				artifactTokens.push(auth);
				if (auth === 'Bearer old-token') {
					return jsonResponse(401, {
						error: { code: 'unauthorized', message: 'token expired', retryable: false },
					});
				}
				return jsonResponse(200, { schema: 'coding.duplication/4', clusters: [] });
			}
			throw new Error(`unexpected fetch ${url}`);
		});
		vi.stubGlobal('fetch', fetchMock);
		const { jar, set, delete: del } = makeJar(seedSession(sealSession(sessionInput())));

		const response = await artifactGet(eventFor(jar));
		expect(response.status).toBe(200);
		expect(await response.text()).toBe(JSON.stringify({ schema: 'coding.duplication/4', clusters: [] }));
		expect(response.headers.get('content-disposition')).toBe(
			'attachment; filename="job-1-duplication_report.json"',
		);
		expect(response.headers.get('cache-control')).toBe('no-store');
		expect(artifactTokens).toEqual(['Bearer old-token', 'Bearer new-token']);
		expect(tokenCalls).toBe(1);
		expect(set).toHaveBeenCalledTimes(1);
		expect(del).not.toHaveBeenCalled();
	});

	it('clears the session and returns 401 when the retry is still unauthorized', async () => {
		let tokenCalls = 0;
		const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url === TOKEN_URL) {
				tokenCalls += 1;
				return jsonResponse(200, {
					access_token: 'new-token',
					refresh_token: 'new-refresh',
					expires_in: 300,
					refresh_expires_in: 1800,
				});
			}
			if (url.endsWith('/api/jobs/artifacts')) {
				return jsonResponse(401, {
					error: { code: 'unauthorized', message: 'still rejected', retryable: false },
				});
			}
			throw new Error(`unexpected fetch ${url}`);
		});
		vi.stubGlobal('fetch', fetchMock);
		const now = Date.now();
		const { jar, delete: del } = makeJar({
			...seedSession(sealSession(sessionInput())),
			[ID_COOKIE]: sealIdToken('id-1', now),
		});

		const response = await artifactGet(eventFor(jar));
		expect(response.status).toBe(401);
		expect(await response.json()).toEqual({
			error: { code: 'unauthorized', message: 'Sign in to continue', retryable: false },
		});
		expect(tokenCalls).toBe(1);
		expect(del).toHaveBeenCalledWith(sessionChunkCookieName(0), expect.objectContaining({ path: '/' }));
		expect(del).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
	});
});
