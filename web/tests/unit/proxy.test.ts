// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	MAX_BODY_BYTES,
	isForbiddenOrigin,
	pageUpstream,
	proxy,
	type ProxyEvent,
} from '../../src/lib/server/proxy';
import {
	sealIdToken,
	sealSession,
	splitSessionCookie,
	type CookieJar,
	type SessionInput,
} from '../../src/lib/server/session';
import { ID_COOKIE, sessionChunkCookieName } from '../../src/lib/session';
import { errorEnvelope } from '../../src/lib/helpers';

const UPSTREAM = (process.env.CODING_UPSTREAM || 'https://api.nonagentic.ai/coding').replace(/\/+$/, '');
const ORIGIN_HEADERS = { origin: 'https://web.test', 'sec-fetch-site': 'same-origin' } as const;
const TOKEN_URL = 'https://auth.nonagentic.ai/realms/portal/protocol/openid-connect/token';

function sessionInput(overrides: Partial<SessionInput> = {}): SessionInput {
	const now = Date.now();
	return {
		access_token: 'tok-1',
		refresh_token: 'rt-1',
		exp: now + 300_000,
		refresh_exp: now + 1800_000,
		user: { sub: 'user-1' },
		...overrides,
	};
}

function seal(overrides: Partial<SessionInput> = {}): string {
	return sealSession(sessionInput(overrides));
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
	const jar: CookieJar = {
		get: (name: string) => store.get(name),
		set,
		delete: del,
		getAll,
	} as unknown as CookieJar;
	return { jar, store, set, delete: del };
}

/** Seed a cookie jar with the ordered chunk cookies for a sealed session envelope. */
function seedSession(sealed: string): Record<string, string> {
	return Object.fromEntries(splitSessionCookie(sealed).map((c) => [c.name, c.value]));
}

function makeEvent(
	opts: {
		method?: string;
		rest?: string;
		search?: string;
		headers?: Record<string, string>;
		body?: BodyInit | null;
		cookie?: string | null;
		idCookie?: string | null;
	} = {},
): { event: ProxyEvent; jar: ReturnType<typeof makeJar> } {
	const method = opts.method ?? 'GET';
	const search = opts.search ?? '';
	const url = new URL(`https://web.test/api/${opts.rest ?? 'jobs/list'}${search}`);
	const init: RequestInit = { method, headers: opts.headers ?? {} };
	if (opts.body !== undefined && method !== 'GET' && method !== 'HEAD') init.body = opts.body;
	const request = new Request(url, init);
	const initial: Record<string, string> = {};
	const cookie = opts.cookie === undefined ? seal() : opts.cookie;
	if (cookie !== null && cookie !== undefined) Object.assign(initial, seedSession(cookie));
	if (opts.idCookie) initial[ID_COOKIE] = opts.idCookie;
	const jar = makeJar(initial);
	const event = {
		request,
		cookies: jar.jar,
		params: { rest: opts.rest ?? 'jobs/list' },
		url,
	} as unknown as ProxyEvent;
	return { event, jar };
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json', ...headers },
	});
}

function tokenOk(overrides: Record<string, unknown> = {}): Response {
	return jsonResponse(200, {
		access_token: 'new-access',
		refresh_token: 'new-refresh',
		expires_in: 300,
		refresh_expires_in: 1800,
		...overrides,
	});
}

function routingFetch(handlers: {
	token?: () => Response | Promise<Response>;
	upstream?: (call: number, url: string, init: RequestInit) => Response | Promise<Response>;
}) {
	let upstreamCalls = 0;
	let tokenCalls = 0;
	const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = String(input);
		if (url === TOKEN_URL) {
			tokenCalls += 1;
			return (handlers.token ?? (() => tokenOk()))();
		}
		upstreamCalls += 1;
		return (handlers.upstream ?? (() => jsonResponse(200, { ok: true })))(upstreamCalls, url, init ?? {});
	});
	return {
		fetch: fn as unknown as typeof fetch,
		spy: fn,
		get upstreamCalls() {
			return upstreamCalls;
		},
		get tokenCalls() {
			return tokenCalls;
		},
	};
}

let savedOrigin: string | undefined;

beforeEach(() => {
	savedOrigin = process.env.ORIGIN;
	delete process.env.ORIGIN;
});

afterEach(() => {
	if (savedOrigin === undefined) delete process.env.ORIGIN;
	else process.env.ORIGIN = savedOrigin;
	vi.restoreAllMocks();
});

describe('proxy auth and refresh handling', () => {
	it('answers 401 and never calls upstream when there is no session cookie', async () => {
		const fetchMock = vi.fn();
		const { event } = makeEvent({ cookie: null });
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(401);
		expect(await res.json()).toEqual(errorEnvelope('unauthorized', 'Sign in to continue'));
		expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('answers 401 for a malformed, v1 or expired-refresh cookie without calling upstream', async () => {
		const fetchMock = vi.fn();
		const bad = await proxy(makeEvent({ cookie: 'garbage' }).event, fetchMock as unknown as typeof fetch);
		expect(bad.status).toBe(401);
		const v1 = await proxy(
			makeEvent({ cookie: 'v1.aaaa.bbbb.cccc' }).event,
			fetchMock as unknown as typeof fetch,
		);
		expect(v1.status).toBe(401);
		const now = Date.now();
		const dead = seal({ exp: now - 1000, refresh_exp: now - 1 });
		const old = await proxy(makeEvent({ cookie: dead }).event, fetchMock as unknown as typeof fetch);
		expect(old.status).toBe(401);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('injects Bearer access_token and strips browser credentials and tenant headers', async () => {
		const routing = routingFetch({});
		const { event } = makeEvent({
			method: 'GET',
			rest: 'jobs/list',
			search: '?kind=lint',
			headers: {
				accept: 'application/json',
				'idempotency-key': 'idem-1',
				authorization: 'Bearer browser-token',
				cookie: 'coding_session=evil',
				'x-tenant-id': 'tenant-evil',
				'x-forwarded-for': '1.2.3.4',
				'x-forwarded-host': 'evil.example',
				host: 'evil.example',
				origin: 'https://evil.example',
				'x-source-token': 'source-secret',
				'x-files-token': 'files-secret',
			},
		});
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(200);
		expect(routing.upstreamCalls).toBe(1);
		const [url, init] = routing.spy.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toBe(`${UPSTREAM}/api/jobs/list?kind=lint`);
		expect(init.method).toBe('GET');
		const headers = init.headers as Headers;
		expect(headers.get('authorization')).toBe('Bearer tok-1');
		expect(headers.get('accept-encoding')).toBe('identity');
		expect(headers.get('accept')).toBe('application/json');
		expect(headers.get('idempotency-key')).toBe('idem-1');
		for (const forbidden of [
			'cookie',
			'x-tenant-id',
			'x-forwarded-for',
			'x-forwarded-host',
			'host',
			'origin',
			'x-source-token',
			'x-files-token',
		]) {
			expect(headers.get(forbidden), forbidden).toBeNull();
		}
	});

	it('keeps the browser origin check off GET but lets a same-origin GET through', async () => {
		const routing = routingFetch({});
		const check = makeEvent({ method: 'GET', headers: { origin: 'https://evil.example' } }).event;
		expect(isForbiddenOrigin(check.request, check.url)).toBe(false);
		const res = await proxy(check, routing.fetch);
		expect(res.status).toBe(200);
	});

	it('refreshes a near-expiry token before calling upstream and sets the new cookie', async () => {
		const routing = routingFetch({});
		const near = seal({ exp: Date.now() + 30_000 });
		const { event, jar } = makeEvent({ cookie: near });
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(200);
		expect(routing.tokenCalls).toBe(1);
		expect(routing.upstreamCalls).toBe(1);
		const [, init] = routing.spy.mock.calls[1] as unknown as [string, RequestInit];
		expect((init.headers as Headers).get('authorization')).toBe('Bearer new-access');
		expect(jar.set).toHaveBeenCalledTimes(1);
		const [name, value, options] = jar.set.mock.calls[0] as unknown as [
			string,
			string,
			Record<string, unknown>,
		];
		expect(name).toBe(sessionChunkCookieName(0));
		expect(value).toMatch(/^0\.1\.v2\./);
		expect(options).toMatchObject({ httpOnly: true, sameSite: 'lax', path: '/' });
	});

	it('clears the cookie and returns 401 when a near-expiry refresh is invalid_grant', async () => {
		const routing = routingFetch({
			token: () => jsonResponse(400, { error: 'invalid_grant' }),
		});
		const near = seal({ exp: Date.now() + 30_000 });
		const { event, jar } = makeEvent({ cookie: near, idCookie: sealIdToken('id-1') });
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(401);
		expect(await res.json()).toEqual(errorEnvelope('unauthorized', 'Sign in to continue'));
		expect(routing.upstreamCalls).toBe(0);
		expect(jar.delete).toHaveBeenCalledWith(
			sessionChunkCookieName(0),
			expect.objectContaining({ path: '/' }),
		);
		expect(jar.delete).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('continues with a still-valid access token when refresh is temporarily unavailable', async () => {
		const routing = routingFetch({
			token: () => jsonResponse(503, { error: 'temporarily_unavailable' }),
		});
		const near = seal({ exp: Date.now() + 30_000 });
		const { event, jar } = makeEvent({ cookie: near });
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(200);
		expect(routing.tokenCalls).toBe(1);
		expect(routing.upstreamCalls).toBe(1);
		const [, init] = routing.spy.mock.calls[1] as unknown as [string, RequestInit];
		expect((init.headers as Headers).get('authorization')).toBe('Bearer tok-1');
		expect(jar.delete).not.toHaveBeenCalled();
	});

	it('returns 503 and keeps the cookie when refresh is unavailable and the token is expired', async () => {
		const routing = routingFetch({
			token: () => jsonResponse(503, { error: 'temporarily_unavailable' }),
		});
		const now = Date.now();
		const expired = seal({ exp: now - 1000, refresh_exp: now + 1800_000 });
		const { event, jar } = makeEvent({ cookie: expired });
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(503);
		expect(await res.json()).toEqual(
			errorEnvelope('auth_unavailable', 'Sign-in service temporarily unavailable', true),
		);
		expect(routing.upstreamCalls).toBe(0);
		expect(jar.delete).not.toHaveBeenCalled();
	});

	it('retries once with a refreshed bearer and the same body bytes after an upstream 401', async () => {
		const routing = routingFetch({
			upstream: (call) =>
				call === 1
					? jsonResponse(401, errorEnvelope('unauthorized', 'token expired'))
					: jsonResponse(202, { id: 'job-1' }),
		});
		const { event, jar } = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/json; charset=utf-8' },
			body: JSON.stringify({ kind: 'lint' }),
		});
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(202);
		expect(await res.json()).toEqual({ id: 'job-1' });
		expect(routing.upstreamCalls).toBe(2);
		expect(routing.tokenCalls).toBe(1);
		const upstreamCalls = routing.spy.mock.calls.filter(
			([input]) => String(input) !== TOKEN_URL,
		) as unknown as [string, RequestInit][];
		const firstCall = upstreamCalls[0]!;
		const retryCall = upstreamCalls[1]!;
		expect((firstCall[1].headers as Headers).get('authorization')).toBe('Bearer tok-1');
		expect((retryCall[1].headers as Headers).get('authorization')).toBe('Bearer new-access');
		const firstBody = new TextDecoder().decode(firstCall[1].body as Uint8Array);
		const retryBody = new TextDecoder().decode(retryCall[1].body as Uint8Array);
		expect(firstBody).toBe('{"kind":"lint"}');
		expect(retryBody).toBe(firstBody);
		expect(jar.set).toHaveBeenCalledTimes(1);
		expect(jar.delete).not.toHaveBeenCalled();
	});

	it('clears the cookie and returns 401 when the 401 refresh fails with invalid_grant', async () => {
		const routing = routingFetch({
			upstream: () => jsonResponse(401, errorEnvelope('unauthorized', 'token expired')),
			token: () => jsonResponse(400, { error: 'invalid_grant' }),
		});
		const { event, jar } = makeEvent({ idCookie: sealIdToken('id-1') });
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(401);
		expect(await res.json()).toEqual(errorEnvelope('unauthorized', 'Sign in to continue'));
		expect(routing.upstreamCalls).toBe(1);
		expect(routing.tokenCalls).toBe(1);
		expect(jar.delete).toHaveBeenCalledWith(
			sessionChunkCookieName(0),
			expect.objectContaining({ path: '/' }),
		);
		expect(jar.delete).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('clears the cookie when the retry is also 401', async () => {
		const routing = routingFetch({
			upstream: () => jsonResponse(401, errorEnvelope('unauthorized', 'still rejected')),
		});
		const { event, jar } = makeEvent();
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(401);
		expect(await res.json()).toEqual(errorEnvelope('unauthorized', 'Sign in to continue'));
		expect(routing.upstreamCalls).toBe(2);
		expect(routing.tokenCalls).toBe(1);
		expect(jar.delete).toHaveBeenCalledWith(
			sessionChunkCookieName(0),
			expect.objectContaining({ path: '/' }),
		);
	});

	it('returns 503 without clearing the cookie when a forced refresh is unavailable', async () => {
		const routing = routingFetch({
			upstream: () => jsonResponse(401, errorEnvelope('unauthorized', 'token expired')),
			token: () => jsonResponse(503, { error: 'temporarily_unavailable' }),
		});
		const { event, jar } = makeEvent();
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(503);
		expect(await res.json()).toEqual(
			errorEnvelope('auth_unavailable', 'Sign-in service temporarily unavailable', true),
		);
		expect(routing.upstreamCalls).toBe(1);
		expect(jar.delete).not.toHaveBeenCalled();
	});

	it('passes 402 license_required through without clearing or refreshing the session', async () => {
		const body = errorEnvelope('license_required', 'no active coding licence for tenant');
		const routing = routingFetch({ upstream: () => jsonResponse(402, body) });
		const { event, jar } = makeEvent();
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(402);
		expect(await res.json()).toEqual(body);
		expect(routing.upstreamCalls).toBe(1);
		expect(routing.tokenCalls).toBe(0);
		expect(jar.delete).not.toHaveBeenCalled();
		expect(jar.set).not.toHaveBeenCalled();
	});

	it('passes 403 realm_owner_mismatch through without clearing the session', async () => {
		const body = errorEnvelope('realm_owner_mismatch', 'tenant owner mismatch');
		const routing = routingFetch({ upstream: () => jsonResponse(403, body) });
		const { event, jar } = makeEvent();
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(403);
		expect(await res.json()).toEqual(body);
		expect(jar.delete).not.toHaveBeenCalled();
	});

	it('passes 503 licenses_unavailable through unchanged with the session intact', async () => {
		const log = vi.spyOn(console, 'error').mockImplementation(() => {});
		const body = errorEnvelope('licenses_unavailable', 'licence service down', true);
		const routing = routingFetch({ upstream: () => jsonResponse(503, body) });
		const { event, jar } = makeEvent();
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(503);
		expect(await res.json()).toEqual(body);
		expect(jar.delete).not.toHaveBeenCalled();
		expect(log).toHaveBeenCalledWith('GET', '/api/jobs/list', 503);
	});
});

describe('proxy request forwarding', () => {
	it('forwards a JSON body with method and content-type', async () => {
		const routing = routingFetch({ upstream: () => jsonResponse(202, { id: 'job-1' }) });
		const { event } = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/json; charset=utf-8' },
			body: JSON.stringify({ kind: 'lint' }),
		});
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(202);
		const [, init] = routing.spy.mock.calls[0] as unknown as [string, RequestInit];
		expect(init.method).toBe('POST');
		expect((init.headers as Headers).get('content-type')).toBe('application/json');
		expect(new TextDecoder().decode(init.body as Uint8Array)).toBe('{"kind":"lint"}');
	});

	it('accepts application/gzip uploads and forwards the raw bytes', async () => {
		const routing = routingFetch({
			upstream: () => jsonResponse(201, { id: 'src-1', sha256: 'abc', bytes: 3, files: 1 }),
		});
		const bytes = new Uint8Array([0x1f, 0x8b, 0x08]);
		const { event } = makeEvent({
			method: 'POST',
			rest: 'sources',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/gzip' },
			body: bytes,
		});
		const res = await proxy(event, routing.fetch);
		expect(res.status).toBe(201);
		const [, init] = routing.spy.mock.calls[0] as unknown as [string, RequestInit];
		expect((init.headers as Headers).get('content-type')).toBe('application/gzip');
		expect([...(init.body as Uint8Array)]).toEqual([0x1f, 0x8b, 0x08]);
	});

	it('rejects other request content types with 415 and never calls upstream', async () => {
		const fetchMock = vi.fn();
		const { event } = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'text/plain' },
			body: 'hello',
		});
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(415);
		expect(await res.json()).toEqual(errorEnvelope('unsupported_media_type', 'Unsupported content type'));
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('rejects bodies over the cap with 413 by streaming byte count', async () => {
		const fetchMock = vi.fn();
		const chunk = new Uint8Array(1024 * 1024);
		let remaining = MAX_BODY_BYTES + 1;
		const stream = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (remaining <= 0) {
					controller.close();
					return;
				}
				if (remaining >= chunk.byteLength) {
					controller.enqueue(chunk);
					remaining -= chunk.byteLength;
				} else {
					controller.enqueue(new Uint8Array(remaining));
					remaining = 0;
				}
			},
		});
		const { event } = makeEvent({
			method: 'POST',
			rest: 'sources',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/gzip' },
		});
		const req = new Request(event.url, {
			method: 'POST',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/gzip' },
			body: stream,
			duplex: 'half',
		} as RequestInit & { duplex: 'half' });
		const streamEvent: ProxyEvent = { ...event, request: req };
		const res = await proxy(streamEvent, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(413);
		expect(await res.json()).toEqual(errorEnvelope('payload_too_large', 'Request body is too large'));
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('rejects a declared content-length above the cap before reading the body', async () => {
		const fetchMock = vi.fn();
		const { event } = makeEvent({
			method: 'POST',
			rest: 'sources',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/gzip' },
			body: 'x',
		});
		event.request.headers.set('content-length', String(MAX_BODY_BYTES + 1));
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(413);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('rejects traversal and invalid rest segments without calling upstream', async () => {
		const fetchMock = vi.fn();
		for (const rest of ['../admin', 'jobs/%2e%2e/admin', 'jobs\\x', '/jobs', '']) {
			const { event } = makeEvent({ rest });
			const res = await proxy(event, fetchMock as unknown as typeof fetch);
			expect(res.status, rest).toBe(400);
			expect((await res.json()) as ReturnType<typeof errorEnvelope>).toMatchObject({
				error: { code: 'bad_request' },
			});
		}
		expect(fetchMock).not.toHaveBeenCalled();
	});
});

describe('proxy origin protection', () => {
	it('refuses cross-origin POSTs without calling upstream', async () => {
		const fetchMock = vi.fn();
		const cases: Record<string, string>[] = [
			{ origin: 'https://evil.example', 'sec-fetch-site': 'same-origin' },
			{ origin: 'https://web.test', 'sec-fetch-site': 'cross-site' },
			{ origin: 'not a url' },
			{},
			{ referer: 'https://evil.example/page' },
		];
		for (const headers of cases) {
			const { event } = makeEvent({
				method: 'POST',
				rest: 'jobs',
				headers: { ...headers, 'content-type': 'application/json' },
				body: '{}',
			});
			const res = await proxy(event, fetchMock as unknown as typeof fetch);
			expect(res.status, JSON.stringify(headers)).toBe(403);
			expect(await res.json()).toEqual(errorEnvelope('forbidden', 'Cross-origin request refused'));
		}
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('allows same-origin POSTs proven by Origin, Referer or Sec-Fetch-Site', async () => {
		const routing = routingFetch({ upstream: () => jsonResponse(202, { id: 'job-1' }) });
		const cases: Record<string, string>[] = [
			{ origin: 'https://web.test' },
			{ referer: 'https://web.test/jobs' },
			{ 'sec-fetch-site': 'same-origin' },
		];
		for (const headers of cases) {
			const { event } = makeEvent({
				method: 'POST',
				rest: 'jobs',
				headers: { ...headers, 'content-type': 'application/json' },
				body: '{}',
			});
			const res = await proxy(event, routing.fetch);
			expect(res.status, JSON.stringify(headers)).toBe(202);
		}
		expect(routing.upstreamCalls).toBe(cases.length);
	});

	it('uses ORIGIN when configured', async () => {
		process.env.ORIGIN = 'https://coding.example';
		const routing = routingFetch({ upstream: () => jsonResponse(202, { id: 'job-1' }) });
		const good = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { origin: 'https://coding.example', 'content-type': 'application/json' },
			body: '{}',
		});
		expect((await proxy(good.event, routing.fetch)).status).toBe(202);
		const bad = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { origin: 'https://web.test', 'content-type': 'application/json' },
			body: '{}',
		});
		expect((await proxy(bad.event, routing.fetch)).status).toBe(403);
	});
});

describe('proxy response handling', () => {
	it('preserves whitelisted headers (Location etc.) and drops upstream cookies and hop-by-hop headers', async () => {
		const routing = routingFetch({
			upstream: () =>
				new Response('{"ok":true}', {
					status: 200,
					headers: {
						'content-type': 'application/json',
						location: '/jobs/job-1',
						'retry-after': '3',
						'cache-control': 'no-store',
						'content-disposition': 'inline',
						etag: '"abc"',
						'set-cookie': 'upstream=1; Path=/',
						'x-internal': 'secret',
						'x-request-id': 'req-1',
						server: 'upstream',
					},
				}),
		});
		const res = await proxy(makeEvent({}).event, routing.fetch);
		expect(res.status).toBe(200);
		expect(res.headers.get('content-type')).toBe('application/json');
		expect(res.headers.get('location')).toBe('/jobs/job-1');
		expect(res.headers.get('retry-after')).toBe('3');
		expect(res.headers.get('cache-control')).toBe('no-store');
		expect(res.headers.get('content-disposition')).toBe('inline');
		expect(res.headers.get('etag')).toBe('"abc"');
		for (const dropped of [
			'set-cookie',
			'x-internal',
			'x-request-id',
			'server',
			'access-control-allow-origin',
		]) {
			expect(res.headers.get(dropped), dropped).toBeNull();
		}
		expect(await res.text()).toBe('{"ok":true}');
	});

	it('preserves absolute Location untouched and streams the body without CORS headers', async () => {
		const routing = routingFetch({
			upstream: () =>
				new Response('streamed-body', {
					status: 302,
					headers: { location: 'https://other.example/next', 'content-type': 'text/plain' },
				}),
		});
		const res = await proxy(makeEvent({}).event, routing.fetch);
		expect(res.status).toBe(302);
		expect(res.headers.get('location')).toBe('https://other.example/next');
		expect(res.headers.get('access-control-allow-origin')).toBeNull();
		expect(await res.text()).toBe('streamed-body');
	});

	it('returns a 502 envelope on network failure and a 504 envelope on timeout', async () => {
		const log = vi.spyOn(console, 'error').mockImplementation(() => {});
		const networkErr = Object.assign(new Error('connect failed'), { name: 'TypeError' });
		const routing502 = routingFetch({
			upstream: () => {
				throw networkErr;
			},
		});
		const res502 = await proxy(makeEvent({}).event, routing502.fetch);
		expect(res502.status).toBe(502);
		expect(await res502.json()).toEqual(
			errorEnvelope('upstream_unavailable', 'Coding service unavailable', true),
		);
		expect(log).toHaveBeenCalledWith('GET', '/api/jobs/list', 502);
		expect(JSON.stringify(log.mock.calls)).not.toContain('tok-1');

		const timeoutErr = Object.assign(new Error('timed out'), { name: 'TimeoutError' });
		const routing504 = routingFetch({
			upstream: () => {
				throw timeoutErr;
			},
		});
		const res504 = await proxy(makeEvent({}).event, routing504.fetch);
		expect(res504.status).toBe(504);
		expect(await res504.json()).toEqual(errorEnvelope('upstream_timeout', 'Coding service timed out', true));
		expect(log).toHaveBeenCalledWith('GET', '/api/jobs/list', 504);
	});
});

describe('pageUpstream', () => {
	it('retries once with a refreshed bearer after a 401 and returns the retry result', async () => {
		const routing = routingFetch({
			upstream: (call) =>
				call === 1
					? jsonResponse(401, errorEnvelope('unauthorized', 'token expired'))
					: jsonResponse(200, { jobs: [] }),
		});
		const jar = makeJar(seedSession(seal()));
		const result = await pageUpstream(
			jar.jar,
			new URL('https://web.test/jobs'),
			'/api/jobs/list',
			{ json: { limit: 1 } },
			routing.fetch,
		);
		expect(result).toEqual({ ok: true, status: 200, data: { jobs: [] } });
		expect(routing.upstreamCalls).toBe(2);
		expect(routing.tokenCalls).toBe(1);
		expect(jar.set).toHaveBeenCalledTimes(1);
		expect(jar.delete).not.toHaveBeenCalled();
	});

	it('passes 402/403 through without clearing the session', async () => {
		for (const [status, code] of [
			[402, 'license_required'],
			[403, 'realm_owner_mismatch'],
		] as const) {
			const body = errorEnvelope(code, 'denied');
			const routing = routingFetch({ upstream: () => jsonResponse(status, body) });
			const jar = makeJar(seedSession(seal()));
			const result = await pageUpstream(
				jar.jar,
				new URL('https://web.test/jobs'),
				'/api/jobs/list',
				{},
				routing.fetch,
			);
			expect(result).toEqual({ ok: false, status, data: body });
			expect(routing.tokenCalls).toBe(0);
			expect(jar.delete).not.toHaveBeenCalled();
		}
	});

	it('clears cookies and redirects to /login with next when the retry is still 401', async () => {
		const routing = routingFetch({
			upstream: () => jsonResponse(401, errorEnvelope('unauthorized', 'still rejected')),
		});
		const jar = makeJar({
			...seedSession(seal()),
			[ID_COOKIE]: sealIdToken('id-1'),
		});
		let caught: unknown;
		try {
			await pageUpstream(
				jar.jar,
				new URL('https://web.test/jobs?kind=lint'),
				'/api/jobs/list',
				{},
				routing.fetch,
			);
		} catch (err) {
			caught = err;
		}
		expect(caught).toMatchObject({ status: 303, location: '/login?next=%2Fjobs%3Fkind%3Dlint' });
		expect(routing.upstreamCalls).toBe(2);
		expect(routing.tokenCalls).toBe(1);
		expect(jar.delete).toHaveBeenCalledWith(
			sessionChunkCookieName(0),
			expect.objectContaining({ path: '/' }),
		);
		expect(jar.delete).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('redirects to /login when there is no session', async () => {
		const fetchMock = vi.fn();
		const jar = makeJar();
		let caught: unknown;
		try {
			await pageUpstream(
				jar.jar,
				new URL('https://web.test/'),
				'/api/jobs/list',
				{},
				fetchMock as unknown as typeof fetch,
			);
		} catch (err) {
			caught = err;
		}
		expect(caught).toMatchObject({ status: 303, location: '/login?next=%2F' });
		expect(fetchMock).not.toHaveBeenCalled();
	});
});
