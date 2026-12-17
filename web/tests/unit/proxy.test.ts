// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MAX_BODY_BYTES, isForbiddenOrigin, proxy, type ProxyEvent } from '../../src/lib/server/proxy';
import { sealSession } from '../../src/lib/server/session';
import { SESSION_COOKIE } from '../../src/lib/session';
import { errorEnvelope } from '../../src/lib/helpers';

const UPSTREAM = (process.env.CODING_UPSTREAM || 'https://api.nonagentic.ai/coding').replace(/\/+$/, '');
const ORIGIN_HEADERS = { origin: 'https://web.test', 'sec-fetch-site': 'same-origin' } as const;

function makeEvent(opts: {
	method?: string;
	rest?: string;
	search?: string;
	headers?: Record<string, string>;
	body?: BodyInit | null;
	cookie?: string | null;
}): { event: ProxyEvent; cookiesDelete: ReturnType<typeof vi.fn> } {
	const method = opts.method ?? 'GET';
	const search = opts.search ?? '';
	const url = new URL(`https://web.test/api/${opts.rest ?? 'jobs/list'}${search}`);
	const init: RequestInit = { method, headers: opts.headers ?? {} };
	if (opts.body !== undefined && method !== 'GET' && method !== 'HEAD') init.body = opts.body;
	const request = new Request(url, init);
	const cookiesDelete = vi.fn();
	const event = {
		request,
		cookies: {
			get: (name: string) =>
				name === SESSION_COOKIE
					? opts.cookie === undefined
						? sealSession('tok-1')
						: (opts.cookie ?? undefined)
					: undefined,
			delete: cookiesDelete,
		},
		params: { rest: opts.rest ?? 'jobs/list' },
		url,
	} as unknown as ProxyEvent;
	return { event, cookiesDelete };
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json', ...headers },
	});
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

describe('proxy auth and session handling', () => {
	it('answers 401 and never calls upstream when there is no session cookie', async () => {
		const fetchMock = vi.fn();
		const { event } = makeEvent({ cookie: null });
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(401);
		expect(await res.json()).toEqual(errorEnvelope('unauthorized', 'Sign in to continue'));
		expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('answers 401 for a malformed or expired cookie without calling upstream', async () => {
		const fetchMock = vi.fn();
		const bad = await proxy(makeEvent({ cookie: 'garbage' }).event, fetchMock as unknown as typeof fetch);
		expect(bad.status).toBe(401);
		const expired = sealSession('old-token', Date.now() - 13 * 3600 * 1000);
		const old = await proxy(makeEvent({ cookie: expired }).event, fetchMock as unknown as typeof fetch);
		expect(old.status).toBe(401);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('injects the session bearer and strips browser credentials and tenant headers', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(200, { jobs: [] }));
		const { event } = makeEvent({
			method: 'GET',
			rest: 'jobs/list',
			search: '?kind=lint',
			cookie: sealSession('session-token'),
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
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(200);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toBe(`${UPSTREAM}/api/jobs/list?kind=lint`);
		expect(init.method).toBe('GET');
		const headers = init.headers as Headers;
		expect(headers.get('authorization')).toBe('Bearer session-token');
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
		const fetchMock = vi.fn(async () => jsonResponse(200, { ok: true }));
		const check = makeEvent({ method: 'GET', headers: { origin: 'https://evil.example' } }).event;
		expect(isForbiddenOrigin(check.request, check.url)).toBe(false);
		const res = await proxy(check, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(200);
	});

	it('clears the session cookie when upstream answers 401 and returns its status/body', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(401, errorEnvelope('unauthorized', 'token expired')));
		const { event, cookiesDelete } = makeEvent({ cookie: sealSession('stale-token') });
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(401);
		expect(await res.json()).toEqual(errorEnvelope('unauthorized', 'token expired'));
		expect(cookiesDelete).toHaveBeenCalledWith(SESSION_COOKIE, expect.objectContaining({ path: '/' }));
	});
});

describe('proxy request forwarding', () => {
	it('forwards a JSON body with method and content-type', async () => {
		const fetchMock = vi.fn(async () => jsonResponse(202, { id: 'job-1' }));
		const { event } = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/json; charset=utf-8' },
			body: JSON.stringify({ kind: 'lint' }),
		});
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(202);
		const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
		expect(init.method).toBe('POST');
		expect((init.headers as Headers).get('content-type')).toBe('application/json');
		expect(new TextDecoder().decode(init.body as Uint8Array)).toBe('{"kind":"lint"}');
	});

	it('accepts application/gzip uploads and forwards the raw bytes', async () => {
		const fetchMock = vi.fn(async () =>
			jsonResponse(201, { id: 'src-1', sha256: 'abc', bytes: 3, files: 1 }),
		);
		const bytes = new Uint8Array([0x1f, 0x8b, 0x08]);
		const { event } = makeEvent({
			method: 'POST',
			rest: 'sources',
			headers: { ...ORIGIN_HEADERS, 'content-type': 'application/gzip' },
			body: bytes,
		});
		const res = await proxy(event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(201);
		const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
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

	it('rejects bodies over 34 MiB with 413 by streaming byte count', async () => {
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
		const fetchMock = vi.fn(async () => jsonResponse(202, { id: 'job-1' }));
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
			const res = await proxy(event, fetchMock as unknown as typeof fetch);
			expect(res.status, JSON.stringify(headers)).toBe(202);
		}
		expect(fetchMock).toHaveBeenCalledTimes(cases.length);
	});

	it('uses ORIGIN when configured', async () => {
		process.env.ORIGIN = 'https://coding.example';
		const fetchMock = vi.fn(async () => jsonResponse(202, { id: 'job-1' }));
		const good = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { origin: 'https://coding.example', 'content-type': 'application/json' },
			body: '{}',
		});
		expect((await proxy(good.event, fetchMock as unknown as typeof fetch)).status).toBe(202);
		const bad = makeEvent({
			method: 'POST',
			rest: 'jobs',
			headers: { origin: 'https://web.test', 'content-type': 'application/json' },
			body: '{}',
		});
		expect((await proxy(bad.event, fetchMock as unknown as typeof fetch)).status).toBe(403);
	});
});

describe('proxy response handling', () => {
	it('preserves whitelisted headers (Location etc.) and drops upstream cookies and hop-by-hop headers', async () => {
		const fetchMock = vi.fn(
			async () =>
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
		);
		const res = await proxy(makeEvent({}).event, fetchMock as unknown as typeof fetch);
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
		const fetchMock = vi.fn(
			async () =>
				new Response('streamed-body', {
					status: 302,
					headers: { location: 'https://other.example/next', 'content-type': 'text/plain' },
				}),
		);
		const res = await proxy(makeEvent({}).event, fetchMock as unknown as typeof fetch);
		expect(res.status).toBe(302);
		expect(res.headers.get('location')).toBe('https://other.example/next');
		expect(res.headers.get('access-control-allow-origin')).toBeNull();
		expect(await res.text()).toBe('streamed-body');
	});

	it('returns a 502 envelope on network failure and a 504 envelope on timeout', async () => {
		const log = vi.spyOn(console, 'error').mockImplementation(() => {});
		const networkErr = Object.assign(new Error('connect failed'), { name: 'TypeError' });
		const fetch502 = vi.fn(async () => {
			throw networkErr;
		});
		const res502 = await proxy(makeEvent({}).event, fetch502 as unknown as typeof fetch);
		expect(res502.status).toBe(502);
		expect(await res502.json()).toEqual(
			errorEnvelope('upstream_unavailable', 'Coding service unavailable', true),
		);
		expect(log).toHaveBeenCalledWith('GET', '/api/jobs/list', 502);
		expect(JSON.stringify(log.mock.calls)).not.toContain('tok-1');

		const timeoutErr = Object.assign(new Error('timed out'), { name: 'TimeoutError' });
		const fetch504 = vi.fn(async () => {
			throw timeoutErr;
		});
		const res504 = await proxy(makeEvent({}).event, fetch504 as unknown as typeof fetch);
		expect(res504.status).toBe(504);
		expect(await res504.json()).toEqual(errorEnvelope('upstream_timeout', 'Coding service timed out', true));
		expect(log).toHaveBeenCalledWith('GET', '/api/jobs/list', 504);
	});
});
