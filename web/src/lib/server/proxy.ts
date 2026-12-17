import { redirect, type Cookies } from '@sveltejs/kit';
import { CODING_UPSTREAM } from '$app/env/private';
import { SESSION_COOKIE } from '$lib/session';
import { errorResponse, resolveUpstreamUrl } from '$lib/helpers';
import { expectedOrigin } from './origin';
import { clearSessionCookie, openSession } from './session';

export const MAX_BODY_BYTES = 34 * 1024 * 1024;
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ALLOWED_BODY_TYPES = new Set(['application/json', 'application/gzip']);
const FORWARD_HEADERS = ['accept', 'idempotency-key'] as const;
const RESPONSE_HEADERS = [
	'content-type',
	'location',
	'retry-after',
	'cache-control',
	'content-disposition',
	'etag',
] as const;
const UPSTREAM_TIMEOUT_MS = 30_000;
const UPLOAD_TIMEOUT_MS = 180_000;

export interface ProxyEvent {
	request: Request;
	cookies: Pick<Cookies, 'get' | 'delete'>;
	params: { rest?: string };
	url: URL;
}

export type FetchLike = typeof fetch;

/**
 * A browser write must be same-origin. GET/HEAD are allowed (they are read-only and the
 * response is never shared across origins — no CORS headers are emitted).
 */
export function isForbiddenOrigin(request: Request, url: URL): boolean {
	const method = request.method.toUpperCase();
	if (method === 'GET' || method === 'HEAD') return false;

	const secFetchSite = request.headers.get('sec-fetch-site');
	const origin = request.headers.get('origin');
	const referer = request.headers.get('referer');
	const expected = expectedOrigin(url.origin);

	if (secFetchSite === 'cross-site') return true;

	if (origin) {
		let originValue: string;
		try {
			originValue = new URL(origin).origin;
		} catch {
			return true;
		}
		if (!expected || originValue !== expected) return true;
	} else if (referer) {
		let refererOrigin: string;
		try {
			refererOrigin = new URL(referer).origin;
		} catch {
			return true;
		}
		if (!expected || refererOrigin !== expected) return true;
	}

	if (
		(method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') &&
		!origin &&
		!referer &&
		secFetchSite !== 'same-origin'
	) {
		return true;
	}
	return false;
}

type BodyResult = { ok: true; body: Uint8Array | undefined } | { ok: false; status: 400 | 413 };

async function readRequestBody(request: Request): Promise<BodyResult> {
	if (!BODY_METHODS.has(request.method.toUpperCase())) return { ok: true, body: undefined };
	const contentLength = request.headers.get('content-length');
	if (contentLength !== null) {
		const n = Number(contentLength);
		if (!Number.isFinite(n) || n < 0) return { ok: false, status: 400 };
		if (n > MAX_BODY_BYTES) return { ok: false, status: 413 };
	}
	if (!request.body) return { ok: true, body: undefined };
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		if (!value) continue;
		total += value.byteLength;
		if (total > MAX_BODY_BYTES) {
			try {
				await reader.cancel();
			} catch {
				/* stream already closed */
			}
			return { ok: false, status: 413 };
		}
		chunks.push(value);
	}
	if (total === 0) return { ok: true, body: new Uint8Array(0) };
	const out = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		out.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return { ok: true, body: out };
}

/**
 * Same-origin BFF proxy for `/api/*` → `${CODING_UPSTREAM}/api/*`.
 *
 * The session bearer is the ONLY credential sent upstream. Browser credentials,
 * tenant headers and hop-by-hop headers are never forwarded.
 */
export async function proxy(event: ProxyEvent, fetchImpl: FetchLike = fetch): Promise<Response> {
	const method = event.request.method.toUpperCase();

	if (isForbiddenOrigin(event.request, event.url)) {
		return errorResponse(403, 'forbidden', 'Cross-origin request refused');
	}

	const session = openSession(event.cookies.get(SESSION_COOKIE));
	if (!session) return errorResponse(401, 'unauthorized', 'Sign in to continue');

	const upstreamUrl = resolveUpstreamUrl(CODING_UPSTREAM, event.params.rest, event.url.search);
	if (!upstreamUrl) return errorResponse(400, 'bad_request', 'Invalid API path');

	const contentTypeHeader = event.request.headers.get('content-type');
	let bodyType: string | null = null;
	if (contentTypeHeader) {
		bodyType = contentTypeHeader.split(';')[0]?.trim().toLowerCase() ?? '';
		if (BODY_METHODS.has(method) && !ALLOWED_BODY_TYPES.has(bodyType)) {
			return errorResponse(415, 'unsupported_media_type', 'Unsupported content type');
		}
	}

	const bodyResult = await readRequestBody(event.request);
	if (!bodyResult.ok) {
		if (bodyResult.status === 413) {
			return errorResponse(413, 'payload_too_large', 'Request body is too large');
		}
		return errorResponse(400, 'bad_request', 'Invalid request body');
	}

	const headers = new Headers();
	for (const name of FORWARD_HEADERS) {
		const value = event.request.headers.get(name);
		if (value !== null) headers.set(name, value);
	}
	if (bodyType && BODY_METHODS.has(method)) headers.set('content-type', bodyType);
	// Overwrite anything the browser could have sent, then set the upstream-only auth headers.
	headers.set('authorization', `Bearer ${session.token}`);
	headers.set('accept-encoding', 'identity');

	const timeoutMs = bodyType === 'application/gzip' ? UPLOAD_TIMEOUT_MS : UPSTREAM_TIMEOUT_MS;
	let upstream: Response;
	try {
		const init: RequestInit = {
			method,
			headers,
			redirect: 'manual',
			signal: AbortSignal.timeout(timeoutMs),
		};
		if (bodyResult.body && bodyResult.body.byteLength > 0) {
			init.body = bodyResult.body as unknown as BodyInit;
		}
		upstream = await fetchImpl(upstreamUrl.toString(), init);
	} catch (err) {
		const name = (err as { name?: string } | null)?.name;
		const timedOut = name === 'TimeoutError' || name === 'AbortError';
		const status = timedOut ? 504 : 502;
		console.error(method, event.url.pathname, status);
		return timedOut
			? errorResponse(504, 'upstream_timeout', 'Coding service timed out', true)
			: errorResponse(502, 'upstream_unavailable', 'Coding service unavailable', true);
	}

	if (upstream.status === 401) clearSessionCookie(event.cookies);
	if (upstream.status >= 500) console.error(method, event.url.pathname, upstream.status);

	const responseHeaders = new Headers();
	for (const name of RESPONSE_HEADERS) {
		const value = upstream.headers.get(name);
		if (value !== null) responseHeaders.set(name, value);
	}
	const nullBody = upstream.status === 204 || upstream.status === 304;
	return new Response(nullBody ? null : upstream.body, {
		status: upstream.status,
		headers: responseHeaders,
	});
}

export interface UpstreamResult<T = unknown> {
	ok: boolean;
	status: number;
	data: T | null;
}

export interface CallUpstreamOptions {
	method?: string;
	json?: unknown;
	body?: Uint8Array;
	contentType?: string;
	timeoutMs?: number;
}

/** Server-side JSON call to the coding upstream with the session bearer. */
export async function callUpstream<T = unknown>(
	token: string | null,
	path: string,
	options: CallUpstreamOptions = {},
	fetchImpl: FetchLike = fetch,
): Promise<UpstreamResult<T>> {
	if (!path.startsWith('/api/') || path.includes('..') || path.includes('\\') || path.includes('\0')) {
		return { ok: false, status: 400, data: null };
	}
	const method =
		options.method ?? (options.json !== undefined || options.body !== undefined ? 'POST' : 'GET');
	const headers = new Headers({ accept: 'application/json', 'accept-encoding': 'identity' });
	if (token) headers.set('authorization', `Bearer ${token}`);
	let body: BodyInit | undefined;
	if (options.body !== undefined) {
		headers.set('content-type', options.contentType ?? 'application/gzip');
		body = options.body as unknown as BodyInit;
	} else if (options.json !== undefined) {
		headers.set('content-type', 'application/json');
		body = JSON.stringify(options.json);
	}
	const base = CODING_UPSTREAM.replace(/\/+$/, '');
	try {
		const res = await fetchImpl(`${base}${path}`, {
			method,
			headers,
			body,
			redirect: 'manual',
			signal: AbortSignal.timeout(options.timeoutMs ?? UPSTREAM_TIMEOUT_MS),
		});
		const text = await res.text();
		let data: T | null = null;
		if (text) {
			try {
				data = JSON.parse(text) as T;
			} catch {
				data = null;
			}
		}
		return { ok: res.ok, status: res.status, data };
	} catch {
		return { ok: false, status: 502, data: null };
	}
}

/**
 * Page-load wrapper: an upstream 401 clears the stale session cookie and sends the user
 * back to /login, preserving the same-origin path as `next`.
 */
export async function pageUpstream<T = unknown>(
	token: string,
	path: string,
	options: CallUpstreamOptions,
	cookies: Pick<Cookies, 'delete'>,
	url: URL,
	fetchImpl: FetchLike = fetch,
): Promise<UpstreamResult<T>> {
	const result = await callUpstream<T>(token, path, options, fetchImpl);
	if (result.status === 401) {
		clearSessionCookie(cookies);
		throw redirect(303, '/login?next=' + encodeURIComponent(url.pathname + url.search));
	}
	return result;
}
