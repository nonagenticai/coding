import { error, redirect } from '@sveltejs/kit';
import { CODING_UPSTREAM } from '$app/env/private';
import { errorResponse, resolveUpstreamUrl } from '$lib/helpers';
import { expectedOrigin } from './origin';
import {
	clearIdTokenCookie,
	clearSessionCookie,
	getSession,
	loginRedirect,
	resolveSession,
	type CookieJar,
} from './session';

export const MAX_BODY_BYTES = 258 * 1024 * 1024; // 256 MiB gzip archive + 2 MiB slack (mirrors src/limits.rs)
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
const UPLOAD_TIMEOUT_MS = 600_000;

export interface ProxyEvent {
	request: Request;
	cookies: CookieJar;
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

function forwardResponse(upstream: Response): Response {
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

/**
 * Same-origin BFF proxy for `/api/*` → `${CODING_UPSTREAM}/api/*`.
 *
 * The session's Keycloak access token is the ONLY credential sent upstream, as
 * `Authorization: Bearer <access_token>` so the edge JWT mode resolves tenant + licence.
 * Browser credentials, tenant headers and hop-by-hop headers are never forwarded.
 */
export async function proxy(event: ProxyEvent, fetchImpl: FetchLike = fetch): Promise<Response> {
	const method = event.request.method.toUpperCase();
	const now = Date.now();

	if (isForbiddenOrigin(event.request, event.url)) {
		return errorResponse(403, 'forbidden', 'Cross-origin request refused');
	}

	// Presence check first: no cookie (or a rejected v1 cookie) is 401 before anything else.
	if (!getSession(event.cookies, now)) {
		return errorResponse(401, 'unauthorized', 'Sign in to continue');
	}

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
	const requestBody = bodyResult.body;

	// Refresh before calling upstream when the access token is near expiry.
	const resolved = await resolveSession(event.cookies, { now, fetchImpl });
	if (resolved.kind === 'unavailable') {
		return errorResponse(503, 'auth_unavailable', 'Sign-in service temporarily unavailable', true);
	}
	if (resolved.kind !== 'ok') return errorResponse(401, 'unauthorized', 'Sign in to continue');
	let session = resolved.session;

	const timeoutMs = bodyType === 'application/gzip' ? UPLOAD_TIMEOUT_MS : UPSTREAM_TIMEOUT_MS;

	const sendUpstream = async (
		accessToken: string,
	): Promise<{ ok: true; response: Response } | { ok: false; response: Response }> => {
		const headers = new Headers();
		for (const name of FORWARD_HEADERS) {
			const value = event.request.headers.get(name);
			if (value !== null) headers.set(name, value);
		}
		if (bodyType && BODY_METHODS.has(method)) headers.set('content-type', bodyType);
		// Overwrite anything the browser could have sent, then set the upstream-only auth headers.
		headers.set('authorization', `Bearer ${accessToken}`);
		headers.set('accept-encoding', 'identity');
		try {
			const init: RequestInit = {
				method,
				headers,
				redirect: 'manual',
				signal: AbortSignal.timeout(timeoutMs),
			};
			if (requestBody && requestBody.byteLength > 0) {
				init.body = requestBody as unknown as BodyInit;
			}
			const response = await fetchImpl(upstreamUrl.toString(), init);
			return { ok: true, response };
		} catch (err) {
			const name = (err as { name?: string } | null)?.name;
			const timedOut = name === 'TimeoutError' || name === 'AbortError';
			const status = timedOut ? 504 : 502;
			console.error(method, event.url.pathname, status);
			return {
				ok: false,
				response: timedOut
					? errorResponse(504, 'upstream_timeout', 'Coding service timed out', true)
					: errorResponse(502, 'upstream_unavailable', 'Coding service unavailable', true),
			};
		}
	};

	let attempt = await sendUpstream(session.access_token);
	if (!attempt.ok) return attempt.response;

	if (attempt.response.status === 401) {
		// One forced refresh + retry; the request body is already buffered so retrying is safe.
		const forced = await resolveSession(event.cookies, {
			now: Date.now(),
			fetchImpl,
			force: true,
		});
		if (forced.kind === 'unavailable') {
			return errorResponse(503, 'auth_unavailable', 'Sign-in service temporarily unavailable', true);
		}
		if (forced.kind !== 'ok') {
			return errorResponse(401, 'unauthorized', 'Sign in to continue');
		}
		session = forced.session;
		attempt = await sendUpstream(session.access_token);
		if (!attempt.ok) return attempt.response;
		if (attempt.response.status === 401) {
			clearSessionCookie(event.cookies);
			clearIdTokenCookie(event.cookies);
			return errorResponse(401, 'unauthorized', 'Sign in to continue');
		}
	}

	const upstream = attempt.response;
	// 402/403 licence/entitlement denials and 5xx pass through unchanged; the session stays.
	if (upstream.status >= 500) console.error(method, event.url.pathname, upstream.status);
	return forwardResponse(upstream);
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

/** Server-side JSON call to the coding upstream with the Keycloak access token. */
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
 * Page-load wrapper: refreshes near-expiry tokens, retries once after an upstream 401 with a
 * forced refresh, and only sends the user to /login when the session can no longer be used.
 * 402/403 licence denials are returned as-is and never clear the session.
 */
export async function pageUpstream<T = unknown>(
	cookies: CookieJar,
	url: URL,
	path: string,
	options: CallUpstreamOptions = {},
	fetchImpl: FetchLike = fetch,
): Promise<UpstreamResult<T>> {
	const resolved = await resolveSession(cookies, { fetchImpl });
	if (resolved.kind === 'unavailable') {
		throw error(503, 'Sign-in service temporarily unavailable');
	}
	if (resolved.kind !== 'ok') throw redirect(303, loginRedirect(url));

	const result = await callUpstream<T>(resolved.session.access_token, path, options, fetchImpl);
	if (result.status !== 401) return result;

	const forced = await resolveSession(cookies, { fetchImpl, force: true });
	if (forced.kind === 'unavailable') {
		throw error(503, 'Sign-in service temporarily unavailable');
	}
	if (forced.kind !== 'ok') throw redirect(303, loginRedirect(url));

	const retry = await callUpstream<T>(forced.session.access_token, path, options, fetchImpl);
	if (retry.status === 401) {
		clearSessionCookie(cookies);
		clearIdTokenCookie(cookies);
		throw redirect(303, loginRedirect(url));
	}
	return retry;
}
