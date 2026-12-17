// Thin same-origin API client. This is the ONLY browser file allowed to call fetch()
// (enforced by tests/unit/guard.test.ts). Requests go through the `/api/*` BFF proxy;
// the session bearer lives in the httpOnly cookie and is never seen by this code.
import { apiErrorFrom } from './errors';

async function parseBody(res: Response): Promise<unknown> {
	const text = await res.text();
	if (!text) return null;
	try {
		return JSON.parse(text) as unknown;
	} catch {
		return text;
	}
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
	const target = path.startsWith('/api/') ? path : `/api/${path.replace(/^\/+/, '')}`;
	const res = await fetch(target, {
		...init,
		credentials: 'same-origin',
		headers: { accept: 'application/json', ...(init.headers ?? {}) },
	});
	const body = await parseBody(res);
	if (!res.ok) {
		if (res.status === 401 && typeof location !== 'undefined') {
			// The BFF cleared the session; send the user back through Keycloak, returning here.
			const next = location.pathname + location.search;
			location.assign('/login?next=' + encodeURIComponent(next));
		}
		throw apiErrorFrom(res.status, body);
	}
	return body as T;
}

export function apiGet<T>(path: string): Promise<T> {
	return apiRequest<T>(path);
}

export function apiPost<T>(path: string, body?: unknown): Promise<T> {
	if (body === undefined) {
		return apiRequest<T>(path, { method: 'POST' });
	}
	return apiRequest<T>(path, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(body),
	});
}

export function apiPostGzip<T>(path: string, bytes: ArrayBuffer | Uint8Array): Promise<T> {
	return apiRequest<T>(path, {
		method: 'POST',
		headers: { 'content-type': 'application/gzip' },
		body: bytes as unknown as BodyInit,
	});
}
