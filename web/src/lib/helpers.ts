// Pure helpers shared by the server modules, routes and unit tests.

export type ApiErrorBody = {
	error: {
		code: string;
		message: string;
		retryable: boolean;
		details?: Record<string, unknown>;
	};
};

export function errorEnvelope(
	code: string,
	message: string,
	retryable = false,
	details?: Record<string, unknown>,
): ApiErrorBody {
	const error: ApiErrorBody['error'] = { code, message, retryable };
	if (details) error.details = details;
	return { error };
}

export function jsonResponse(status: number, body: unknown, headers?: HeadersInit): Response {
	const out = new Headers(headers);
	out.set('content-type', 'application/json; charset=utf-8');
	return new Response(JSON.stringify(body), { status, headers: out });
}

export function errorResponse(
	status: number,
	code: string,
	message: string,
	retryable = false,
	details?: Record<string, unknown>,
): Response {
	return jsonResponse(status, errorEnvelope(code, message, retryable, details));
}

/**
 * `next` after login must stay on this origin: a relative path starting with a single `/`.
 * Everything else (scheme-relative `//host`, absolute URLs, backslashes, control characters)
 * falls back to `/`.
 */
export function safeNext(value: unknown): string {
	if (typeof value !== 'string') return '/';
	const v = value.trim();
	if (!v.startsWith('/') || v.startsWith('//') || v.includes('\\') || /[\u0000-\u001f\u007f]/.test(v)) {
		return '/';
	}
	try {
		const u = new URL(v, 'https://coding.invalid');
		if (u.origin !== 'https://coding.invalid') return '/';
	} catch {
		return '/';
	}
	return v;
}

/**
 * Resolve an `/api/<rest>` request onto the configured coding upstream. Returns null when
 * the rest segment is empty or could escape the upstream `/api/` prefix (traversal, encoded
 * traversal, backslashes, NUL, leading slash) or would change the host.
 */
export function resolveUpstreamUrl(base: string, rest: string | undefined, search = ''): URL | null {
	const trimmed = (base ?? '').trim().replace(/\/+$/, '');
	if (!trimmed) return null;
	if (typeof rest !== 'string' || rest.length === 0) return null;
	if (
		rest.startsWith('/') ||
		rest.includes('\\') ||
		rest.includes('\0') ||
		rest.includes('..') ||
		/%(2e|2f|5c|00)/i.test(rest)
	) {
		return null;
	}
	let baseUrl: URL;
	try {
		baseUrl = new URL(trimmed);
	} catch {
		return null;
	}
	if (baseUrl.protocol !== 'http:' && baseUrl.protocol !== 'https:') return null;
	const prefix = `${baseUrl.pathname.replace(/\/+$/, '')}/api/`;
	let resolved: URL;
	try {
		resolved = new URL(`${trimmed}/api/${rest}${search}`);
	} catch {
		return null;
	}
	if (resolved.origin !== baseUrl.origin) return null;
	if (!resolved.pathname.startsWith(prefix)) return null;
	return resolved;
}

/**
 * Actionable message for a licence/authz denial returned by the coding edge. These are
 * entitlement problems (402/403) or a temporarily unavailable licence service (503), never
 * an authentication failure, so the session is kept and the user sees what to do next.
 */
export function authFailureMessage(status: number, code?: string | null): string | null {
	if (status === 402 && (code === 'license_required' || code == null)) {
		return 'Your Keycloak account has no active coding licence (tenant/app not entitled).';
	}
	if (
		status === 403 &&
		(code === 'realm_owner_mismatch' || code === 'app_route_mismatch' || code === 'app_host_mismatch')
	) {
		return 'Your account is not authorized for the coding app.';
	}
	if (status === 503 && code === 'licenses_unavailable') {
		return 'Licence service temporarily unavailable.';
	}
	return null;
}

export const TERMINAL_JOB_STATUSES = new Set([
	'succeeded',
	'failed',
	'cancelled',
	'unsupported',
	'timed_out',
]);

export function isTerminalStatus(status: string | null | undefined): boolean {
	return !!status && TERMINAL_JOB_STATUSES.has(status);
}

export const JOB_STATUSES = [
	'queued',
	'running',
	'succeeded',
	'failed',
	'cancelled',
	'unsupported',
	'timed_out',
] as const;

export function shortId(id: string | null | undefined, length = 10): string {
	if (!id) return '—';
	return id.length > length ? id.slice(0, length) : id;
}

/** Binary byte size for limits and uploads: `32 MiB`, `48 KiB`, `512 bytes`. */
export function formatBytes(bytes: number | null | undefined): string {
	if (bytes == null || !Number.isFinite(bytes)) return '—';
	const units = ['bytes', 'KiB', 'MiB', 'GiB'];
	let value = Math.max(0, bytes);
	let unit = 0;
	while (value >= 1024 && unit < units.length - 1) {
		value /= 1024;
		unit += 1;
	}
	const rounded = unit === 0 ? Math.round(value) : Math.round(value * 10) / 10;
	return `${rounded.toLocaleString('en-GB')} ${units[unit]}`;
}

/** A compact ISO timestamp for tables (falls back to the raw string when unparseable). */
export function formatTime(iso: string | null | undefined): string {
	if (!iso) return '—';
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

/** A human duration from milliseconds. */
export function formatDurationMs(ms: number | null | undefined): string {
	if (ms == null || !Number.isFinite(ms)) return '—';
	if (ms < 1000) return `${Math.round(ms)} ms`;
	const s = ms / 1000;
	if (s < 60) return `${s.toFixed(s >= 10 ? 0 : 1)} s`;
	const m = Math.floor(s / 60);
	const rem = Math.floor(s % 60);
	if (m < 60) return rem ? `${m} min ${rem} s` : `${m} min`;
	const h = Math.floor(m / 60);
	return `${h} h ${m % 60} min`;
}

/** Build a `/jobs` href preserving filters and the cursor trail. */
export function jobsHref(opts: { kind?: string; status?: string; after?: string; trail?: string[] }): string {
	const params = new URLSearchParams();
	if (opts.kind) params.set('kind', opts.kind);
	if (opts.status) params.set('status', opts.status);
	if (opts.after) params.set('after', opts.after);
	if (opts.trail && opts.trail.length > 0) params.set('trail', JSON.stringify(opts.trail));
	const qs = params.toString();
	return qs ? `/jobs?${qs}` : '/jobs';
}

/** Parse the `trail` query parameter (JSON array of earlier `after` cursors). */
export function parseTrail(raw: string | null | undefined): string[] {
	if (!raw) return [];
	try {
		const parsed: unknown = JSON.parse(raw);
		if (!Array.isArray(parsed)) return [];
		return parsed.filter((x): x is string => typeof x === 'string');
	} catch {
		return [];
	}
}
