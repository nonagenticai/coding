// Encrypted, httpOnly session for the coding console (Keycloak token pair, v2 envelope).
//
// Everything sealed here uses AES-256-GCM via node:crypto with an HKDF-SHA256 key derived
// from SESSION_SECRET (salt `coding-web`). The envelope is versioned (`v2.`) and authenticated
// with a per-purpose AAD, so v1 licence-token cookies and cross-purpose cookie reuse are
// rejected.
//
// The session envelope (Keycloak access+refresh tokens) can exceed the browser's 4 KiB
// single-cookie limit, so it is split across ordered `coding_s0`, `coding_s1`, … cookies.
// Each chunk value is `index.total.data` (all ASCII, cookie-safe) and stays under
// MAX_CHUNK_BYTES; the whole sealed envelope is capped at MAX_SESSION_BYTES. Single-value
// cookies (OIDC state, id token, logout marker) keep the ~3800 byte cap.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { error, redirect, type Cookies } from '@sveltejs/kit';
import { SESSION_SECRET } from '$app/env/private';
import {
	ID_COOKIE,
	LOGOUT_COOKIE,
	LOGOUT_MARKER_TTL_SECONDS,
	MAX_SESSION_CHUNKS,
	OIDC_COOKIE,
	OIDC_TTL_SECONDS,
	SESSION_COOKIE,
	SESSION_COOKIE_PREFIX,
	SESSION_TTL_SECONDS,
	sessionChunkCookieName,
} from '$lib/session';
import { safeNext } from '$lib/helpers';
import { isSecureOrigin } from './origin';
import { refreshTokens, type OidcTransaction } from './oidc';

const ENVELOPE_VERSION = 'v2';
const SESSION_AAD = 'coding_session:v2';
const OIDC_AAD = 'coding_oidc:v1';
const ID_AAD = 'coding_id:v1';
const LOGOUT_AAD = 'coding_logout:v1';
const HKDF_SALT = Buffer.from('coding-web', 'utf8');
const HKDF_INFO = Buffer.from('session-v1', 'utf8');
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const MAX_TOKEN_LENGTH = 8192;
const MAX_USER_FIELD = 512;

export const MAX_SEALED_BYTES = 3800;
// Chunked session bounds. Each cookie value is capped at 3200 bytes (well under the 4096-byte
// browser cookie limit, name included); the reassembled sealed envelope is capped at 24 KiB.
export const MAX_CHUNK_BYTES = 3200;
export const MAX_SESSION_BYTES = 24 * 1024;
// "${index}.${total}." header: 4 bytes while both are single digits (index <= 7, total <= 8).
const CHUNK_HEADER_BYTES = 4;
const CHUNK_DATA_BYTES = MAX_CHUNK_BYTES - CHUNK_HEADER_BYTES;
export const REFRESH_SKEW_MS = 60_000;

export type CookieJar = Pick<Cookies, 'get' | 'set' | 'delete'>;
export type FetchLike = typeof fetch;

export class SealedSizeError extends Error {
	constructor(
		readonly bytes: number,
		readonly limit: number,
	) {
		super(`sealed cookie is ${bytes} bytes (limit ${limit} bytes)`);
		this.name = 'SealedSizeError';
	}
}

export function deriveKey(secret: string): Buffer {
	if (typeof secret !== 'string' || secret.length === 0) throw new Error('empty session secret');
	return Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), HKDF_SALT, HKDF_INFO, KEY_BYTES));
}

// Key cached at module load.
const KEY = deriveKey(SESSION_SECRET);

export function sessionKey(): Buffer {
	return KEY;
}

export function sealEnvelope(
	key: Buffer,
	aad: string,
	value: unknown,
	maxBytes: number = MAX_SEALED_BYTES,
): string {
	const plaintext = Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
	const iv = randomBytes(IV_BYTES);
	const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
	cipher.setAAD(Buffer.from(aad, 'utf8'));
	const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
	const tag = cipher.getAuthTag();
	const envelope = `${ENVELOPE_VERSION}.${iv.toString('base64url')}.${tag.toString('base64url')}.${ciphertext.toString('base64url')}`;
	const bytes = Buffer.byteLength(envelope, 'utf8');
	if (bytes > maxBytes) throw new SealedSizeError(bytes, maxBytes);
	return envelope;
}

export function openEnvelope<T>(
	key: Buffer,
	aad: string,
	cookie: string | null | undefined,
	maxBytes: number = MAX_SEALED_BYTES,
): T | null {
	if (typeof cookie !== 'string' || cookie.length === 0) return null;
	if (Buffer.byteLength(cookie, 'utf8') > maxBytes) return null;
	const parts = cookie.split('.');
	if (parts.length !== 4 || parts[0] !== ENVELOPE_VERSION) return null;
	try {
		const iv = Buffer.from(parts[1] ?? '', 'base64url');
		const tag = Buffer.from(parts[2] ?? '', 'base64url');
		const ciphertext = Buffer.from(parts[3] ?? '', 'base64url');
		if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES || ciphertext.length === 0) return null;
		const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
		decipher.setAAD(Buffer.from(aad, 'utf8'));
		decipher.setAuthTag(tag);
		const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
		const json = Buffer.from(plaintext, 'base64url').toString('utf8');
		return JSON.parse(json) as T;
	} catch {
		return null;
	}
}

export interface SessionUser {
	sub: string;
	name?: string;
	email?: string;
}

export interface SessionInput {
	access_token: string;
	refresh_token: string;
	exp: number;
	refresh_exp?: number;
	user: SessionUser;
}

export interface SessionPayload extends SessionInput {
	v: 2;
	user: SessionUser;
}

function validToken(value: unknown): value is string {
	return (
		typeof value === 'string' &&
		value.length > 0 &&
		value.length <= MAX_TOKEN_LENGTH &&
		!/[\r\n\0]/.test(value)
	);
}

function validUser(value: unknown): value is SessionUser {
	if (!value || typeof value !== 'object') return false;
	const u = value as Record<string, unknown>;
	if (typeof u.sub !== 'string' || u.sub.length === 0 || u.sub.length > MAX_USER_FIELD) return false;
	if (
		u.name !== undefined &&
		(typeof u.name !== 'string' || u.name.length > MAX_USER_FIELD || /[\r\n\0]/.test(u.name))
	) {
		return false;
	}
	if (
		u.email !== undefined &&
		(typeof u.email !== 'string' || u.email.length > MAX_USER_FIELD || /[\r\n\0]/.test(u.email))
	) {
		return false;
	}
	return true;
}

function validExp(value: unknown): value is number {
	return typeof value === 'number' && Number.isFinite(value) && value > 0;
}

function buildPayload(input: SessionInput): SessionPayload {
	if (!validToken(input.access_token) || !validToken(input.refresh_token)) {
		throw new Error('invalid session tokens');
	}
	if (!validExp(input.exp)) throw new Error('invalid session expiry');
	if (input.refresh_exp !== undefined && !validExp(input.refresh_exp)) {
		throw new Error('invalid refresh expiry');
	}
	if (!validUser(input.user)) throw new Error('invalid session user');
	const user: SessionUser = {
		sub: input.user.sub,
		...(input.user.name !== undefined ? { name: input.user.name } : {}),
		...(input.user.email !== undefined ? { email: input.user.email } : {}),
	};
	return {
		v: 2,
		access_token: input.access_token,
		refresh_token: input.refresh_token,
		exp: input.exp,
		...(input.refresh_exp !== undefined ? { refresh_exp: input.refresh_exp } : {}),
		user,
	};
}

function parseSessionPayload(raw: unknown): SessionPayload | null {
	if (!raw || typeof raw !== 'object') return null;
	const p = raw as Record<string, unknown>;
	// v1 (licence-token) payloads are rejected: { v: 1, token, exp }.
	if (p.v !== 2) return null;
	if (!validToken(p.access_token) || !validToken(p.refresh_token)) return null;
	if (!validExp(p.exp)) return null;
	if (p.refresh_exp !== undefined && !validExp(p.refresh_exp)) return null;
	if (!validUser(p.user)) return null;
	return {
		v: 2,
		access_token: p.access_token,
		refresh_token: p.refresh_token,
		exp: p.exp,
		...(p.refresh_exp !== undefined ? { refresh_exp: p.refresh_exp } : {}),
		user: {
			sub: p.user.sub,
			...(p.user.name !== undefined ? { name: p.user.name } : {}),
			...(p.user.email !== undefined ? { email: p.user.email } : {}),
		},
	};
}

export function sealSession(input: SessionInput): string {
	return sealEnvelope(KEY, SESSION_AAD, buildPayload(input), MAX_SESSION_BYTES);
}

/**
 * Open a sealed session envelope. The access token `exp` may already be in the past: that is
 * what server-side refresh is for. A session whose optional refresh-token expiry has passed is
 * rejected outright.
 */
export function openSession(
	cookie: string | null | undefined,
	now: number = Date.now(),
): SessionPayload | null {
	const raw = openEnvelope<unknown>(KEY, SESSION_AAD, cookie, MAX_SESSION_BYTES);
	const payload = parseSessionPayload(raw);
	if (!payload) return null;
	if (payload.refresh_exp !== undefined && payload.refresh_exp <= now) return null;
	return payload;
}

export interface SessionChunk {
	name: string;
	value: string;
}

/**
 * Split a sealed session envelope into ordered cookie chunks. Each value is
 * `index.total.data` so a chunk cannot be moved to another slot or duplicated under another
 * name without failing validation. The sealed envelope is always ASCII (base64url + dots).
 */
export function splitSessionCookie(sealed: string): SessionChunk[] {
	const bytes = Buffer.byteLength(sealed, 'utf8');
	if (bytes === 0) throw new Error('empty session cookie');
	if (bytes > MAX_SESSION_BYTES) throw new SealedSizeError(bytes, MAX_SESSION_BYTES);
	const buf = Buffer.from(sealed, 'utf8');
	const total = Math.ceil(bytes / CHUNK_DATA_BYTES);
	if (total > MAX_SESSION_CHUNKS) throw new SealedSizeError(bytes, MAX_SESSION_BYTES);
	const chunks: SessionChunk[] = [];
	for (let index = 0; index < total; index++) {
		const start = index * CHUNK_DATA_BYTES;
		const data = buf.subarray(start, Math.min(start + CHUNK_DATA_BYTES, bytes)).toString('utf8');
		const value = `${index}.${total}.${data}`;
		if (Buffer.byteLength(value, 'utf8') > MAX_CHUNK_BYTES) {
			throw new SealedSizeError(bytes, MAX_SESSION_BYTES);
		}
		chunks.push({ name: sessionChunkCookieName(index), value });
	}
	return chunks;
}

interface ParsedSessionChunk {
	total: number;
	data: string;
}

function parseSessionChunk(nameIndex: number, raw: string): ParsedSessionChunk | null {
	if (typeof raw !== 'string' || raw.length === 0) return null;
	if (Buffer.byteLength(raw, 'utf8') > MAX_CHUNK_BYTES) return null;
	const firstDot = raw.indexOf('.');
	if (firstDot <= 0) return null;
	const secondDot = raw.indexOf('.', firstDot + 1);
	if (secondDot <= firstDot + 1) return null;
	const indexPart = raw.slice(0, firstDot);
	const totalPart = raw.slice(firstDot + 1, secondDot);
	if (!/^(?:0|[1-9]\d?)$/.test(indexPart) || !/^[1-9]\d?$/.test(totalPart)) return null;
	const index = Number(indexPart);
	const total = Number(totalPart);
	// The embedded index must match the cookie slot: moving a chunk to another name is a
	// reorder/duplicate and is rejected before any decryption is attempted.
	if (index !== nameIndex) return null;
	if (total < 1 || total > MAX_SESSION_CHUNKS || index >= total) return null;
	const data = raw.slice(secondDot + 1);
	if (data.length === 0) return null;
	return { total, data };
}

type SessionCookieReader = Pick<Cookies, 'get'> & {
	getAll?: () => Array<{ name: string; value: string }>;
};

function hasDuplicateSessionChunks(cookies: SessionCookieReader): boolean {
	if (typeof cookies.getAll !== 'function') return false;
	const seen = new Set<string>();
	for (const entry of cookies.getAll()) {
		if (!entry || typeof entry.name !== 'string') continue;
		if (!entry.name.startsWith(SESSION_COOKIE_PREFIX)) continue;
		const suffix = entry.name.slice(SESSION_COOKIE_PREFIX.length);
		if (!/^\d+$/.test(suffix)) continue;
		if (seen.has(entry.name)) return true;
		seen.add(entry.name);
	}
	return false;
}

/**
 * Reassemble the sealed session envelope from `coding_s0`, `coding_s1`, … cookies.
 * Returns null when chunks are missing, non-contiguous, duplicated, stale, oversized or
 * tampered; the caller still has to authenticate the envelope with openSession().
 */
export function joinSessionCookie(cookies: SessionCookieReader): string | null {
	if (hasDuplicateSessionChunks(cookies)) return null;
	let total: number | null = null;
	const parts: string[] = [];
	for (let index = 0; index < MAX_SESSION_CHUNKS; index++) {
		const raw = cookies.get(sessionChunkCookieName(index));
		if (raw === undefined) continue;
		const parsed = parseSessionChunk(index, raw);
		if (!parsed) return null;
		if (total === null) {
			// Chunks must start at index 0; a stray `coding_sN` without `coding_s0` is rejected.
			if (index !== 0) return null;
			total = parsed.total;
		} else if (parsed.total !== total) {
			return null;
		}
		// No chunk may exist past the declared chunk count (stale chunk from an older session).
		if (index >= total) return null;
		parts.push(parsed.data);
	}
	if (total === null || parts.length !== total) return null;
	const sealed = parts.join('');
	if (Buffer.byteLength(sealed, 'utf8') > MAX_SESSION_BYTES) return null;
	return sealed;
}

export function getSession(cookies: SessionCookieReader, now: number = Date.now()): SessionPayload | null {
	return openSession(joinSessionCookie(cookies), now);
}

export function sessionCookieOptions() {
	return {
		httpOnly: true,
		sameSite: 'lax' as const,
		path: '/',
		secure: isSecureOrigin(),
		maxAge: SESSION_TTL_SECONDS,
	};
}

export function setSessionCookie(
	cookies: Pick<Cookies, 'get' | 'set' | 'delete'>,
	input: SessionInput,
): void {
	// Seal and split before touching the jar: an oversized payload leaves cookies unchanged.
	const chunks = splitSessionCookie(sealSession(input));
	const options = sessionCookieOptions();
	const { maxAge: _maxAge, ...deleteOptions } = options;
	for (const chunk of chunks) cookies.set(chunk.name, chunk.value, options);
	// Remove chunks left over from a longer previous session and the legacy single cookie.
	for (let index = chunks.length; index < MAX_SESSION_CHUNKS; index++) {
		const name = sessionChunkCookieName(index);
		if (cookies.get(name) !== undefined) cookies.delete(name, deleteOptions);
	}
	if (cookies.get(SESSION_COOKIE) !== undefined) cookies.delete(SESSION_COOKIE, deleteOptions);
}

export function clearSessionCookie(cookies: Pick<Cookies, 'get' | 'delete'>): void {
	const { maxAge: _maxAge, ...opts } = sessionCookieOptions();
	for (let index = 0; index < MAX_SESSION_CHUNKS; index++) {
		const name = sessionChunkCookieName(index);
		if (cookies.get(name) !== undefined) cookies.delete(name, opts);
	}
	if (cookies.get(SESSION_COOKIE) !== undefined) cookies.delete(SESSION_COOKIE, opts);
}

// ── OIDC transaction cookie (`coding_oidc`) ────────────────────────────────────────────────

export function sealOidcState(tx: OidcTransaction): string {
	return sealEnvelope(KEY, OIDC_AAD, tx);
}

export function openOidcState(
	cookie: string | null | undefined,
	now: number = Date.now(),
): OidcTransaction | null {
	const raw = openEnvelope<unknown>(KEY, OIDC_AAD, cookie);
	if (!raw || typeof raw !== 'object') return null;
	const t = raw as Record<string, unknown>;
	if (
		typeof t.state !== 'string' ||
		t.state.length === 0 ||
		typeof t.nonce !== 'string' ||
		t.nonce.length === 0 ||
		typeof t.code_verifier !== 'string' ||
		t.code_verifier.length < 43 ||
		t.code_verifier.length > 128 ||
		typeof t.next !== 'string' ||
		!validExp(t.exp) ||
		t.exp <= now
	) {
		return null;
	}
	return {
		state: t.state,
		nonce: t.nonce,
		code_verifier: t.code_verifier,
		next: safeNext(t.next),
		exp: t.exp,
	};
}

export function oidcCookieOptions() {
	return {
		httpOnly: true,
		sameSite: 'lax' as const,
		path: '/',
		secure: isSecureOrigin(),
		maxAge: OIDC_TTL_SECONDS,
	};
}

export function setOidcCookie(cookies: Pick<Cookies, 'set'>, tx: OidcTransaction): void {
	cookies.set(OIDC_COOKIE, sealOidcState(tx), oidcCookieOptions());
}

export function clearOidcCookie(cookies: Pick<Cookies, 'delete'>): void {
	const { maxAge: _maxAge, ...opts } = oidcCookieOptions();
	cookies.delete(OIDC_COOKIE, opts);
}

// ── Optional id_token cookie (`coding_id`) for end-session hint ───────────────────────────

interface IdCookiePayload {
	id_token: string;
	exp: number;
}

export function sealIdToken(idToken: string, now: number = Date.now()): string {
	if (!validToken(idToken)) throw new Error('invalid id token');
	const payload: IdCookiePayload = { id_token: idToken, exp: now + SESSION_TTL_SECONDS * 1000 };
	return sealEnvelope(KEY, ID_AAD, payload);
}

export function openIdToken(cookie: string | null | undefined, now: number = Date.now()): string | null {
	const raw = openEnvelope<unknown>(KEY, ID_AAD, cookie);
	if (!raw || typeof raw !== 'object') return null;
	const p = raw as Record<string, unknown>;
	if (!validToken(p.id_token) || !validExp(p.exp) || p.exp <= now) return null;
	return p.id_token;
}

export function getIdToken(cookies: Pick<Cookies, 'get'>, now: number = Date.now()): string | null {
	return openIdToken(cookies.get(ID_COOKIE), now);
}

export function setIdTokenCookie(
	cookies: Pick<Cookies, 'set'>,
	idToken: string,
	now: number = Date.now(),
): void {
	cookies.set(ID_COOKIE, sealIdToken(idToken, now), sessionCookieOptions());
}

export function clearIdTokenCookie(cookies: Pick<Cookies, 'delete'>): void {
	const { maxAge: _maxAge, ...opts } = sessionCookieOptions();
	cookies.delete(ID_COOKIE, opts);
}

// ── Post-logout marker cookie (`coding_logout`) ───────────────────────────────────────────

function logoutCookieOptions() {
	return {
		httpOnly: true,
		sameSite: 'lax' as const,
		path: '/',
		secure: isSecureOrigin(),
		maxAge: LOGOUT_MARKER_TTL_SECONDS,
	};
}

export function sealLogoutMarker(now: number = Date.now()): string {
	return sealEnvelope(KEY, LOGOUT_AAD, { marker: '1', exp: now + LOGOUT_MARKER_TTL_SECONDS * 1000 });
}

export function openLogoutMarker(cookie: string | null | undefined, now: number = Date.now()): boolean {
	if (typeof cookie !== 'string' || cookie.length === 0) return false;
	const raw = openEnvelope<unknown>(KEY, LOGOUT_AAD, cookie);
	if (!raw || typeof raw !== 'object') return false;
	const p = raw as Record<string, unknown>;
	return p.marker === '1' && validExp(p.exp) && p.exp > now;
}

export function setLogoutMarkerCookie(cookies: Pick<Cookies, 'set'>, now: number = Date.now()): void {
	cookies.set(LOGOUT_COOKIE, sealLogoutMarker(now), logoutCookieOptions());
}

export function clearLogoutMarkerCookie(cookies: Pick<Cookies, 'delete'>): void {
	const { maxAge: _maxAge, ...opts } = logoutCookieOptions();
	cookies.delete(LOGOUT_COOKIE, opts);
}

// ── Cookie-aware guards / refresh ─────────────────────────────────────────────────────────

export type SessionResolveResult =
	| { kind: 'ok'; session: SessionPayload; refreshed: boolean }
	| { kind: 'missing' }
	| { kind: 'invalid_grant' }
	| { kind: 'unavailable'; session: null };

function nextRefreshExp(
	tokens: { refresh_expires_in?: number },
	session: SessionPayload,
	now: number,
): number | undefined {
	if (tokens.refresh_expires_in !== undefined) {
		return now + tokens.refresh_expires_in * 1000;
	}
	if (session.refresh_exp !== undefined && session.refresh_exp > now) return session.refresh_exp;
	return undefined;
}

export async function resolveSession(
	cookies: CookieJar,
	options: { now?: number; fetchImpl?: FetchLike; force?: boolean } = {},
): Promise<SessionResolveResult> {
	const now = options.now ?? Date.now();
	const fetchImpl = options.fetchImpl ?? fetch;
	const session = getSession(cookies, now);
	if (!session) return { kind: 'missing' };

	const needsRefresh = options.force === true || session.exp - now < REFRESH_SKEW_MS;
	if (!needsRefresh) return { kind: 'ok', session, refreshed: false };

	const outcome = await refreshTokens(session.refresh_token, undefined, fetchImpl);
	if (outcome.ok) {
		const tokens = outcome.tokens;
		const refreshExp = nextRefreshExp(tokens, session, now);
		const next: SessionPayload = {
			v: 2,
			access_token: tokens.access_token,
			refresh_token: tokens.refresh_token ?? session.refresh_token,
			exp: now + tokens.expires_in * 1000,
			...(refreshExp !== undefined ? { refresh_exp: refreshExp } : {}),
			user: session.user,
		};
		try {
			setSessionCookie(cookies, next);
		} catch (err) {
			// Never log token material: sealed-size error carries only byte counts.
			if (err instanceof SealedSizeError) {
				console.error(`session cookie too large: ${err.bytes} bytes`);
			} else {
				console.error('failed to store refreshed session cookie');
			}
			if (session.exp > now) return { kind: 'ok', session, refreshed: false };
			return { kind: 'unavailable', session: null };
		}
		return { kind: 'ok', session: next, refreshed: true };
	}

	if (outcome.reason === 'invalid_grant') {
		clearSessionCookie(cookies);
		clearIdTokenCookie(cookies);
		return { kind: 'invalid_grant' };
	}

	// Network/5xx: keep the cookie. A wake-up refresh may continue with a still-valid access
	// token; a forced refresh (after an upstream 401) cannot be retried with the rejected
	// token, and an already-expired token has nothing left to use: both report unavailable
	// so the caller answers 503 without logging the user out.
	if (!options.force && session.exp > now) return { kind: 'ok', session, refreshed: false };
	return { kind: 'unavailable', session: null };
}

export async function ensureFreshSession(
	cookies: CookieJar,
	now: number = Date.now(),
	fetchImpl: FetchLike = fetch,
): Promise<SessionPayload | null> {
	const result = await resolveSession(cookies, { now, fetchImpl });
	return result.kind === 'ok' ? result.session : null;
}

export function loginRedirect(url: URL): string {
	return '/login?next=' + encodeURIComponent(safeNext(url.pathname + url.search));
}

/** Protected page guard: valid session (refreshed when near expiry) or 303 to /login. */
export async function requireSession(
	cookies: CookieJar,
	url: URL,
	fetchImpl: FetchLike = fetch,
): Promise<SessionPayload> {
	const result = await resolveSession(cookies, { fetchImpl });
	if (result.kind === 'ok') return result.session;
	if (result.kind === 'unavailable') throw error(503, 'Sign-in service temporarily unavailable');
	throw redirect(303, loginRedirect(url));
}
