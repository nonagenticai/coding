import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { redirect, type Cookies } from '@sveltejs/kit';
import { SESSION_SECRET } from '$app/env/private';
import { SESSION_COOKIE, SESSION_TTL_SECONDS } from '$lib/session';
import { isSecureOrigin } from './origin';

const ENVELOPE_VERSION = 'v1';
const AAD = Buffer.from('coding_session:v1', 'utf8');
const HKDF_SALT = Buffer.from('coding-web', 'utf8');
const HKDF_INFO = Buffer.from('session-v1', 'utf8');
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const MAX_TOKEN_LENGTH = 4096;

export interface SessionPayload {
	v: 1;
	token: string;
	exp: number;
}

export function deriveKey(secret: string): Buffer {
	if (typeof secret !== 'string' || secret.length === 0) throw new Error('empty session secret');
	return Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), HKDF_SALT, HKDF_INFO, KEY_BYTES));
}

// Key cached at module load.
const KEY = deriveKey(SESSION_SECRET);

export function sealWithKey(key: Buffer, token: string, now: number = Date.now()): string {
	if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
		throw new Error('invalid session token');
	}
	const payload: SessionPayload = {
		v: 1,
		token,
		exp: now + SESSION_TTL_SECONDS * 1000,
	};
	const plaintext = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
	const iv = randomBytes(IV_BYTES);
	const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
	cipher.setAAD(AAD);
	const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
	const tag = cipher.getAuthTag();
	return `${ENVELOPE_VERSION}.${iv.toString('base64url')}.${tag.toString('base64url')}.${ciphertext.toString('base64url')}`;
}

export function openWithKey(
	key: Buffer,
	cookie: string | null | undefined,
	now: number = Date.now(),
): SessionPayload | null {
	if (typeof cookie !== 'string' || cookie.length === 0) return null;
	const parts = cookie.split('.');
	if (parts.length !== 4 || parts[0] !== ENVELOPE_VERSION) return null;
	try {
		const iv = Buffer.from(parts[1] ?? '', 'base64url');
		const tag = Buffer.from(parts[2] ?? '', 'base64url');
		const ciphertext = Buffer.from(parts[3] ?? '', 'base64url');
		if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES || ciphertext.length === 0) return null;
		const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
		decipher.setAAD(AAD);
		decipher.setAuthTag(tag);
		const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
		const json = Buffer.from(plaintext, 'base64url').toString('utf8');
		const payload = JSON.parse(json) as Partial<SessionPayload>;
		if (payload.v !== 1) return null;
		if (typeof payload.token !== 'string' || payload.token.length === 0) return null;
		if (payload.token.length > MAX_TOKEN_LENGTH) return null;
		if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= now) return null;
		return { v: 1, token: payload.token, exp: payload.exp };
	} catch {
		return null;
	}
}

export function sealSession(token: string, now: number = Date.now()): string {
	return sealWithKey(KEY, token, now);
}

export function openSession(
	cookie: string | null | undefined,
	now: number = Date.now(),
): SessionPayload | null {
	return openWithKey(KEY, cookie, now);
}

export function getSessionToken(cookies: Pick<Cookies, 'get'>, now: number = Date.now()): string | null {
	return openSession(cookies.get(SESSION_COOKIE), now)?.token ?? null;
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
	cookies: Pick<Cookies, 'set'>,
	token: string,
	now: number = Date.now(),
): void {
	cookies.set(SESSION_COOKIE, sealSession(token, now), sessionCookieOptions());
}

export function clearSessionCookie(cookies: Pick<Cookies, 'delete'>): void {
	const { maxAge: _maxAge, ...opts } = sessionCookieOptions();
	cookies.delete(SESSION_COOKIE, opts);
}

/** Protected page guard: no valid cookie → redirect to /login with a same-origin next path. */
export function requireToken(cookies: Pick<Cookies, 'get'>, url: URL, now: number = Date.now()): string {
	const token = getSessionToken(cookies, now);
	if (!token) throw redirect(303, '/login?next=' + encodeURIComponent(url.pathname + url.search));
	return token;
}
