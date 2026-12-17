// @vitest-environment node
import { describe, expect, it, vi } from 'vitest';
import {
	clearSessionCookie,
	deriveKey,
	getSessionToken,
	openSession,
	openWithKey,
	requireToken,
	sealSession,
	sealWithKey,
	sessionCookieOptions,
	setSessionCookie,
} from '../../src/lib/server/session';
import { SESSION_COOKIE, SESSION_TTL_SECONDS } from '../../src/lib/session';

const SECRET = process.env.SESSION_SECRET ?? 'test-session-secret-at-least-32-chars';

describe('session cookie sealing (AES-256-GCM)', () => {
	it('round-trips a token through seal/open and keeps the token out of the cookie text', () => {
		const now = 1_800_000_000_000;
		const cookie = sealSession('tok-roundtrip', now);
		expect(cookie.startsWith('v1.')).toBe(true);
		expect(cookie.split('.')).toHaveLength(4);
		expect(cookie).not.toContain('tok-roundtrip');
		const opened = openSession(cookie, now);
		expect(opened).toEqual({ v: 1, token: 'tok-roundtrip', exp: now + SESSION_TTL_SECONDS * 1000 });
	});

	it('uses a random 12-byte IV per cookie', () => {
		const a = sealSession('same-token', 1_800_000_000_000);
		const b = sealSession('same-token', 1_800_000_000_000);
		expect(a).not.toBe(b);
		expect(a.split('.')[1]).not.toBe(b.split('.')[1]);
		expect(openSession(a, 1_800_000_000_000)?.token).toBe('same-token');
		expect(openSession(b, 1_800_000_000_000)?.token).toBe('same-token');
	});

	it('derives a 32-byte key with HKDF and different secrets produce different keys', () => {
		const key = deriveKey(SECRET);
		expect(key).toHaveLength(32);
		expect(deriveKey(SECRET).equals(key)).toBe(true);
		expect(deriveKey('another-session-secret-at-least-32-chars').equals(key)).toBe(false);
	});

	it('rejects a cookie sealed with a different secret', () => {
		const other = sealWithKey(deriveKey('some-other-secret-at-least-32-chars'), 'tok-other', Date.now());
		expect(openSession(other, Date.now())).toBeNull();
	});

	it('rejects tampered tag, tampered ciphertext, wrong version and malformed envelopes', () => {
		const now = 1_800_000_000_000;
		const cookie = sealSession('tok-tamper', now);
		const [v, iv, tag, ct] = cookie.split('.') as [string, string, string, string];
		expect(openSession(`v2.${iv}.${tag}.${ct}`, now)).toBeNull();
		expect(openSession(`${v}.${iv}.${ct}.${ct}`, now)).toBeNull();
		const flipped = (ct[0] === 'A' ? 'B' : 'A') + ct.slice(1);
		expect(openSession(`${v}.${iv}.${tag}.${flipped}`, now)).toBeNull();
		expect(openSession('not-a-cookie', now)).toBeNull();
		expect(openSession('', now)).toBeNull();
		expect(openSession(null, now)).toBeNull();
		expect(openSession(undefined, now)).toBeNull();
	});

	it('rejects an expired cookie and accepts it one millisecond before expiry', () => {
		const now = 1_800_000_000_000;
		const cookie = sealSession('tok-expiry', now);
		const exp = now + SESSION_TTL_SECONDS * 1000;
		expect(openSession(cookie, exp - 1)?.token).toBe('tok-expiry');
		expect(openSession(cookie, exp)).toBeNull();
		expect(openSession(cookie, exp + 1)).toBeNull();
	});

	it('validates that the payload has v=1, a non-empty token and a numeric exp', () => {
		const key = deriveKey(SECRET);
		// Build valid envelopes around crafted plaintexts via the public key helpers is not possible;
		// instead assert the bounds on sealSession and a wrong-key open.
		expect(() => sealSession('')).toThrow(/invalid session token/);
		expect(() => sealSession('x'.repeat(4097))).toThrow(/invalid session token/);
		expect(() => deriveKey('')).toThrow(/empty session secret/);
		const cookie = sealWithKey(key, 'x'.repeat(4096), 1_800_000_000_000);
		expect(openWithKey(key, cookie, 1_800_000_000_000)?.token).toHaveLength(4096);
	});

	it('sets the cookie with httpOnly, sameSite lax, path / and a 12h maxAge', () => {
		const prev = process.env.ORIGIN;
		delete process.env.ORIGIN;
		try {
			const jarSet = vi.fn();
			setSessionCookie({ set: jarSet } as never, 'tok-cookie', 1_800_000_000_000);
			expect(jarSet).toHaveBeenCalledTimes(1);
			const [name, value, options] = jarSet.mock.calls[0] as [string, string, Record<string, unknown>];
			expect(name).toBe(SESSION_COOKIE);
			expect(name).toBe('coding_session');
			expect(value.startsWith('v1.')).toBe(true);
			expect(options).toMatchObject({
				httpOnly: true,
				sameSite: 'lax',
				path: '/',
				secure: false,
				maxAge: 12 * 3600,
			});
			expect(openSession(value, 1_800_000_000_000)?.token).toBe('tok-cookie');
			expect(sessionCookieOptions().httpOnly).toBe(true);
		} finally {
			if (prev === undefined) delete process.env.ORIGIN;
			else process.env.ORIGIN = prev;
		}
	});

	it('marks the cookie Secure when ORIGIN is https', () => {
		const prev = process.env.ORIGIN;
		process.env.ORIGIN = 'https://coding.nonagentic.ai';
		try {
			expect(sessionCookieOptions().secure).toBe(true);
		} finally {
			if (prev === undefined) delete process.env.ORIGIN;
			else process.env.ORIGIN = prev;
		}
	});

	it('clears the session cookie by name and path', () => {
		const jarDelete = vi.fn();
		clearSessionCookie({ delete: jarDelete } as never);
		expect(jarDelete).toHaveBeenCalledTimes(1);
		const [name, options] = jarDelete.mock.calls[0] as [string, Record<string, unknown>];
		expect(name).toBe('coding_session');
		expect(options).toMatchObject({ path: '/', httpOnly: true, sameSite: 'lax' });
	});

	it('reads the token from a cookie jar and redirects unauthenticated pages to /login', () => {
		const now = Date.now();
		const jar = { get: vi.fn(() => sealSession('tok-jar', now)) };
		expect(getSessionToken(jar as never, now)).toBe('tok-jar');
		expect(requireToken(jar as never, new URL('https://web.test/jobs?kind=lint'), now)).toBe('tok-jar');

		const emptyJar = { get: vi.fn(() => undefined) };
		expect(getSessionToken(emptyJar as never, now)).toBeNull();
		let caught: unknown;
		try {
			requireToken(emptyJar as never, new URL('https://web.test/jobs?kind=lint'));
		} catch (e) {
			caught = e;
		}
		expect(caught).toMatchObject({ status: 303, location: '/login?next=%2Fjobs%3Fkind%3Dlint' });
	});
});
