// @vitest-environment node
import { describe, expect, it, vi } from 'vitest';
import {
	MAX_SEALED_BYTES,
	REFRESH_SKEW_MS,
	SealedSizeError,
	clearIdTokenCookie,
	clearLogoutMarkerCookie,
	clearOidcCookie,
	clearSessionCookie,
	deriveKey,
	ensureFreshSession,
	getIdToken,
	getSession,
	openEnvelope,
	openLogoutMarker,
	openOidcState,
	openSession,
	requireSession,
	sealEnvelope,
	sealIdToken,
	sealLogoutMarker,
	sealOidcState,
	sealSession,
	sessionCookieOptions,
	sessionKey,
	setIdTokenCookie,
	setLogoutMarkerCookie,
	setOidcCookie,
	setSessionCookie,
	type CookieJar,
	type SessionInput,
} from '../../src/lib/server/session';
import {
	ID_COOKIE,
	LOGOUT_COOKIE,
	OIDC_COOKIE,
	SESSION_COOKIE,
	SESSION_TTL_SECONDS,
} from '../../src/lib/session';

const SECRET = process.env.SESSION_SECRET ?? 'test-session-secret-at-least-32-chars';
const NOW = 1_800_000_000_000;

function sessionInput(overrides: Partial<SessionInput> = {}): SessionInput {
	return {
		access_token: 'access-token-1',
		refresh_token: 'refresh-token-1',
		exp: NOW + 300_000,
		refresh_exp: NOW + 1800_000,
		user: { sub: 'user-1', name: 'Test User', email: 'test@example.com' },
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
	const jar: CookieJar = {
		get: (name: string) => store.get(name),
		set,
		delete: del,
	} as unknown as CookieJar;
	return { jar, store, set, del };
}

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

function tokenResponse(overrides: Record<string, unknown> = {}): Response {
	return jsonResponse(200, {
		access_token: 'new-access-token',
		refresh_token: 'new-refresh-token',
		expires_in: 300,
		refresh_expires_in: 1800,
		...overrides,
	});
}

describe('session cookie sealing (AES-256-GCM, v2)', () => {
	it('round-trips the v2 payload and keeps tokens out of the cookie text', () => {
		const input = sessionInput();
		const cookie = sealSession(input);
		expect(cookie.startsWith('v2.')).toBe(true);
		expect(cookie.split('.')).toHaveLength(4);
		expect(cookie).not.toContain(input.access_token);
		expect(cookie).not.toContain(input.refresh_token);
		const opened = openSession(cookie, NOW);
		expect(opened).toEqual({
			v: 2,
			access_token: input.access_token,
			refresh_token: input.refresh_token,
			exp: input.exp,
			refresh_exp: input.refresh_exp,
			user: input.user,
		});
	});

	it('uses a random 12-byte IV per cookie', () => {
		const a = sealSession(sessionInput());
		const b = sealSession(sessionInput());
		expect(a).not.toBe(b);
		expect(a.split('.')[1]).not.toBe(b.split('.')[1]);
		expect(openSession(a, NOW)?.access_token).toBe('access-token-1');
		expect(openSession(b, NOW)?.access_token).toBe('access-token-1');
	});

	it('derives a 32-byte key with HKDF and different secrets produce different keys', () => {
		const key = deriveKey(SECRET);
		expect(key).toHaveLength(32);
		expect(deriveKey(SECRET).equals(key)).toBe(true);
		expect(deriveKey('another-session-secret-at-least-32-chars').equals(key)).toBe(false);
		expect(() => deriveKey('')).toThrow(/empty session secret/);
	});

	it('rejects a cookie sealed with a different key or a different AAD', () => {
		const other = sealEnvelope(deriveKey('some-other-secret-at-least-32-chars'), 'coding_session:v2', {
			v: 2,
		});
		expect(openSession(other, NOW)).toBeNull();
		// Same key, wrong AAD (e.g. an OIDC state cookie replayed as a session).
		const wrongAad = sealEnvelope(sessionKey(), 'coding_oidc:v1', {
			...sessionInput(),
			v: 2,
		});
		expect(openSession(wrongAad, NOW)).toBeNull();
	});

	it('rejects tampered tag, tampered ciphertext, wrong version and malformed envelopes', () => {
		const cookie = sealSession(sessionInput());
		const [v, iv, tag, ct] = cookie.split('.') as [string, string, string, string];
		expect(openSession(`v1.${iv}.${tag}.${ct}`, NOW)).toBeNull();
		expect(openSession('v1.a.b.c', NOW)).toBeNull();
		expect(openSession(`${v}.${iv}.${ct}.${ct}`, NOW)).toBeNull();
		const flipped = (ct[0] === 'A' ? 'B' : 'A') + ct.slice(1);
		expect(openSession(`${v}.${iv}.${tag}.${flipped}`, NOW)).toBeNull();
		expect(openSession('not-a-cookie', NOW)).toBeNull();
		expect(openSession('', NOW)).toBeNull();
		expect(openSession(null, NOW)).toBeNull();
		expect(openSession(undefined, NOW)).toBeNull();
	});

	it('rejects v1 licence-token payloads and malformed v2 payloads', () => {
		const key = sessionKey();
		// Old shape: { v: 1, token, exp } sealed under the v1 AAD.
		const oldV1 = sealEnvelope(key, 'coding_session:v1', {
			v: 1,
			token: 'licence-token',
			exp: NOW + 1000,
		});
		expect(openSession(oldV1, NOW)).toBeNull();
		// v1 shape under the v2 AAD is still rejected by payload validation.
		expect(
			openSession(sealEnvelope(key, 'coding_session:v2', { v: 1, token: 'x', exp: NOW }), NOW),
		).toBeNull();
		expect(openSession(sealEnvelope(key, 'coding_session:v2', { ...sessionInput(), v: 1 }), NOW)).toBeNull();
		expect(
			openSession(
				sealEnvelope(key, 'coding_session:v2', {
					v: 2,
					access_token: '',
					refresh_token: 'r',
					exp: NOW,
					user: { sub: 's' },
				}),
				NOW,
			),
		).toBeNull();
		expect(
			openSession(
				sealEnvelope(key, 'coding_session:v2', {
					v: 2,
					access_token: 'a',
					refresh_token: 'r',
					exp: NOW,
					user: { sub: '' },
				}),
				NOW,
			),
		).toBeNull();
		expect(
			openSession(
				sealEnvelope(key, 'coding_session:v2', {
					v: 2,
					access_token: 'a',
					refresh_token: 'r',
					exp: NOW,
					user: 'bad',
				}),
				NOW,
			),
		).toBeNull();
	});

	it('rejects a session whose refresh token expiry has passed but keeps an expired access token for refresh', () => {
		const accessExpired = sealSession(sessionInput({ exp: NOW - 5_000, refresh_exp: NOW + 1_000 }));
		// Access token expiry is what refresh handles; the cookie still opens.
		expect(openSession(accessExpired, NOW)?.access_token).toBe('access-token-1');
		expect(openSession(accessExpired, NOW + 1_000)).toBeNull();
		expect(openSession(accessExpired, NOW + 1_001)).toBeNull();

		const noRefreshExp = sealSession(sessionInput({ exp: NOW - 5_000, refresh_exp: undefined }));
		expect(openSession(noRefreshExp, NOW)?.access_token).toBe('access-token-1');
	});

	it('enforces a sealed-value byte cap and reports only the byte count', () => {
		const huge = sessionInput({
			access_token: 'a'.repeat(4000),
			refresh_token: 'r'.repeat(4000),
		});
		let caught: unknown;
		try {
			sealSession(huge);
		} catch (err) {
			caught = err;
		}
		expect(caught).toBeInstanceOf(SealedSizeError);
		const sizeErr = caught as SealedSizeError;
		expect(sizeErr.bytes).toBeGreaterThan(MAX_SEALED_BYTES);
		expect(sizeErr.limit).toBe(MAX_SEALED_BYTES);
		expect(sizeErr.message).toContain(String(sizeErr.bytes));
		expect(sizeErr.message).not.toContain('a'.repeat(100));
		expect(sizeErr.message).not.toContain('r'.repeat(100));

		// Oversized cookie strings are rejected on open without attempting decryption.
		expect(openEnvelope(sessionKey(), 'coding_session:v2', 'v2.' + 'x'.repeat(MAX_SEALED_BYTES))).toBeNull();
	});

	it('validates token and user bounds on seal', () => {
		expect(() => sealSession(sessionInput({ access_token: '' }))).toThrow(/invalid session tokens/);
		expect(() => sealSession(sessionInput({ refresh_token: 'x'.repeat(8193) }))).toThrow(
			/invalid session tokens/,
		);
		expect(() => sealSession(sessionInput({ exp: Number.NaN }))).toThrow(/invalid session expiry/);
		expect(() => sealSession(sessionInput({ refresh_exp: 0 }))).toThrow(/invalid refresh expiry/);
		expect(() => sealSession(sessionInput({ user: { sub: '' } }))).toThrow(/invalid session user/);
	});

	it('sets the cookie with httpOnly, sameSite lax, path / and a 12h maxAge', () => {
		const prev = process.env.ORIGIN;
		delete process.env.ORIGIN;
		try {
			const { jar, set, store } = makeJar();
			setSessionCookie(jar, sessionInput());
			expect(set).toHaveBeenCalledTimes(1);
			const [name, value, options] = set.mock.calls[0] as unknown as [
				string,
				string,
				Record<string, unknown>,
			];
			expect(name).toBe(SESSION_COOKIE);
			expect(name).toBe('coding_session');
			expect(value.startsWith('v2.')).toBe(true);
			expect(options).toMatchObject({
				httpOnly: true,
				sameSite: 'lax',
				path: '/',
				secure: false,
				maxAge: SESSION_TTL_SECONDS,
			});
			expect(sessionCookieOptions().httpOnly).toBe(true);
			expect(openSession(store.get(SESSION_COOKIE), NOW)?.user.name).toBe('Test User');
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

	it('clears session, OIDC and id cookies by name and path', () => {
		const { jar, del } = makeJar();
		clearSessionCookie(jar);
		clearOidcCookie(jar);
		clearIdTokenCookie(jar);
		expect(del).toHaveBeenCalledTimes(3);
		expect(del).toHaveBeenNthCalledWith(
			1,
			SESSION_COOKIE,
			expect.objectContaining({ path: '/', httpOnly: true, sameSite: 'lax' }),
		);
		expect(del).toHaveBeenNthCalledWith(2, OIDC_COOKIE, expect.objectContaining({ path: '/' }));
		expect(del).toHaveBeenNthCalledWith(3, ID_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('seals and expires the short-lived post-logout marker cookie', () => {
		const { jar, store, del } = makeJar();
		setLogoutMarkerCookie(jar, NOW);
		expect(store.get(LOGOUT_COOKIE)?.startsWith('v2.')).toBe(true);
		expect(openLogoutMarker(store.get(LOGOUT_COOKIE), NOW)).toBe(true);
		expect(openLogoutMarker(store.get(LOGOUT_COOKIE), NOW + 120_000)).toBe(false);
		expect(sealLogoutMarker(NOW)).not.toContain(':');
		openLogoutMarker('garbage', NOW);
		clearLogoutMarkerCookie(jar);
		expect(del).toHaveBeenCalledWith(LOGOUT_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('seals and opens the optional id token cookie with expiry and size cap', () => {
		const { jar, store, del } = makeJar();
		setIdTokenCookie(jar, 'id-token-value', NOW);
		const sealed = store.get(ID_COOKIE);
		expect(sealed?.startsWith('v2.')).toBe(true);
		expect(sealed).not.toContain('id-token-value');
		expect(getIdToken(jar, NOW)).toBe('id-token-value');
		expect(getIdToken(jar, NOW + SESSION_TTL_SECONDS * 1000)).toBeNull();
		expect(() => sealIdToken('x'.repeat(9000), NOW)).toThrow(/invalid id token/);
		clearIdTokenCookie(jar);
		expect(del).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
	});
});

describe('OIDC state cookie', () => {
	it('seals, opens and expires the transaction payload with its own AAD', () => {
		const { jar, store, set, del } = makeJar();
		const tx = {
			state: 'state-1',
			nonce: 'nonce-1',
			code_verifier: 'v'.repeat(64),
			next: '/jobs?kind=lint',
			exp: NOW + 600_000,
		};
		setOidcCookie(jar, tx);
		expect(set).toHaveBeenCalledWith(
			OIDC_COOKIE,
			expect.stringMatching(/^v2\./),
			expect.objectContaining({
				httpOnly: true,
				sameSite: 'lax',
				path: '/',
				maxAge: 600,
			}),
		);
		expect(store.get(OIDC_COOKIE)).not.toContain('state-1');
		expect(openOidcState(store.get(OIDC_COOKIE), NOW)).toEqual(tx);
		expect(openOidcState(store.get(OIDC_COOKIE), NOW + 600_000)).toBeNull();
		expect(openOidcState(store.get(OIDC_COOKIE), NOW + 600_001)).toBeNull();
		// A session cookie cannot be replayed as a transaction cookie.
		expect(openOidcState(sealSession(sessionInput()), NOW)).toBeNull();
		expect(sealOidcState(tx)).toBeTruthy();
		clearOidcCookie(jar);
		expect(del).toHaveBeenCalledWith(OIDC_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('validates the transaction fields and sanitises next', () => {
		const good = {
			state: 's',
			nonce: 'n',
			code_verifier: 'v'.repeat(64),
			next: '//evil.example/x',
			exp: NOW + 1000,
		};
		expect(openOidcState(sealOidcState(good), NOW)?.next).toBe('/');
		expect(openOidcState(sealOidcState({ ...good, code_verifier: 'short' }), NOW)).toBeNull();
	});
});

describe('refresh skew and cookie-aware session helpers', () => {
	it('refreshes only when less than 60 seconds remain (boundary)', async () => {
		const tokenFetch = vi.fn(async () => tokenResponse());
		const exact = makeJar({
			[SESSION_COOKIE]: sealSession(
				sessionInput({ exp: NOW + REFRESH_SKEW_MS, refresh_exp: NOW + 1800_000 }),
			),
		});
		const noRefresh = await ensureFreshSession(exact.jar, NOW, tokenFetch as unknown as typeof fetch);
		expect(noRefresh?.access_token).toBe('access-token-1');
		expect(tokenFetch).not.toHaveBeenCalled();
		expect(exact.set).not.toHaveBeenCalled();

		const near = makeJar({
			[SESSION_COOKIE]: sealSession(
				sessionInput({ exp: NOW + REFRESH_SKEW_MS - 1, refresh_exp: NOW + 1800_000 }),
			),
		});
		const refreshed = await ensureFreshSession(near.jar, NOW, tokenFetch as unknown as typeof fetch);
		expect(tokenFetch).toHaveBeenCalledTimes(1);
		const [url, init] = tokenFetch.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toBe('https://auth.nonagentic.ai/realms/portal/protocol/openid-connect/token');
		expect(init.method).toBe('POST');
		const body = new URLSearchParams(String(init.body));
		expect(body.get('grant_type')).toBe('refresh_token');
		expect(body.get('refresh_token')).toBe('refresh-token-1');
		expect(body.get('client_id')).toBe('coding-web');
		expect(body.get('client_secret')).toBe('test-keycloak-client-secret-at-least-32-chars');
		expect(refreshed?.access_token).toBe('new-access-token');
		expect(refreshed?.refresh_token).toBe('new-refresh-token');
		expect(refreshed?.exp).toBe(NOW + 300_000);
		expect(refreshed?.refresh_exp).toBe(NOW + 1800_000);
		expect(refreshed?.user).toEqual(sessionInput().user);
		expect(near.set).toHaveBeenCalledTimes(1);
		const [name, value, options] = near.set.mock.calls[0] as unknown as [
			string,
			string,
			Record<string, unknown>,
		];
		expect(name).toBe(SESSION_COOKIE);
		expect(value.startsWith('v2.')).toBe(true);
		expect(options).toMatchObject({ httpOnly: true, sameSite: 'lax', path: '/' });
		expect(openSession(near.store.get(SESSION_COOKIE), NOW)?.access_token).toBe('new-access-token');
	});

	it('returns null for a missing cookie without calling the token endpoint', async () => {
		const tokenFetch = vi.fn();
		const { jar } = makeJar();
		expect(await ensureFreshSession(jar, NOW, tokenFetch as unknown as typeof fetch)).toBeNull();
		expect(tokenFetch).not.toHaveBeenCalled();
	});

	it('clears the session and id cookies on invalid_grant', async () => {
		const tokenFetch = vi.fn(async () =>
			jsonResponse(400, { error: 'invalid_grant', error_description: 'Invalid refresh token' }),
		);
		const { jar, del } = makeJar({
			[SESSION_COOKIE]: sealSession(sessionInput({ exp: NOW - 1_000, refresh_exp: NOW + 1800_000 })),
			[ID_COOKIE]: sealIdToken('id-token', NOW),
		});
		expect(await ensureFreshSession(jar, NOW, tokenFetch as unknown as typeof fetch)).toBeNull();
		expect(del).toHaveBeenCalledWith(SESSION_COOKIE, expect.objectContaining({ path: '/' }));
		expect(del).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('treats 401 from the token endpoint as invalid_grant', async () => {
		const tokenFetch = vi.fn(async () => jsonResponse(401, { error: 'invalid_client' }));
		const { jar, del } = makeJar({
			[SESSION_COOKIE]: sealSession(sessionInput({ exp: NOW + 1000 })),
		});
		expect(await ensureFreshSession(jar, NOW, tokenFetch as unknown as typeof fetch)).toBeNull();
		expect(del).toHaveBeenCalledWith(SESSION_COOKIE, expect.objectContaining({ path: '/' }));
	});

	it('keeps the cookie and continues with a valid access token when refresh is unavailable', async () => {
		const tokenFetch = vi.fn(async () => jsonResponse(503, { error: 'temporarily_unavailable' }));
		const { jar, del } = makeJar({
			[SESSION_COOKIE]: sealSession(sessionInput({ exp: NOW + 30_000, refresh_exp: NOW + 1800_000 })),
		});
		const session = await ensureFreshSession(jar, NOW, tokenFetch as unknown as typeof fetch);
		expect(tokenFetch).toHaveBeenCalledTimes(1);
		expect(session?.access_token).toBe('access-token-1');
		expect(del).not.toHaveBeenCalled();
	});

	it('returns null and keeps the cookie when refresh is unavailable and the token is expired', async () => {
		const tokenFetch = vi.fn(async () => {
			throw new TypeError('connect failed');
		});
		const { jar, del } = makeJar({
			[SESSION_COOKIE]: sealSession(sessionInput({ exp: NOW - 1, refresh_exp: NOW + 1800_000 })),
		});
		expect(await ensureFreshSession(jar, NOW, tokenFetch as unknown as typeof fetch)).toBeNull();
		expect(del).not.toHaveBeenCalled();
	});

	it('reads the session from the cookie jar', () => {
		const { jar } = makeJar({ [SESSION_COOKIE]: sealSession(sessionInput()) });
		expect(getSession(jar, NOW)?.user.email).toBe('test@example.com');
		const empty = makeJar();
		expect(getSession(empty.jar, NOW)).toBeNull();
	});

	it('requireSession returns a valid session or redirects to /login with next', async () => {
		const valid = makeJar({ [SESSION_COOKIE]: sealSession(sessionInput()) });
		const session = await requireSession(
			valid.jar,
			new URL('https://web.test/jobs?kind=lint'),
			vi.fn() as unknown as typeof fetch,
		);
		expect(session.access_token).toBe('access-token-1');

		const empty = makeJar();
		let caught: unknown;
		try {
			await requireSession(
				empty.jar,
				new URL('https://web.test/jobs?kind=lint'),
				vi.fn() as unknown as typeof fetch,
			);
		} catch (err) {
			caught = err;
		}
		expect(caught).toMatchObject({ status: 303, location: '/login?next=%2Fjobs%3Fkind%3Dlint' });
	});

	it('requireSession redirects when refresh is invalid_grant and throws 503 when auth is unavailable', async () => {
		const realNow = Date.now();
		const invalid = makeJar({
			[SESSION_COOKIE]: sealSession(sessionInput({ exp: realNow - 1000, refresh_exp: realNow + 1800_000 })),
		});
		const invalidFetch = vi.fn(async () => jsonResponse(400, { error: 'invalid_grant' }));
		let caught: unknown;
		try {
			await requireSession(
				invalid.jar,
				new URL('https://web.test/jobs'),
				invalidFetch as unknown as typeof fetch,
			);
		} catch (err) {
			caught = err;
		}
		expect(caught).toMatchObject({ status: 303, location: '/login?next=%2Fjobs' });
		expect(invalid.del).toHaveBeenCalledWith(SESSION_COOKIE, expect.objectContaining({ path: '/' }));

		// The cookie was issued with exp in the past relative to the real clock.
		const unavailable = makeJar({
			[SESSION_COOKIE]: sealSession(sessionInput({ exp: realNow - 1000, refresh_exp: realNow + 1800_000 })),
		});
		const downFetch = vi.fn(async () => {
			throw new TypeError('network down');
		});
		let caught503: unknown;
		try {
			await requireSession(
				unavailable.jar,
				new URL('https://web.test/jobs'),
				downFetch as unknown as typeof fetch,
			);
		} catch (err) {
			caught503 = err;
		}
		expect(caught503).toMatchObject({ status: 503 });
		expect(unavailable.del).not.toHaveBeenCalled();
	});
});
