// @vitest-environment node
import { generateKeyPairSync } from 'node:crypto';
import { SignJWT } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { load as loginLoad } from '../../src/routes/login/+page.server';
import { GET as callbackGet } from '../../src/routes/auth/callback/+server';
import { POST as logoutPost } from '../../src/routes/logout/+server';
import { GET as authLogoutGet } from '../../src/routes/auth/logout/+server';
import { GET as healthzGet } from '../../src/routes/healthz/+server';
import { load as layoutLoad } from '../../src/routes/+layout.server';
import {
	LOGOUT_COOKIE,
	OIDC_TTL_SECONDS,
	ID_COOKIE,
	OIDC_COOKIE,
	SESSION_COOKIE,
} from '../../src/lib/session';
import { authorizeUrl } from '../../src/lib/server/oidc';
import {
	MAX_CHUNK_BYTES,
	getIdToken,
	getSession,
	openLogoutMarker,
	openOidcState,
	sealIdToken,
	sealLogoutMarker,
	sealOidcState,
	sealSession,
	splitSessionCookie,
	type CookieJar,
} from '../../src/lib/server/session';

const ISSUER = 'https://auth.nonagentic.ai/realms/portal';
const TOKEN_URL = `${ISSUER}/protocol/openid-connect/token`;
const JWKS_URL = `${ISSUER}/protocol/openid-connect/certs`;
const ORIGIN = 'https://coding.nonagentic.ai';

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

function sessionChunkKeys(store: Map<string, string>): string[] {
	return [...store.keys()].filter((name) => /^coding_s\d+$/.test(name)).sort();
}

function expectNoSession(store: Map<string, string>) {
	expect(sessionChunkKeys(store)).toEqual([]);
	expect(store.has(SESSION_COOKIE)).toBe(false);
}

function largeSessionInput(now: number) {
	return {
		access_token: 'a'.repeat(3000),
		refresh_token: 'r'.repeat(3000),
		exp: now + 300_000,
		refresh_exp: now + 1800_000,
		user: { sub: 'u1' },
	};
}

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

type Invoked =
	| { kind: 'result'; value: unknown }
	| { kind: 'redirect'; status: number; location: string }
	| { kind: 'error'; error: unknown };

async function invoke(handler: unknown, event: Record<string, unknown>): Promise<Invoked> {
	try {
		const out = (handler as (e: unknown) => unknown)(event);
		const value = out && typeof (out as Promise<unknown>).then === 'function' ? await out : out;
		return { kind: 'result', value };
	} catch (err) {
		if (err && typeof err === 'object' && 'status' in err && 'location' in err) {
			const r = err as { status: number; location: string };
			return { kind: 'redirect', status: r.status, location: r.location };
		}
		return { kind: 'error', error: err };
	}
}

const keyPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicJwk = keyPair.publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
const JWKS = { keys: [{ ...publicJwk, kid: 'route-key', use: 'sig', alg: 'RS256' }] };

async function signIdToken(nonce: string): Promise<string> {
	const nowSec = Math.floor(Date.now() / 1000);
	return new SignJWT({ nonce, name: 'Callback User', email: 'cb@example.com' })
		.setProtectedHeader({ alg: 'RS256', kid: 'route-key', typ: 'JWT' })
		.setIssuer(ISSUER)
		.setAudience('coding-web')
		.setSubject('sub-1')
		.setIssuedAt(nowSec)
		.setExpirationTime(nowSec + 300)
		.sign(keyPair.privateKey);
}

interface StubOptions {
	nonce: string;
	idToken?: string;
	tokenStatus?: number;
	tokenBody?: Record<string, unknown>;
}

async function stubOidcFetch(opts: StubOptions) {
	const idToken = opts.idToken ?? (await signIdToken(opts.nonce));
	const tokenBodies: URLSearchParams[] = [];
	const calls: string[] = [];
	const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = String(input);
		calls.push(url);
		if (url === TOKEN_URL) {
			if (init?.body) tokenBodies.push(new URLSearchParams(String(init.body)));
			return jsonResponse(
				opts.tokenStatus ?? 200,
				opts.tokenBody ?? {
					access_token: 'kc-access-token',
					refresh_token: 'kc-refresh-token',
					id_token: idToken,
					expires_in: 300,
					refresh_expires_in: 1800,
				},
			);
		}
		if (url === JWKS_URL) return jsonResponse(200, JWKS);
		throw new Error(`unexpected fetch: ${url}`);
	});
	vi.stubGlobal('fetch', fetchMock);
	return { fetchMock, idToken, tokenBodies, calls };
}

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe('/login', () => {
	it('sets the OIDC transaction cookie and 303s to Keycloak when signed out', async () => {
		const { jar, store } = makeJar();
		const out = await invoke(loginLoad, {
			cookies: jar,
			url: new URL('https://coding.nonagentic.ai/login?next=%2Fjobs%3Fkind%3Dlint'),
		});
		expect(out.kind).toBe('redirect');
		if (out.kind !== 'redirect') return;
		expect(out.status).toBe(303);
		const url = new URL(out.location);
		expect(url.origin + url.pathname).toBe(`${ISSUER}/protocol/openid-connect/auth`);
		expect(url.searchParams.get('response_type')).toBe('code');
		expect(url.searchParams.get('client_id')).toBe('coding-web');
		expect(url.searchParams.get('redirect_uri')).toBe(`${ORIGIN}/auth/callback`);
		expect(url.searchParams.get('code_challenge_method')).toBe('S256');
		expect(url.searchParams.get('code_challenge')).toBeTruthy();
		const stateCookie = store.get(OIDC_COOKIE);
		expect(stateCookie).toBeTruthy();
		const tx = openOidcState(stateCookie);
		expect(tx?.state).toBe(url.searchParams.get('state'));
		expect(tx?.nonce).toBe(url.searchParams.get('nonce'));
		expect(tx?.next).toBe('/jobs?kind=lint');
		expect(tx?.exp).toBeGreaterThan(Date.now());
		expect(tx?.exp).toBeLessThanOrEqual(Date.now() + OIDC_TTL_SECONDS * 1000 + 1000);
	});

	it('renders the page with error or logged_out state instead of redirecting to Keycloak', async () => {
		const { jar, set } = makeJar();
		const failed = await invoke(loginLoad, {
			cookies: jar,
			url: new URL('https://coding.nonagentic.ai/login?error=auth_failed&next=%2Faccess'),
		});
		expect(failed).toEqual({
			kind: 'result',
			value: { next: '/access', error: 'auth_failed', loggedOut: false },
		});
		const denied = await invoke(loginLoad, {
			cookies: jar,
			url: new URL('https://coding.nonagentic.ai/login?error=keycloak_denied'),
		});
		expect(denied).toEqual({
			kind: 'result',
			value: { next: '/', error: 'keycloak_denied', loggedOut: false },
		});
		const loggedOut = await invoke(loginLoad, {
			cookies: jar,
			url: new URL('https://coding.nonagentic.ai/login?logged_out=1'),
		});
		expect(loggedOut).toEqual({
			kind: 'result',
			value: { next: '/', error: null, loggedOut: true },
		});
		expect(set).not.toHaveBeenCalled();
	});

	it('turns the post-logout landing on /login into the one-shot signed-out page', async () => {
		const {
			jar,
			store,
			delete: del,
		} = makeJar({
			[LOGOUT_COOKIE]: sealLogoutMarker(Date.now()),
		});
		const out = await invoke(loginLoad, {
			cookies: jar,
			url: new URL('https://coding.nonagentic.ai/login'),
		});
		expect(out).toEqual({ kind: 'redirect', status: 303, location: '/login?logged_out=1' });
		expect(openLogoutMarker(store.get(LOGOUT_COOKIE))).toBe(false);
		expect(del).toHaveBeenCalledWith(LOGOUT_COOKIE, expect.objectContaining({ path: '/' }));

		const landed = makeJar({ [LOGOUT_COOKIE]: sealLogoutMarker(Date.now()) });
		const page = await invoke(loginLoad, {
			cookies: landed.jar,
			url: new URL('https://coding.nonagentic.ai/login?logged_out=1'),
		});
		expect(page).toEqual({
			kind: 'result',
			value: { next: '/', error: null, loggedOut: true },
		});
	});

	it('redirects an already signed-in user to a safe same-origin next path', async () => {
		const now = Date.now();
		const cookie = sealSession({
			access_token: 'a',
			refresh_token: 'r',
			exp: now + 300_000,
			refresh_exp: now + 1800_000,
			user: { sub: 'u1' },
		});
		const { jar } = makeJar(seedSession(cookie));
		const out = await invoke(loginLoad, {
			cookies: jar,
			url: new URL('https://coding.nonagentic.ai/login?next=%2Fjobs'),
		});
		expect(out).toEqual({ kind: 'redirect', status: 303, location: '/jobs' });
		const evil = await invoke(loginLoad, {
			cookies: jar,
			url: new URL('https://coding.nonagentic.ai/login?next=%2F%2Fevil.example%2Fx'),
		});
		expect(evil).toEqual({ kind: 'redirect', status: 303, location: '/' });
	});
});

describe('/auth/callback', () => {
	async function validTransaction(next = '/jobs?kind=lint') {
		const { transaction } = authorizeUrl(next, Date.now(), {
			keycloakUrl: 'https://auth.nonagentic.ai',
			realm: 'portal',
			clientId: 'coding-web',
			clientSecret: 'secret',
			scopes: 'openid profile email',
			origin: ORIGIN,
		});
		return transaction;
	}

	it('validates state, exchanges the code, verifies the id token and sets the v2 session', async () => {
		const tx = await validTransaction();
		const { jar, store } = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		const stub = await stubOidcFetch({ nonce: tx.nonce });
		const out = await invoke(callbackGet, {
			cookies: jar,
			url: new URL(`${ORIGIN}/auth/callback?code=code-1&state=${tx.state}`),
		});
		expect(out).toEqual({ kind: 'redirect', status: 303, location: '/jobs?kind=lint' });
		const tokenBody = stub.tokenBodies[0];
		expect(tokenBody?.get('grant_type')).toBe('authorization_code');
		expect(tokenBody?.get('code')).toBe('code-1');
		expect(tokenBody?.get('code_verifier')).toBe(tx.code_verifier);
		expect(tokenBody?.get('redirect_uri')).toBe(`${ORIGIN}/auth/callback`);
		expect(tokenBody?.get('client_id')).toBe('coding-web');
		expect(tokenBody?.get('client_secret')).toBe('test-keycloak-client-secret-at-least-32-chars');

		expect(store.has(SESSION_COOKIE)).toBe(false);
		const chunkNames = sessionChunkKeys(store);
		expect(chunkNames.length).toBeGreaterThanOrEqual(1);
		const sessionChunk = store.get(chunkNames[0]!);
		expect(sessionChunk).toMatch(/^\d+\.\d+\.v2\./);
		expect(sessionChunk).not.toContain('kc-access-token');
		const session = getSession(jar);
		expect(session).toBeTruthy();
		expect(session?.access_token).toBe('kc-access-token');
		expect(session?.refresh_token).toBe('kc-refresh-token');
		expect(session?.user).toEqual({
			sub: 'sub-1',
			name: 'Callback User',
			email: 'cb@example.com',
		});
		expect(session?.refresh_exp).toBeGreaterThan(Date.now());
		expect(store.has(OIDC_COOKIE)).toBe(false);
		expect(getIdToken(jar)).toBe(stub.idToken);
	});

	it('stores a >3800-byte Keycloak token pair across multiple valid-size chunk cookies', async () => {
		const tx = await validTransaction();
		const { jar, store } = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		const access = 'a'.repeat(3000);
		const refresh = 'r'.repeat(3000);
		await stubOidcFetch({
			nonce: tx.nonce,
			tokenBody: {
				access_token: access,
				refresh_token: refresh,
				id_token: await signIdToken(tx.nonce),
				expires_in: 300,
				refresh_expires_in: 1800,
			},
		});
		const out = await invoke(callbackGet, {
			cookies: jar,
			url: new URL(`${ORIGIN}/auth/callback?code=c&state=${tx.state}`),
		});
		expect(out).toEqual({ kind: 'redirect', status: 303, location: '/jobs?kind=lint' });
		expect(store.has(SESSION_COOKIE)).toBe(false);
		const chunkNames = sessionChunkKeys(store);
		expect(chunkNames.length).toBeGreaterThan(1);
		expect(chunkNames).toEqual(chunkNames.map((_, i) => `coding_s${i}`));
		for (const name of chunkNames) {
			const value = store.get(name) ?? '';
			expect(value).toMatch(/^\d+\.\d+\./);
			expect(Buffer.byteLength(value, 'utf8')).toBeLessThanOrEqual(MAX_CHUNK_BYTES);
			expect(Buffer.byteLength(name) + Buffer.byteLength(value)).toBeLessThan(4096);
			expect(value).not.toContain(access);
			expect(value).not.toContain(refresh);
		}
		const session = getSession(jar);
		expect(session?.access_token).toBe(access);
		expect(session?.refresh_token).toBe(refresh);
		expect(store.has(OIDC_COOKIE)).toBe(false);
	});

	it('rejects a missing or tampered state cookie without creating a session', async () => {
		const tx = await validTransaction();
		const missing = await invoke(callbackGet, {
			cookies: makeJar().jar,
			url: new URL(`${ORIGIN}/auth/callback?code=c&state=${tx.state}`),
		});
		expect(missing).toEqual({
			kind: 'redirect',
			status: 303,
			location: '/login?error=auth_failed',
		});

		const { jar, store } = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		const tampered = await invoke(callbackGet, {
			cookies: jar,
			url: new URL(`${ORIGIN}/auth/callback?code=c&state=${tx.state}tampered`),
		});
		expect(tampered).toEqual({
			kind: 'redirect',
			status: 303,
			location: '/login?error=auth_failed',
		});
		expectNoSession(store);
		expect(store.has(OIDC_COOKIE)).toBe(false);
	});

	it('maps a Keycloak error param on a valid transaction to keycloak_denied', async () => {
		const tx = await validTransaction();
		const { jar, store } = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		const out = await invoke(callbackGet, {
			cookies: jar,
			url: new URL(`${ORIGIN}/auth/callback?error=access_denied&state=${tx.state}`),
		});
		expect(out).toEqual({
			kind: 'redirect',
			status: 303,
			location: '/login?error=keycloak_denied',
		});
		expectNoSession(store);
		expect(store.has(OIDC_COOKIE)).toBe(false);
	});

	it('fails auth when the code is missing or the token exchange fails', async () => {
		const tx = await validTransaction();
		const noCode = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		const noCodeOut = await invoke(callbackGet, {
			cookies: noCode.jar,
			url: new URL(`${ORIGIN}/auth/callback?state=${tx.state}`),
		});
		expect(noCodeOut).toEqual({
			kind: 'redirect',
			status: 303,
			location: '/login?error=auth_failed',
		});
		expectNoSession(noCode.store);

		const { jar, store } = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => jsonResponse(400, { error: 'invalid_grant' })),
		);
		const out = await invoke(callbackGet, {
			cookies: jar,
			url: new URL(`${ORIGIN}/auth/callback?code=c&state=${tx.state}`),
		});
		expect(out).toEqual({
			kind: 'redirect',
			status: 303,
			location: '/login?error=auth_failed',
		});
		expectNoSession(store);
		expect(store.has(OIDC_COOKIE)).toBe(false);
	});

	it('rejects an id token with the wrong nonce and logs no token material', async () => {
		const tx = await validTransaction();
		const { jar, store } = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		await stubOidcFetch({ nonce: 'different-nonce' });
		const log = vi.spyOn(console, 'error').mockImplementation(() => {});
		const out = await invoke(callbackGet, {
			cookies: jar,
			url: new URL(`${ORIGIN}/auth/callback?code=c&state=${tx.state}`),
		});
		expect(out).toEqual({
			kind: 'redirect',
			status: 303,
			location: '/login?error=auth_failed',
		});
		expectNoSession(store);
		expect(log).toHaveBeenCalled();
		expect(JSON.stringify(log.mock.calls)).not.toContain('kc-access-token');
		expect(JSON.stringify(log.mock.calls)).not.toContain('eyJ');
	});

	it('fails loudly with only the byte count when the sealed session exceeds the cookie cap', async () => {
		const tx = await validTransaction();
		const { jar, store } = makeJar({ [OIDC_COOKIE]: sealOidcState(tx) });
		// 8192-char non-ASCII tokens pass token validation but exceed the 24 KiB session cap.
		const huge = 'é'.repeat(8192);
		await stubOidcFetch({
			nonce: tx.nonce,
			tokenBody: {
				access_token: huge,
				refresh_token: huge,
				id_token: await signIdToken(tx.nonce),
				expires_in: 300,
			},
		});
		const log = vi.spyOn(console, 'error').mockImplementation(() => {});
		const out = await invoke(callbackGet, {
			cookies: jar,
			url: new URL(`${ORIGIN}/auth/callback?code=c&state=${tx.state}`),
		});
		expect(out).toEqual({
			kind: 'redirect',
			status: 303,
			location: '/login?error=auth_failed',
		});
		expectNoSession(store);
		expect(store.has(OIDC_COOKIE)).toBe(false);
		const logged = log.mock.calls.map((c) => c.join(' ')).join('\n');
		expect(logged).toMatch(/session cookie too large: \d+ bytes/);
		expect(logged).not.toContain(huge);
		expect(logged).not.toContain('é'.repeat(100));
	});
});

describe('/logout and /auth/logout', () => {
	it('POST /logout (same origin) clears cookies and returns an end-session interstitial', async () => {
		const idToken = 'id-token-for-hint';
		const now = Date.now();
		const sealed = sealSession(largeSessionInput(now));
		const chunks = splitSessionCookie(sealed);
		expect(chunks.length).toBeGreaterThan(1);
		const {
			jar,
			store,
			delete: del,
		} = makeJar({
			...seedSession(sealed),
			[SESSION_COOKIE]: 'legacy',
			[ID_COOKIE]: sealIdToken(idToken, now),
		});
		const request = new Request(`${ORIGIN}/logout`, {
			method: 'POST',
			headers: { origin: ORIGIN, 'sec-fetch-site': 'same-origin' },
		});
		const out = await invoke(logoutPost, {
			request,
			cookies: jar,
			url: new URL(`${ORIGIN}/logout`),
		});
		expect(out.kind).toBe('result');
		if (out.kind !== 'result') return;
		const res = out.value as Response;
		expect(res.status).toBe(200);
		expect(res.headers.get('content-type')).toBe('text/html; charset=utf-8');
		const html = await res.text();
		const match = /<meta http-equiv="refresh" content="0;url=([^"]+)"/.exec(html);
		expect(match).toBeTruthy();
		const decoded = (match?.[1] ?? '').replaceAll('&amp;', '&');
		const url = new URL(decoded);
		expect(url.origin + url.pathname).toBe(`${ISSUER}/protocol/openid-connect/logout`);
		expect(url.searchParams.get('client_id')).toBe('coding-web');
		expect(url.searchParams.get('post_logout_redirect_uri')).toBe(`${ORIGIN}/login`);
		expect(url.searchParams.get('id_token_hint')).toBe(idToken);
		expect(html).toContain('Continue to sign out');
		for (const chunk of chunks) {
			expect(del).toHaveBeenCalledWith(chunk.name, expect.objectContaining({ path: '/' }));
		}
		expect(del).toHaveBeenCalledWith(SESSION_COOKIE, expect.objectContaining({ path: '/' }));
		expect(del).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
		expect(del).toHaveBeenCalledWith(OIDC_COOKIE, expect.objectContaining({ path: '/' }));
		expect(openLogoutMarker(store.get(LOGOUT_COOKIE))).toBe(true);
	});

	it('POST /logout refuses cross-origin requests without clearing cookies', async () => {
		const { jar, delete: del } = makeJar();
		const request = new Request(`${ORIGIN}/logout`, {
			method: 'POST',
			headers: { origin: 'https://evil.example', 'sec-fetch-site': 'same-origin' },
		});
		const out = await invoke(logoutPost, {
			request,
			cookies: jar,
			url: new URL(`${ORIGIN}/logout`),
		});
		expect(out.kind).toBe('result');
		if (out.kind !== 'result') return;
		const res = out.value as Response;
		expect(res.status).toBe(403);
		expect(await res.json()).toEqual({
			error: { code: 'forbidden', message: 'Cross-origin request refused', retryable: false },
		});
		expect(del).not.toHaveBeenCalled();
	});

	it('GET /auth/logout 303s to Keycloak end-session with id_token_hint when available', async () => {
		const now = Date.now();
		const idToken = 'id-token-for-hint';
		const sealed = sealSession(largeSessionInput(now));
		const chunks = splitSessionCookie(sealed);
		expect(chunks.length).toBeGreaterThan(1);
		const {
			jar,
			store,
			delete: del,
		} = makeJar({
			...seedSession(sealed),
			[ID_COOKIE]: sealIdToken(idToken, now),
		});
		const out = await invoke(authLogoutGet, { cookies: jar });
		expect(out.kind).toBe('redirect');
		if (out.kind !== 'redirect') return;
		expect(out.status).toBe(303);
		const url = new URL(out.location);
		expect(url.origin + url.pathname).toBe(`${ISSUER}/protocol/openid-connect/logout`);
		expect(url.searchParams.get('client_id')).toBe('coding-web');
		expect(url.searchParams.get('post_logout_redirect_uri')).toBe(`${ORIGIN}/login`);
		expect(url.searchParams.get('id_token_hint')).toBe(idToken);
		expect(openLogoutMarker(store.get(LOGOUT_COOKIE))).toBe(true);
		expect(del).toHaveBeenCalledWith(ID_COOKIE, expect.objectContaining({ path: '/' }));
		for (const chunk of chunks) {
			expect(del).toHaveBeenCalledWith(chunk.name, expect.objectContaining({ path: '/' }));
		}
	});

	it('GET /auth/logout omits id_token_hint when no id cookie is present', async () => {
		const { jar } = makeJar();
		const out = await invoke(authLogoutGet, { cookies: jar });
		expect(out.kind).toBe('redirect');
		if (out.kind !== 'redirect') return;
		const url = new URL(out.location);
		expect(url.searchParams.get('id_token_hint')).toBeNull();
		expect(url.searchParams.get('client_id')).toBe('coding-web');
	});
});

describe('/healthz and layout', () => {
	it('GET /healthz answers 200 ok without authentication', async () => {
		const out = await invoke(healthzGet, {});
		expect(out.kind).toBe('result');
		if (out.kind !== 'result') return;
		const res = out.value as Response;
		expect(res.status).toBe(200);
		expect(await res.text()).toBe('ok');
	});

	it('layout returns signedIn/user from the session without any upstream call', async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		const empty = await invoke(layoutLoad, { cookies: makeJar().jar });
		expect(empty).toEqual({ kind: 'result', value: { signedIn: false, user: null } });

		const now = Date.now();
		const cookie = sealSession({
			access_token: 'a',
			refresh_token: 'r',
			exp: now + 300_000,
			refresh_exp: now + 1800_000,
			user: { sub: 'u1', name: 'Ada Lovelace', email: 'ada@example.com' },
		});
		const { jar } = makeJar(seedSession(cookie));
		const signedIn = await invoke(layoutLoad, { cookies: jar });
		expect(signedIn).toEqual({
			kind: 'result',
			value: {
				signedIn: true,
				user: { name: 'Ada Lovelace', email: 'ada@example.com' },
			},
		});
		const anonymous = await invoke(layoutLoad, {
			cookies: makeJar(
				seedSession(
					sealSession({
						access_token: 'a',
						refresh_token: 'r',
						exp: now + 300_000,
						refresh_exp: now + 1800_000,
						user: { sub: 'only-sub' },
					}),
				),
			).jar,
		});
		expect(anonymous).toEqual({
			kind: 'result',
			value: { signedIn: true, user: { name: null, email: null } },
		});
		expect(fetchMock).not.toHaveBeenCalled();
	});
});
