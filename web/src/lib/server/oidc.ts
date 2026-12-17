// Server-side OpenID Connect (Authorization Code + PKCE S256) for the coding console.
//
// The browser only ever performs top-level navigations to Keycloak (`/login` -> 303 authorize,
// `/auth/logout` -> 303 end-session). Token exchange, refresh and JWKS/ID-token verification
// happen here, server-to-server, so no token or Keycloak endpoint is exposed to browser JS.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createRemoteJWKSet, customFetch, jwtVerify, type JWTVerifyGetKey } from 'jose';
import {
	KEYCLOAK_CLIENT_SECRET,
	KEYCLOAK_SCOPES,
	PUBLIC_KEYCLOAK_CLIENT_ID,
	PUBLIC_KEYCLOAK_REALM,
	PUBLIC_KEYCLOAK_URL,
} from '$app/env/private';
import { appOrigin } from './origin';

const TOKEN_TIMEOUT_MS = 10_000;
export const OIDC_STATE_TTL_MS = 10 * 60 * 1000;

export type FetchLike = typeof fetch;

export interface OidcConfig {
	keycloakUrl: string;
	realm: string;
	clientId: string;
	clientSecret: string;
	scopes: string;
	origin: string;
}

export function defaultOidcConfig(): OidcConfig {
	return {
		keycloakUrl: PUBLIC_KEYCLOAK_URL,
		realm: PUBLIC_KEYCLOAK_REALM,
		clientId: PUBLIC_KEYCLOAK_CLIENT_ID,
		clientSecret: KEYCLOAK_CLIENT_SECRET,
		scopes: KEYCLOAK_SCOPES,
		origin: appOrigin(),
	};
}

function issuer(config: OidcConfig): string {
	return `${config.keycloakUrl}/realms/${config.realm}`;
}

export function authorizeEndpoint(config: OidcConfig = defaultOidcConfig()): string {
	return `${issuer(config)}/protocol/openid-connect/auth`;
}

export function tokenEndpoint(config: OidcConfig = defaultOidcConfig()): string {
	return `${issuer(config)}/protocol/openid-connect/token`;
}

export function jwksEndpoint(config: OidcConfig = defaultOidcConfig()): string {
	return `${issuer(config)}/protocol/openid-connect/certs`;
}

export function logoutEndpoint(config: OidcConfig = defaultOidcConfig()): string {
	return `${issuer(config)}/protocol/openid-connect/logout`;
}

export function redirectUri(config: OidcConfig = defaultOidcConfig()): string {
	return `${config.origin}/auth/callback`;
}

export interface OidcTransaction {
	state: string;
	nonce: string;
	code_verifier: string;
	next: string;
	exp: number;
}

function randomToken(bytes = 32): string {
	return randomBytes(bytes).toString('base64url');
}

export function createCodeVerifier(): string {
	// RFC 7636: 43-128 characters from the unreserved set; base64url of 64 bytes is 86 chars.
	return randomBytes(64).toString('base64url');
}

export function pkceChallenge(verifier: string): string {
	return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

export function generatePkce(): { verifier: string; challenge: string } {
	const verifier = createCodeVerifier();
	return { verifier, challenge: pkceChallenge(verifier) };
}

/** Constant-time comparison for state/nonce values of possibly different lengths. */
export function statesMatch(expected: string, actual: string | null | undefined): boolean {
	if (typeof expected !== 'string' || typeof actual !== 'string') return false;
	const a = Buffer.from(expected, 'utf8');
	const b = Buffer.from(actual, 'utf8');
	if (a.length !== b.length || a.length === 0) return false;
	return timingSafeEqual(a, b);
}

/**
 * Build the Keycloak authorize URL and the matching transaction payload (sealed into the
 * short-lived `coding_oidc` cookie by the login route).
 */
export function authorizeUrl(
	next: string,
	now: number = Date.now(),
	config: OidcConfig = defaultOidcConfig(),
): { url: string; transaction: OidcTransaction } {
	const state = randomToken();
	const nonce = randomToken();
	const { verifier, challenge } = generatePkce();
	const params = new URLSearchParams({
		response_type: 'code',
		client_id: config.clientId,
		redirect_uri: redirectUri(config),
		scope: config.scopes,
		state,
		nonce,
		code_challenge: challenge,
		code_challenge_method: 'S256',
	});
	return {
		url: `${authorizeEndpoint(config)}?${params.toString()}`,
		transaction: {
			state,
			nonce,
			code_verifier: verifier,
			next,
			exp: now + OIDC_STATE_TTL_MS,
		},
	};
}

export interface TokenSet {
	access_token: string;
	refresh_token?: string;
	expires_in: number;
	refresh_expires_in?: number;
	id_token?: string;
}

export type RefreshOutcome =
	{ ok: true; tokens: TokenSet } | { ok: false; reason: 'invalid_grant' | 'unavailable' };

function parseTokenSet(body: unknown): TokenSet | null {
	if (!body || typeof body !== 'object') return null;
	const b = body as Record<string, unknown>;
	if (typeof b.access_token !== 'string' || b.access_token.length === 0) return null;
	const expires = Number(b.expires_in);
	if (!Number.isFinite(expires) || expires <= 0) return null;
	const refreshExpires = Number(b.refresh_expires_in);
	const refresh_expires_in =
		Number.isFinite(refreshExpires) && refreshExpires > 0 ? refreshExpires : undefined;
	const refresh_token =
		typeof b.refresh_token === 'string' && b.refresh_token.length > 0 ? b.refresh_token : undefined;
	const id_token = typeof b.id_token === 'string' && b.id_token.length > 0 ? b.id_token : undefined;
	return {
		access_token: b.access_token,
		...(refresh_token ? { refresh_token } : {}),
		expires_in: expires,
		...(refresh_expires_in !== undefined ? { refresh_expires_in } : {}),
		...(id_token ? { id_token } : {}),
	};
}

interface TokenPostResult {
	status: number;
	body: unknown;
	networkError: boolean;
}

async function postToken(
	config: OidcConfig,
	params: URLSearchParams,
	fetchImpl: FetchLike,
): Promise<TokenPostResult> {
	let res: Response;
	try {
		res = await fetchImpl(tokenEndpoint(config), {
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				accept: 'application/json',
				'accept-encoding': 'identity',
			},
			body: params.toString(),
			redirect: 'manual',
			signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
		});
	} catch {
		return { status: 0, body: null, networkError: true };
	}
	let body: unknown = null;
	try {
		const text = await res.text();
		if (text) body = JSON.parse(text) as unknown;
	} catch {
		body = null;
	}
	return { status: res.status, body, networkError: false };
}

/** Exchange an authorization code + PKCE verifier at the Keycloak token endpoint. */
export async function exchangeCode(
	code: string,
	verifier: string,
	config: OidcConfig = defaultOidcConfig(),
	fetchImpl: FetchLike = fetch,
): Promise<TokenSet | null> {
	const params = new URLSearchParams({
		grant_type: 'authorization_code',
		code,
		redirect_uri: redirectUri(config),
		client_id: config.clientId,
		client_secret: config.clientSecret,
		code_verifier: verifier,
	});
	const result = await postToken(config, params, fetchImpl);
	if (result.networkError || result.status < 200 || result.status >= 300) return null;
	return parseTokenSet(result.body);
}

const inflightRefresh = new Map<string, Promise<RefreshOutcome>>();

/**
 * Refresh an access token. Single-flight per refresh token (keyed by SHA-256 of the token) so
 * concurrent requests do not race refresh-token rotation.
 */
export function refreshTokens(
	refreshToken: string,
	config: OidcConfig = defaultOidcConfig(),
	fetchImpl: FetchLike = fetch,
): Promise<RefreshOutcome> {
	const key = createHash('sha256').update(refreshToken, 'utf8').digest('hex');
	const existing = inflightRefresh.get(key);
	if (existing) return existing;
	const promise = doRefresh(refreshToken, config, fetchImpl).finally(() => {
		if (inflightRefresh.get(key) === promise) inflightRefresh.delete(key);
	});
	inflightRefresh.set(key, promise);
	return promise;
}

async function doRefresh(
	refreshToken: string,
	config: OidcConfig,
	fetchImpl: FetchLike,
): Promise<RefreshOutcome> {
	const params = new URLSearchParams({
		grant_type: 'refresh_token',
		refresh_token: refreshToken,
		client_id: config.clientId,
		client_secret: config.clientSecret,
	});
	const result = await postToken(config, params, fetchImpl);
	if (!result.networkError && result.status >= 200 && result.status < 300) {
		const tokens = parseTokenSet(result.body);
		if (tokens) return { ok: true, tokens };
		return { ok: false, reason: 'unavailable' };
	}
	if (!result.networkError) {
		const errorCode =
			result.body && typeof result.body === 'object' ? (result.body as { error?: unknown }).error : undefined;
		if (result.status === 401 || errorCode === 'invalid_grant') {
			return { ok: false, reason: 'invalid_grant' };
		}
	}
	return { ok: false, reason: 'unavailable' };
}

export interface IdTokenClaims {
	sub: string;
	name?: string;
	email?: string;
}

const remoteJwks = new Map<string, JWTVerifyGetKey>();

function jwksFor(config: OidcConfig, fetchImpl?: FetchLike): JWTVerifyGetKey {
	const url = new URL(jwksEndpoint(config));
	if (fetchImpl) {
		return createRemoteJWKSet(url, {
			[customFetch]: (input, init) => fetchImpl(input, init as RequestInit),
		});
	}
	return createRemoteJWKSet(url);
}

function getJwks(config: OidcConfig, fetchImpl?: FetchLike): JWTVerifyGetKey {
	if (fetchImpl) return jwksFor(config, fetchImpl);
	const key = jwksEndpoint(config);
	let jwks = remoteJwks.get(key);
	if (!jwks) {
		jwks = jwksFor(config);
		remoteJwks.set(key, jwks);
	}
	return jwks;
}

/** Verify an ID token against Keycloak JWKS and the expected issuer/audience/nonce. */
export async function verifyIdToken(
	idToken: string,
	nonce: string,
	config: OidcConfig = defaultOidcConfig(),
	fetchImpl?: FetchLike,
): Promise<IdTokenClaims> {
	if (typeof idToken !== 'string' || idToken.length === 0) throw new Error('missing id token');
	const { payload } = await jwtVerify(idToken, getJwks(config, fetchImpl), {
		issuer: issuer(config),
		audience: config.clientId,
	});
	if (typeof payload.nonce !== 'string' || !statesMatch(nonce, payload.nonce)) {
		throw new Error('id token nonce mismatch');
	}
	if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
		throw new Error('id token missing sub');
	}
	if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
		throw new Error('id token missing exp');
	}
	const name = typeof payload.name === 'string' && payload.name.length > 0 ? payload.name : undefined;
	const email = typeof payload.email === 'string' && payload.email.length > 0 ? payload.email : undefined;
	return {
		sub: payload.sub,
		...(name ? { name } : {}),
		...(email ? { email } : {}),
	};
}

/** Keycloak end-session URL; `id_token_hint` makes logout one-click when available. */
export function endSessionUrl(idTokenHint?: string | null, config: OidcConfig = defaultOidcConfig()): string {
	const params = new URLSearchParams({
		client_id: config.clientId,
		// The deployed Keycloak client registers `${ORIGIN}/login` as the post-logout URI.
		post_logout_redirect_uri: `${config.origin}/login`,
	});
	if (idTokenHint) params.set('id_token_hint', idTokenHint);
	return `${logoutEndpoint(config)}?${params.toString()}`;
}
