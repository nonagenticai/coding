// Deterministic mock Keycloak (realm `portal`, confidential client `coding-web`) for e2e.
// Listens on 127.0.0.1:${PORT||3412}. Implements the OIDC endpoints the console uses:
//   GET  /realms/portal/protocol/openid-connect/auth     (validates PKCE/state/nonce, redirects with code)
//   POST /realms/portal/protocol/openid-connect/token    (authorization_code + refresh_token, rotating)
//   GET  /realms/portal/protocol/openid-connect/certs    (RS256 JWKS)
//   GET  /realms/portal/protocol/openid-connect/logout   (records and redirects to post_logout_redirect_uri)
// plus test controls: GET /__health, GET /__stats, GET /__key, POST /__control.
import { createHash, createSign, generateKeyPairSync, randomBytes } from 'node:crypto';
import http from 'node:http';
import { assertSafeRedirectLocation } from './redirect-location.ts';

const PORT = Number(process.env.PORT || 3412);
const WEB_ORIGIN = (process.env.WEB_ORIGIN || 'http://127.0.0.1:3410').replace(/\/+$/, '');
const CLIENT_ID = 'coding-web';
const CLIENT_SECRET = process.env.KEYCLOAK_CLIENT_SECRET || 'e2e-keycloak-client-secret';
const REALM = 'portal';
const BASE_URL = `http://127.0.0.1:${PORT}`;
const ISSUER = `${BASE_URL}/realms/${REALM}`;
const KID = 'e2e-key-1';

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: 'jwk' });
const JWKS = { keys: [{ ...publicJwk, kid: KID, use: 'sig', alg: 'RS256' }] };
const PUBLIC_KEY_PEM = publicKey.export({ type: 'spki', format: 'pem' });

let sequence = 0;
const identity = {
	sub: 'e2e-user-1',
	name: 'E2E User',
	email: 'e2e@example.com',
	tenantId: '0195f48b-d000-7000-8000-000000000099',
};

/** @type {Map<string, any>} */
const codes = new Map();
/** @type {Map<string, any>} */
const refreshTokens = new Map();

let control = { accessTokenTtl: 300, denyNextAuth: false };
let stats = {};

function resetStats() {
	stats = {
		authRequests: 0,
		tokenRequests: 0,
		codeExchanges: 0,
		refreshCount: 0,
		refreshFailures: 0,
		logoutCount: 0,
		lastLogout: null,
	};
}

function resetAll() {
	codes.clear();
	refreshTokens.clear();
	control = { accessTokenTtl: 300, denyNextAuth: false };
	resetStats();
}

resetAll();

function sendJson(res, status, body) {
	const text = JSON.stringify(body);
	res.writeHead(status, {
		'content-type': 'application/json; charset=utf-8',
		'content-length': Buffer.byteLength(text),
	});
	res.end(text);
}

function redirect(res, status, location) {
	// Callers hand in a same-origin relative path; validation refuses anything that could
	// escape WEB_ORIGIN or inject header characters before it is written.
	const safePath = assertSafeRedirectLocation(location);
	res.writeHead(status, { location: `${WEB_ORIGIN}${safePath}`, 'content-length': 0 });
	res.end();
}

function readBody(req) {
	return new Promise((resolve, reject) => {
		const chunks = [];
		req.on('data', (chunk) => chunks.push(chunk));
		req.on('end', () => resolve(Buffer.concat(chunks)));
		req.on('error', reject);
	});
}

function signJwt(payload) {
	const header = { alg: 'RS256', typ: 'JWT', kid: KID };
	const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
	const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
	const signer = createSign('RSA-SHA256');
	signer.update(`${h}.${p}`);
	signer.end();
	const sig = signer.sign(privateKey).toString('base64url');
	return `${h}.${p}.${sig}`;
}

function issueTokens(identityRecord, nonce) {
	const nowSec = Math.floor(Date.now() / 1000);
	const ttl = Math.max(1, Math.floor(control.accessTokenTtl));
	const accessToken = signJwt({
		iss: ISSUER,
		aud: CLIENT_ID,
		azp: CLIENT_ID,
		sub: identityRecord.sub,
		name: identityRecord.name,
		email: identityRecord.email,
		preferred_username: identityRecord.email,
		tenant_id: identityRecord.tenantId,
		iat: nowSec,
		exp: nowSec + ttl,
		jti: `at-${++sequence}-${randomBytes(4).toString('hex')}`,
	});
	const refreshToken = `rt-${++sequence}-${randomBytes(12).toString('hex')}`;
	refreshTokens.set(refreshToken, identityRecord);
	const out = {
		access_token: accessToken,
		refresh_token: refreshToken,
		token_type: 'Bearer',
		expires_in: ttl,
		refresh_expires_in: 1800,
		scope: 'openid profile email',
	};
	if (nonce) {
		out.id_token = signJwt({
			iss: ISSUER,
			aud: CLIENT_ID,
			azp: CLIENT_ID,
			sub: identityRecord.sub,
			name: identityRecord.name,
			email: identityRecord.email,
			preferred_username: identityRecord.email,
			tenant_id: identityRecord.tenantId,
			nonce,
			iat: nowSec,
			exp: nowSec + 300,
			auth_time: nowSec,
		});
	}
	return out;
}

function s256(verifier) {
	return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

const server = http.createServer(async (req, res) => {
	try {
		const url = new URL(req.url ?? '/', BASE_URL);
		const pathname = url.pathname;
		const method = (req.method ?? 'GET').toUpperCase();

		if (pathname === '/__health' && method === 'GET') {
			sendJson(res, 200, { ok: true, issuer: ISSUER });
			return;
		}
		if (pathname === '/__stats' && method === 'GET') {
			sendJson(res, 200, {
				...stats,
				control: { ...control },
				activeRefreshTokens: refreshTokens.size,
			});
			return;
		}
		if (pathname === '/__key' && method === 'GET') {
			sendJson(res, 200, {
				kid: KID,
				jwk: JWKS.keys[0],
				publicKeyPem: PUBLIC_KEY_PEM,
				issuer: ISSUER,
			});
			return;
		}
		if (pathname === '/__control' && method === 'POST') {
			const raw = await readBody(req);
			let body = {};
			try {
				body = raw.length ? JSON.parse(raw.toString('utf8')) : {};
			} catch {
				sendJson(res, 400, { error: 'invalid_json' });
				return;
			}
			if (body.reset) {
				resetAll();
			} else {
				if (typeof body.accessTokenTtl === 'number') {
					control.accessTokenTtl = body.accessTokenTtl;
				}
				if (body.invalidateRefresh === true) refreshTokens.clear();
				if (typeof body.denyNextAuth === 'boolean') control.denyNextAuth = body.denyNextAuth;
			}
			sendJson(res, 200, { ok: true, control: { ...control }, ...stats });
			return;
		}

		if (pathname === `/realms/${REALM}/protocol/openid-connect/certs` && method === 'GET') {
			sendJson(res, 200, JWKS);
			return;
		}

		if (pathname === `/realms/${REALM}/protocol/openid-connect/auth` && method === 'GET') {
			stats.authRequests += 1;
			const redirectUri = url.searchParams.get('redirect_uri') ?? '';
			const state = url.searchParams.get('state') ?? '';
			const nonce = url.searchParams.get('nonce') ?? '';
			const challenge = url.searchParams.get('code_challenge') ?? '';
			const scope = url.searchParams.get('scope') ?? '';
			const invalid =
				url.searchParams.get('response_type') !== 'code' ||
				url.searchParams.get('client_id') !== CLIENT_ID ||
				redirectUri !== `${WEB_ORIGIN}/auth/callback` ||
				!state ||
				!nonce ||
				!challenge ||
				url.searchParams.get('code_challenge_method') !== 'S256' ||
				!scope.split(/\s+/).includes('openid');
			if (invalid) {
				sendJson(res, 400, {
					error: 'invalid_request',
					error_description: 'missing or invalid OIDC authorization parameters',
				});
				return;
			}
			if (control.denyNextAuth) {
				control.denyNextAuth = false;
				redirect(res, 302, `/auth/callback?error=access_denied&state=${encodeURIComponent(state)}`);
				return;
			}
			const code = `code-${++sequence}-${randomBytes(8).toString('hex')}`;
			codes.set(code, {
				challenge,
				nonce,
				redirectUri,
				clientId: CLIENT_ID,
				identity: { ...identity },
				used: false,
			});
			redirect(
				res,
				302,
				`/auth/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
			);
			return;
		}

		if (pathname === `/realms/${REALM}/protocol/openid-connect/token` && method === 'POST') {
			stats.tokenRequests += 1;
			const raw = await readBody(req);
			const form = new URLSearchParams(raw.toString('utf8'));
			if (form.get('client_id') !== CLIENT_ID || form.get('client_secret') !== CLIENT_SECRET) {
				sendJson(res, 401, { error: 'invalid_client', error_description: 'bad client credentials' });
				return;
			}
			const grant = form.get('grant_type');
			if (grant === 'authorization_code') {
				const code = form.get('code') ?? '';
				const record = codes.get(code);
				if (
					!record ||
					record.used ||
					record.redirectUri !== form.get('redirect_uri') ||
					!form.get('code_verifier') ||
					s256(form.get('code_verifier') ?? '') !== record.challenge
				) {
					sendJson(res, 400, { error: 'invalid_grant', error_description: 'bad code or verifier' });
					return;
				}
				record.used = true;
				stats.codeExchanges += 1;
				sendJson(res, 200, issueTokens(record.identity, record.nonce));
				return;
			}
			if (grant === 'refresh_token') {
				const token = form.get('refresh_token') ?? '';
				const record = refreshTokens.get(token);
				if (!record) {
					stats.refreshFailures += 1;
					sendJson(res, 400, {
						error: 'invalid_grant',
						error_description: 'refresh token unknown or invalidated',
					});
					return;
				}
				// Rotate: a refresh token is single-use.
				refreshTokens.delete(token);
				stats.refreshCount += 1;
				sendJson(res, 200, issueTokens(record, null));
				return;
			}
			sendJson(res, 400, { error: 'unsupported_grant_type' });
			return;
		}

		if (pathname === `/realms/${REALM}/protocol/openid-connect/logout` && method === 'GET') {
			const clientId = url.searchParams.get('client_id') ?? '';
			const postLogout = url.searchParams.get('post_logout_redirect_uri') ?? '';
			const idTokenHint = url.searchParams.get('id_token_hint');
			stats.logoutCount += 1;
			stats.lastLogout = {
				client_id: clientId,
				post_logout_redirect_uri: postLogout,
				id_token_hint_present: Boolean(idTokenHint),
			};
			if (clientId !== CLIENT_ID) {
				sendJson(res, 400, { error: 'invalid_request', error_description: 'bad client_id' });
				return;
			}
			// End the mock SSO session: invalidate every refresh token.
			refreshTokens.clear();
			if (postLogout) {
				if (!postLogout.startsWith(`${WEB_ORIGIN}/login`)) {
					sendJson(res, 400, { error: 'invalid_request', error_description: 'bad post_logout_redirect_uri' });
					return;
				}
				redirect(res, 302, postLogout.slice(WEB_ORIGIN.length));
				return;
			}
			sendJson(res, 200, { ok: true });
			return;
		}

		sendJson(res, 404, { error: 'not_found' });
	} catch (err) {
		console.error('mock-keycloak error', err);
		if (!res.headersSent) sendJson(res, 500, { error: 'mock_keycloak_failed' });
	}
});

server.listen(PORT, '127.0.0.1', () => {
	console.log(`mock-keycloak listening on ${BASE_URL}`);
});

for (const signal of ['SIGTERM', 'SIGINT']) {
	process.on(signal, () => {
		server.close(() => process.exit(0));
		setTimeout(() => process.exit(0), 500).unref();
	});
}
