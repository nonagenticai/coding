import { isRedirect, redirect } from '@sveltejs/kit';
import { OIDC_COOKIE } from '$lib/session';
import { safeNext } from '$lib/helpers';
import { exchangeCode, statesMatch, verifyIdToken } from '$lib/server/oidc';
import {
	SealedSizeError,
	clearIdTokenCookie,
	clearOidcCookie,
	openOidcState,
	setIdTokenCookie,
	setSessionCookie,
} from '$lib/server/session';
import type { RequestHandler } from './$types';

const AUTH_FAILED = '/login?error=auth_failed';
const KEYCLOAK_DENIED = '/login?error=keycloak_denied';

export const GET: RequestHandler = async ({ cookies, url }) => {
	const tx = openOidcState(cookies.get(OIDC_COOKIE));
	const state = url.searchParams.get('state');

	// Require a transaction cookie and an exact (constant-time) state match.
	if (!tx || !statesMatch(tx.state, state)) {
		clearOidcCookie(cookies);
		throw redirect(303, AUTH_FAILED);
	}

	// Keycloak denied the request (user cancelled, access denied, etc.).
	if (url.searchParams.get('error')) {
		clearOidcCookie(cookies);
		throw redirect(303, KEYCLOAK_DENIED);
	}

	const code = url.searchParams.get('code');
	if (!code) {
		clearOidcCookie(cookies);
		throw redirect(303, AUTH_FAILED);
	}

	try {
		const tokens = await exchangeCode(code, tx.code_verifier);
		if (!tokens || !tokens.refresh_token || !tokens.id_token) {
			clearOidcCookie(cookies);
			throw redirect(303, AUTH_FAILED);
		}
		const claims = await verifyIdToken(tokens.id_token, tx.nonce);
		const now = Date.now();
		const refreshExp =
			tokens.refresh_expires_in !== undefined ? now + tokens.refresh_expires_in * 1000 : undefined;
		setSessionCookie(cookies, {
			access_token: tokens.access_token,
			refresh_token: tokens.refresh_token,
			exp: now + tokens.expires_in * 1000,
			...(refreshExp !== undefined ? { refresh_exp: refreshExp } : {}),
			user: claims,
		});
		// The id token is optional (kept in its own single cookie, separate from the chunked
		// session, and only used as the end-session hint). Too large: skip it and keep the session.
		try {
			setIdTokenCookie(cookies, tokens.id_token, now);
		} catch (err) {
			if (err instanceof SealedSizeError) {
				console.error(`id token cookie skipped: ${err.bytes} bytes`);
			} else {
				console.error('id token cookie skipped');
			}
			clearIdTokenCookie(cookies);
		}
		clearOidcCookie(cookies);
		throw redirect(303, safeNext(tx.next));
	} catch (err) {
		if (isRedirect(err)) throw err;
		clearOidcCookie(cookies);
		// Log byte counts only for size failures; never log token values.
		const message =
			err instanceof SealedSizeError
				? `session cookie too large: ${err.bytes} bytes`
				: 'keycloak callback failed';
		console.error(message);
		throw redirect(303, AUTH_FAILED);
	}
};
