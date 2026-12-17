import { redirect } from '@sveltejs/kit';
import { endSessionUrl } from '$lib/server/oidc';
import {
	clearIdTokenCookie,
	clearOidcCookie,
	clearSessionCookie,
	getIdToken,
	setLogoutMarkerCookie,
} from '$lib/server/session';
import type { RequestHandler } from './$types';

// Top-level GET navigation: end the Keycloak session (id_token_hint when we have one).
// Keycloak returns to `${ORIGIN}/login`; the marker cookie turns that landing into the
// signed-out page instead of an immediate re-login redirect.
export const GET: RequestHandler = ({ cookies }) => {
	const idToken = getIdToken(cookies);
	clearSessionCookie(cookies);
	clearIdTokenCookie(cookies);
	clearOidcCookie(cookies);
	setLogoutMarkerCookie(cookies);
	throw redirect(303, endSessionUrl(idToken), { external: true });
};
