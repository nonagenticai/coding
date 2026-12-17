import { redirect } from '@sveltejs/kit';
import { authorizeUrl } from '$lib/server/oidc';
import { clearLogoutMarkerCookie, getSession, openLogoutMarker, setOidcCookie } from '$lib/server/session';
import { safeNext } from '$lib/helpers';
import { LOGOUT_COOKIE } from '$lib/session';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = ({ cookies, url }) => {
	const next = safeNext(url.searchParams.get('next'));
	const rawError = url.searchParams.get('error');
	const error = rawError && rawError.length > 0 ? rawError : null;
	const loggedOut = url.searchParams.get('logged_out') === '1';

	// Already signed in: go straight to the requested same-origin page.
	if (getSession(cookies)) throw redirect(303, next);

	// The deployed Keycloak post-logout URI is `${ORIGIN}/login`; the short-lived marker cookie
	// set by /auth/logout turns that landing into the one-shot signed-out page.
	if (!loggedOut && !error && openLogoutMarker(cookies.get(LOGOUT_COOKIE))) {
		clearLogoutMarkerCookie(cookies);
		throw redirect(303, '/login?logged_out=1');
	}
	if (loggedOut) clearLogoutMarkerCookie(cookies);

	// Show the login page (with an error or signed-out callout); do not loop back to Keycloak.
	if (error || loggedOut) return { next, error, loggedOut };

	// Login-required: seal the state/nonce/PKCE transaction into `coding_oidc` and redirect.
	const { url: authUrl, transaction } = authorizeUrl(next);
	setOidcCookie(cookies, transaction);
	throw redirect(303, authUrl, { external: true });
};
