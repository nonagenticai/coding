import { errorResponse } from '$lib/helpers';
import { endSessionUrl } from '$lib/server/oidc';
import { isForbiddenOrigin } from '$lib/server/proxy';
import {
	clearIdTokenCookie,
	clearOidcCookie,
	clearSessionCookie,
	getIdToken,
	setLogoutMarkerCookie,
} from '$lib/server/session';
import type { RequestHandler } from './$types';

function escapeHtml(value: string): string {
	return value
		.replaceAll('&', '&amp;')
		.replaceAll('"', '&quot;')
		.replaceAll('<', '&lt;')
		.replaceAll('>', '&gt;');
}

// Same-origin form POST. CSP `form-action 'self'` is enforced by Chromium on every redirect
// hop that follows a form submission (including a same-origin 303 -> cross-origin 303), so
// the response cannot be a redirect chain to Keycloak. Instead: clear local cookies, mark the
// post-logout landing, and return a 200 HTML interstitial with a meta refresh (and a fallback
// link) to the Keycloak end-session URL. The browser's next navigation is a top-level GET.
export const POST: RequestHandler = ({ request, cookies, url }) => {
	if (isForbiddenOrigin(request, url)) {
		return errorResponse(403, 'forbidden', 'Cross-origin request refused');
	}
	const idToken = getIdToken(cookies);
	const target = endSessionUrl(idToken);
	clearSessionCookie(cookies);
	clearIdTokenCookie(cookies);
	clearOidcCookie(cookies);
	setLogoutMarkerCookie(cookies);
	const href = escapeHtml(target);
	return new Response(
		`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0;url=${href}">
<title>Signing out · Coding</title>
</head>
<body>
<p>Signing out…</p>
<p><a href="${href}">Continue to sign out</a></p>
</body>
</html>`,
		{
			status: 200,
			headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
		},
	);
};
