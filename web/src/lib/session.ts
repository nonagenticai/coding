// Shared session constants (safe to import in both browser and server code).
// The session payload (Keycloak access/refresh tokens and user identity) lives only in the
// encrypted, httpOnly chunked cookies `coding_s0`, `coding_s1`, …; nothing is stored in browser
// storage or page data. `coding_session` is the legacy single-cookie name, deleted on write and
// logout so stale cookies do not linger.
export const SESSION_COOKIE = 'coding_session';
export const SESSION_COOKIE_PREFIX = 'coding_s';
export const MAX_SESSION_CHUNKS = 8;
export const SESSION_TTL_SECONDS = 12 * 3600;

/** Cookie name for the ordered session chunk at `index` (0-based). */
export function sessionChunkCookieName(index: number): string {
	return `${SESSION_COOKIE_PREFIX}${index}`;
}

// Short-lived OIDC authorization transaction (state, nonce, PKCE verifier, next).
export const OIDC_COOKIE = 'coding_oidc';
export const OIDC_TTL_SECONDS = 10 * 60;

// Optional encrypted id_token cookie, used only as the Keycloak end-session hint.
export const ID_COOKIE = 'coding_id';

// Short-lived marker set before redirecting to Keycloak end-session; lets the post-logout
// landing on `/login` show the signed-out state once instead of bouncing back to Keycloak.
export const LOGOUT_COOKIE = 'coding_logout';
export const LOGOUT_MARKER_TTL_SECONDS = 120;
