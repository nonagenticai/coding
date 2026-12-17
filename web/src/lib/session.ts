// Shared session constants (safe to import in both browser and server code).
// The session token itself is never stored in browser storage or page data; it lives only
// in the encrypted, httpOnly `coding_session` cookie.
export const SESSION_COOKIE = 'coding_session';
export const SESSION_TTL_SECONDS = 12 * 3600;
