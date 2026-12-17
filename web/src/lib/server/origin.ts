// Origin helpers. adapter-node reads ORIGIN itself for CSRF/form actions and URL building;
// the app reads it only for the cookie `Secure` flag and for the proxy's origin check.

export function appOrigin(): string {
	return (process.env.ORIGIN ?? '').trim().replace(/\/+$/, '');
}

/** The canonical origin expected for browser writes; falls back to the request URL's origin. */
export function expectedOrigin(fallback?: string | URL): string | null {
	const raw = appOrigin() || (fallback ? String(fallback) : '');
	if (!raw) return null;
	try {
		return new URL(raw).origin;
	} catch {
		return null;
	}
}

export function isSecureOrigin(): boolean {
	return appOrigin().startsWith('https:');
}
