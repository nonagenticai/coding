// Validates a redirect target before it reaches a Location header. Only a same-origin
// relative path beginning with a single `/` is accepted: protocol-relative `//` targets,
// absolute URLs with a scheme or host and CR/LF/control characters (header injection) are
// refused.
export function assertSafeRedirectLocation(location: string): string {
	if (typeof location !== 'string' || location.length === 0) {
		throw new Error('redirect location must be a non-empty relative path');
	}
	if (!location.startsWith('/') || location.startsWith('//')) {
		throw new Error('redirect location must begin with a single slash');
	}
	if (location.includes('\\') || /[\u0000-\u001f\u007f]/.test(location)) {
		throw new Error('redirect location contains a forbidden character');
	}
	return location;
}
