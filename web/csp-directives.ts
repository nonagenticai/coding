import type { Config } from '@sveltejs/kit/vite';

// The directive map's public type, taken from the plugin's own config type: kit
// exports `Config` but not the `Csp` namespace, so this is the documented path.
type CspDirectives = NonNullable<NonNullable<Config['csp']>['directives']>;

/**
 * The coding web app's Content-Security-Policy directives.
 *
 * Kept outside `vite.config.ts` so the policy can be unit-tested without loading
 * the Vite/SvelteKit plugin graph. `connect-src` is `self` only: every API call
 * is same-origin through the `/api/*` BFF proxy, never a direct browser call to
 * the upstream coding service.
 *
 * `script-src` stays `self` so kit appends the per-request nonce; `src/app.html`'s
 * theme script carries `%sveltekit.nonce%`. Style ELEMENTS are refused and
 * style ATTRIBUTES keep working through `style-src-attr` (see agent/web's policy
 * rationale, R3-006).
 */
export const CSP_DIRECTIVES: CspDirectives = {
	'default-src': ['self'],
	'script-src': ['self'],
	// Google Fonts stylesheet (`src/app.html`).
	'style-src': ['self', 'https://fonts.googleapis.com'],
	// Inline style attributes only; no nonce/hash exists for attributes.
	'style-src-attr': ['unsafe-inline'],
	'font-src': ['self', 'data:', 'https://fonts.gstatic.com'],
	'img-src': ['self', 'data:', 'blob:'],
	// All API traffic is same-origin through /api/*; no upstream origin here.
	'connect-src': ['self'],
	'worker-src': ['self', 'blob:'],
	'object-src': ['none'],
	'base-uri': ['self'],
	'frame-ancestors': ['self'],
	'form-action': ['self'],
};
