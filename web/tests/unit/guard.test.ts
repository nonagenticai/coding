// @vitest-environment node
// Guards the console's security boundaries:
//  (1) browser code calls fetch() only through $lib/api/client.ts and never touches Keycloak
//      endpoints/config or private env;
//  (2) browser storage is used only for the theme key in app.html (never the session token);
//  (3) server session code uses AES-256-GCM (v2 envelope) via node:crypto and SESSION_SECRET;
//  (4) server-side OIDC (PKCE S256, state/nonce, JWKS verification, refresh, end-session);
//  (5) every protected page uses requireSession, and the catch-all proxy injects access_token;
//  (6) CSP keeps connect-src self-only, script-src strict and form-action self;
//  (7) Keycloak login is wired through /login, /auth/callback, /logout, /auth/logout, /healthz;
//  (8) no keycloak-js dependency (jose is the runtime JWT/JWKS verifier).
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CSP_DIRECTIVES } from '../../csp-directives';

function walk(dir: string): string[] {
	return readdirSync(dir).flatMap((name) => {
		const p = join(dir, name);
		return statSync(p).isDirectory() ? walk(p) : [p];
	});
}

function normalise(p: string): string {
	return p.split('\\').join('/');
}

const stripComments = (src: string) =>
	src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

const isServerFile = (path: string) => {
	const p = normalise(path);
	return (
		p.startsWith('src/lib/server/') ||
		/\+server\.(ts|js)$/.test(p) ||
		/\+page\.server\.(ts|js)$/.test(p) ||
		/\+layout\.server\.(ts|js)$/.test(p) ||
		/\.server\.(ts|js)$/.test(p)
	);
};

describe('web source guards', () => {
	const files = walk('src').filter((f) => /\.(ts|js|svelte|html)$/.test(f));
	const browserFiles = files.filter((f) => !isServerFile(f) && normalise(f) !== 'src/env.ts');

	it('scans the source tree and sees the Keycloak server modules', () => {
		expect(files.length).toBeGreaterThan(20);
		expect(files).toContain(join('src', 'lib', 'api', 'client.ts'));
		expect(files).toContain(join('src', 'lib', 'server', 'session.ts'));
		expect(files).toContain(join('src', 'lib', 'server', 'oidc.ts'));
		expect(files).toContain(join('src', 'lib', 'server', 'proxy.ts'));
		expect(files).toContain(join('src', 'routes', 'api', '[...rest]', '+server.ts'));
		expect(files).toContain(join('src', 'routes', 'auth', 'callback', '+server.ts'));
		expect(files).toContain(join('src', 'routes', 'auth', 'logout', '+server.ts'));
		expect(files).toContain(join('src', 'routes', 'healthz', '+server.ts'));
	});

	it('allows fetch() in browser code only inside $lib/api/client.ts', () => {
		const client = normalise(join('src', 'lib', 'api', 'client.ts'));
		const hits: string[] = [];
		for (const file of files) {
			if (isServerFile(file)) continue;
			const src = stripComments(readFileSync(file, 'utf8'));
			if (/\bfetch\s*\(/.test(src) && normalise(file) !== client) hits.push(file);
		}
		expect(hits).toEqual([]);
		const clientSource = readFileSync(join('src', 'lib', 'api', 'client.ts'), 'utf8');
		expect(clientSource).toMatch(/fetch\(/);
		expect(clientSource).toMatch(/credentials:\s*'same-origin'/);
		expect(clientSource).not.toMatch(/EventSource\s*\(/);
	});

	it('keeps OIDC endpoints, PKCE code and private env out of browser files', () => {
		const forbidden = [
			/auth\.nonagentic\.ai/,
			/openid-connect/,
			/code_verifier/,
			/code_challenge/,
			/PUBLIC_KEYCLOAK_/,
			/KEYCLOAK_CLIENT_SECRET/,
			/\$app\/env\/private/,
			/params\.get\(['"]nonce['"]\)/,
		];
		for (const file of browserFiles) {
			const src = stripComments(readFileSync(file, 'utf8'));
			for (const pattern of forbidden) {
				expect(src, `${file} must not match ${pattern}`).not.toMatch(pattern);
			}
		}
		// Private env is imported only by server modules.
		const privateImporters: string[] = [];
		for (const file of files) {
			const src = readFileSync(file, 'utf8');
			if (/from\s+['"]\$app\/env\/private['"]/.test(src)) {
				if (!isServerFile(file)) privateImporters.push(normalise(file));
			}
		}
		expect(privateImporters).toEqual([]);
	});

	it('declares the deployed Keycloak env names privately with the contract defaults', () => {
		const env = readFileSync(join('src', 'env.ts'), 'utf8');
		expect(env).toMatch(/SESSION_SECRET/);
		expect(env).toMatch(/length\s*<\s*32/);
		expect(env).toMatch(/PUBLIC_KEYCLOAK_URL/);
		expect(env).toMatch(/https:\/\/auth\.nonagentic\.ai/);
		expect(env).toMatch(/PUBLIC_KEYCLOAK_REALM/);
		expect(env).toMatch(/portal/);
		expect(env).toMatch(/PUBLIC_KEYCLOAK_CLIENT_ID/);
		expect(env).toMatch(/coding-web/);
		expect(env).toMatch(/KEYCLOAK_CLIENT_SECRET/);
		expect(env).toMatch(/KEYCLOAK_SCOPES/);
		expect(env).toMatch(/openid profile email/);
		// The PUBLIC_ prefix is house/deploy naming only: all three Keycloak vars are server-only.
		for (const name of [
			'PUBLIC_KEYCLOAK_URL',
			'PUBLIC_KEYCLOAK_REALM',
			'PUBLIC_KEYCLOAK_CLIENT_ID',
			'KEYCLOAK_CLIENT_SECRET',
			'KEYCLOAK_SCOPES',
		]) {
			const start = env.indexOf(name);
			expect(start, name).toBeGreaterThan(-1);
			const end = env.indexOf('\n\t},', start);
			const block = env.slice(start, end === -1 ? undefined : end);
			expect(block, name).not.toMatch(/public:\s*true/);
		}
	});

	it('has no Keycloak JS client dependency and keeps jose as the runtime verifier', () => {
		const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as {
			dependencies?: Record<string, string>;
			devDependencies?: Record<string, string>;
		};
		const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
		expect(Object.keys(deps)).not.toContain('keycloak-js');
		expect(Object.keys(deps)).not.toContain('@xyflow/svelte');
		expect(JSON.stringify(deps)).not.toMatch(/keycloak-js/);
		expect(pkg.dependencies?.jose).toBeTruthy();
	});

	it('uses browser storage only for the theme key in app.html, never for tokens or session', () => {
		const storageUsers: string[] = [];
		for (const file of files) {
			const src = stripComments(readFileSync(file, 'utf8'));
			if (/(localStorage|sessionStorage)/.test(src)) storageUsers.push(normalise(file));
			expect(src, file).not.toMatch(
				/(localStorage|sessionStorage)[\s\S]{0,120}(token|session|license|licence)/i,
			);
		}
		expect(storageUsers).toEqual(['src/app.html']);
		const appHtml = readFileSync(join('src', 'app.html'), 'utf8');
		expect(appHtml).toContain("localStorage.getItem('coding-theme')");
		expect(appHtml).toContain('%sveltekit.nonce%');
	});

	it('seals the v2 session with AES-256-GCM, HKDF, AAD and bounded cookie caps', () => {
		const session = readFileSync(join('src', 'lib', 'server', 'session.ts'), 'utf8');
		expect(session).toMatch(/from 'node:crypto'/);
		expect(session).toMatch(/aes-256-gcm/);
		expect(session).toMatch(/hkdfSync/);
		expect(session).toMatch(/coding_session:v2/);
		expect(session).toMatch(/coding_oidc:v1/);
		expect(session).toMatch(/coding_id:v1/);
		expect(session).toMatch(/MAX_SEALED_BYTES/);
		expect(session).toMatch(/SealedSizeError/);
		expect(session).toMatch(/\$app\/env\/private/);
		expect(session).toMatch(/httpOnly:\s*true/);
		expect(session).toMatch(/sameSite:\s*'lax'/);
		expect(session).toMatch(/secure:\s*isSecureOrigin\(\)/);
		expect(session).toMatch(/access_token/);
		expect(session).toMatch(/refresh_token/);
		expect(session).toMatch(/requireSession/);
		expect(session).toMatch(/ensureFreshSession/);
		// The v1 licence-token session helper is gone.
		for (const file of files) {
			expect(readFileSync(file, 'utf8'), file).not.toMatch(/\brequireToken\b/);
		}
	});

	it('implements server-side OIDC Authorization Code + PKCE S256 with JWKS verification and refresh', () => {
		const oidc = readFileSync(join('src', 'lib', 'server', 'oidc.ts'), 'utf8');
		expect(oidc).toMatch(/createRemoteJWKSet/);
		expect(oidc).toMatch(/jwtVerify/);
		expect(oidc).toMatch(/issuer\(config\)/);
		expect(oidc).toMatch(/audience:\s*config\.clientId/);
		expect(oidc).toMatch(/code_challenge_method/);
		expect(oidc).toMatch(/'S256'/);
		expect(oidc).toMatch(/code_verifier/);
		expect(oidc).toMatch(/state/);
		expect(oidc).toMatch(/nonce/);
		expect(oidc).toMatch(/protocol\/openid-connect\/token/);
		expect(oidc).toMatch(/protocol\/openid-connect\/logout/);
		expect(oidc).toMatch(/protocol\/openid-connect\/certs/);
		expect(oidc).toMatch(/grant_type:\s*'authorization_code'/);
		expect(oidc).toMatch(/grant_type:\s*'refresh_token'/);
		expect(oidc).toMatch(/client_secret/);
		expect(oidc).toMatch(/timingSafeEqual/);
		expect(oidc).toMatch(/inflightRefresh/);
		expect(oidc).toMatch(/post_logout_redirect_uri/);
	});

	it('wires /login -> Keycloak, /auth/callback state check, /logout and /auth/logout', () => {
		const loginServer = readFileSync(join('src', 'routes', 'login', '+page.server.ts'), 'utf8');
		expect(loginServer).toMatch(/authorizeUrl/);
		expect(loginServer).toMatch(/setOidcCookie/);
		expect(loginServer).toMatch(/external:\s*true/);
		expect(loginServer).not.toMatch(/callUpstream/);
		expect(loginServer).not.toMatch(/rawToken/);

		const loginPage = readFileSync(join('src', 'routes', 'login', '+page.svelte'), 'utf8');
		expect(loginPage).toContain('Sign in with Keycloak');
		expect(loginPage).toMatch(/\/login\?next=/);
		expect(loginPage).not.toMatch(/name="token"/);
		expect(loginPage).not.toMatch(/type="password"/);

		const callback = readFileSync(join('src', 'routes', 'auth', 'callback', '+server.ts'), 'utf8');
		expect(callback).toMatch(/openOidcState/);
		expect(callback).toMatch(/statesMatch/);
		expect(callback).toMatch(/exchangeCode/);
		expect(callback).toMatch(/verifyIdToken/);
		expect(callback).toMatch(/safeNext/);
		expect(callback).toMatch(/clearOidcCookie/);

		const logout = readFileSync(join('src', 'routes', 'logout', '+server.ts'), 'utf8');
		expect(logout).toMatch(/isForbiddenOrigin/);
		expect(logout).toMatch(/clearSessionCookie/);
		expect(logout).toMatch(/clearOidcCookie/);
		expect(logout).toMatch(/endSessionUrl/);
		expect(logout).toMatch(/http-equiv="refresh"/);
		expect(logout).toMatch(/setLogoutMarkerCookie/);

		const authLogout = readFileSync(join('src', 'routes', 'auth', 'logout', '+server.ts'), 'utf8');
		expect(authLogout).toMatch(/endSessionUrl/);
		expect(authLogout).toMatch(/external:\s*true/);
		expect(authLogout).toMatch(/setLogoutMarkerCookie/);

		const healthz = readFileSync(join('src', 'routes', 'healthz', '+server.ts'), 'utf8');
		expect(healthz).toMatch(/status:\s*200/);
		expect(healthz).not.toMatch(/requireSession|SESSION_COOKIE/);
	});

	it('protects every console page with requireSession and keeps the proxy on access_token', () => {
		for (const route of [
			'src/routes/+page.server.ts',
			'src/routes/jobs/+page.server.ts',
			'src/routes/jobs/[id]/+page.server.ts',
			'src/routes/access/+page.server.ts',
		]) {
			const src = readFileSync(route, 'utf8');
			expect(src, route).toMatch(/requireSession/);
			expect(src, route).toMatch(/from '\$lib\/server\/session'/);
		}
		const layoutServer = readFileSync(join('src', 'routes', '+layout.server.ts'), 'utf8');
		expect(layoutServer).toMatch(/getSession/);
		expect(layoutServer).toMatch(/user/);
		const layout = readFileSync(join('src', 'routes', '+layout.svelte'), 'utf8');
		expect(layout).toContain('Signed in with Keycloak');
		expect(layout).toContain('Sign out');
		expect(layout).not.toContain('Licence token in an encrypted');

		const proxyRoute = readFileSync(join('src', 'routes', 'api', '[...rest]', '+server.ts'), 'utf8');
		for (const verb of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']) {
			expect(proxyRoute, verb).toMatch(new RegExp(`export const ${verb}\\b`));
		}
		const proxySrc = readFileSync(join('src', 'lib', 'server', 'proxy.ts'), 'utf8');
		expect(proxySrc).toMatch(/resolveUpstreamUrl/);
		expect(proxySrc).toMatch(/authorization/);
		expect(proxySrc).toMatch(/access_token/);
		expect(proxySrc).toMatch(/resolveSession/);
		expect(proxySrc).toMatch(/pageUpstream/);
		expect(proxySrc).toMatch(/clearSessionCookie/);
		expect(proxySrc).not.toMatch(/session\.token\b/);
		const shared = readFileSync(join('src', 'lib', 'session.ts'), 'utf8');
		expect(shared).toMatch(/coding_session/);
		expect(shared).toMatch(/coding_oidc/);
	});

	it('keeps the CSP strict: self-only connect-src, no unsafe-inline scripts or styles', () => {
		expect(CSP_DIRECTIVES['connect-src']).toEqual(['self']);
		expect(CSP_DIRECTIVES['script-src']).toEqual(['self']);
		expect(CSP_DIRECTIVES['default-src']).toEqual(['self']);
		expect(CSP_DIRECTIVES['style-src']).not.toContain('unsafe-inline');
		expect(CSP_DIRECTIVES['style-src-attr']).toEqual(['unsafe-inline']);
		expect(CSP_DIRECTIVES['form-action']).toEqual(['self']);
		for (const values of Object.values(CSP_DIRECTIVES)) {
			expect(JSON.stringify(values)).not.toMatch(/auth\.nonagentic\.ai/);
		}
	});
});
