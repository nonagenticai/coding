// @vitest-environment node
// Guards the console's security boundaries:
//  (1) browser code calls fetch() only through $lib/api/client.ts, and never touches Keycloak;
//  (2) browser storage is used only for the theme key in app.html (never the session token);
//  (3) server session code uses AES-256-GCM via node:crypto and a validated SESSION_SECRET;
//  (4) every protected page load calls requireToken, and the catch-all proxy exists;
//  (5) CSP keeps connect-src self-only and script-src strict.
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

	it('scans the source tree', () => {
		expect(files.length).toBeGreaterThan(20);
		expect(files).toContain(join('src', 'lib', 'api', 'client.ts'));
		expect(files).toContain(join('src', 'lib', 'server', 'session.ts'));
		expect(files).toContain(join('src', 'routes', 'api', '[...rest]', '+server.ts'));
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

	it('has no Keycloak or workflow dependencies', () => {
		for (const file of files) {
			const src = readFileSync(file, 'utf8');
			expect(src, file).not.toMatch(/keycloak/i);
		}
		const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as {
			dependencies?: Record<string, string>;
			devDependencies?: Record<string, string>;
		};
		const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
		expect(Object.keys(deps)).not.toContain('keycloak-js');
		expect(Object.keys(deps)).not.toContain('@xyflow/svelte');
		expect(JSON.stringify(deps)).not.toMatch(/keycloak/i);
	});

	it('uses browser storage only for the theme key in app.html, never for the token or cookie', () => {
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

	it('seals the session with AES-256-GCM from node:crypto and validates SESSION_SECRET', () => {
		const session = readFileSync(join('src', 'lib', 'server', 'session.ts'), 'utf8');
		expect(session).toMatch(/from 'node:crypto'/);
		expect(session).toMatch(/aes-256-gcm/);
		expect(session).toMatch(/hkdfSync/);
		expect(session).toMatch(/coding_session:v1/);
		expect(session).toMatch(/\$app\/env\/private/);
		expect(session).toMatch(/httpOnly:\s*true/);
		expect(session).toMatch(/sameSite:\s*'lax'/);
		const env = readFileSync(join('src', 'env.ts'), 'utf8');
		expect(env).toMatch(/SESSION_SECRET/);
		expect(env).toMatch(/length\s*<\s*32/);
	});

	it('protects every console page with requireToken (cookie check) and keeps the proxy catch-all', () => {
		for (const route of [
			'src/routes/+page.server.ts',
			'src/routes/jobs/+page.server.ts',
			'src/routes/jobs/[id]/+page.server.ts',
			'src/routes/access/+page.server.ts',
		]) {
			const src = readFileSync(route, 'utf8');
			expect(src, route).toMatch(/requireToken/);
			expect(src, route).toMatch(/from '\$lib\/server\/session'/);
		}
		const proxyRoute = readFileSync(join('src', 'routes', 'api', '[...rest]', '+server.ts'), 'utf8');
		for (const verb of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']) {
			expect(proxyRoute, verb).toMatch(new RegExp(`export const ${verb}\\b`));
		}
		const proxySrc = readFileSync(join('src', 'lib', 'server', 'proxy.ts'), 'utf8');
		expect(proxySrc).toMatch(/SESSION_COOKIE/);
		expect(proxySrc).toMatch(/resolveUpstreamUrl/);
		expect(proxySrc).toMatch(/authorization/);
		const shared = readFileSync(join('src', 'lib', 'session.ts'), 'utf8');
		expect(shared).toMatch(/coding_session/);
	});

	it('keeps the CSP strict: self-only connect-src, no unsafe-inline scripts or styles', () => {
		expect(CSP_DIRECTIVES['connect-src']).toEqual(['self']);
		expect(CSP_DIRECTIVES['script-src']).toEqual(['self']);
		expect(CSP_DIRECTIVES['default-src']).toEqual(['self']);
		expect(CSP_DIRECTIVES['style-src']).not.toContain('unsafe-inline');
		expect(CSP_DIRECTIVES['style-src-attr']).toEqual(['unsafe-inline']);
		expect(CSP_DIRECTIVES['form-action']).toEqual(['self']);
	});
});
