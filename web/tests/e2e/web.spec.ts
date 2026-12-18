import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { gzipSync } from 'node:zlib';

const WEB = 'http://127.0.0.1:3410';
const STUB = 'http://127.0.0.1:3411';
const KC = 'http://127.0.0.1:3412';

// The root layout sets data-hydrated on <html> in onMount. Server-rendered controls are
// visible before Svelte attaches its bindings, so every full-page navigation must wait
// for this marker before interacting with controls.
async function waitForHydration(page: Page) {
	await expect(page.locator('html')).toHaveAttribute('data-hydrated', 'true');
}

async function jsonFrom<T>(res: { json(): Promise<unknown> }): Promise<T> {
	return (await res.json()) as T;
}

interface KeycloakStats {
	authRequests: number;
	tokenRequests: number;
	codeExchanges: number;
	refreshCount: number;
	refreshFailures: number;
	logoutCount: number;
	lastLogout: {
		client_id: string;
		post_logout_redirect_uri: string;
		id_token_hint_present: boolean;
	} | null;
}

interface UpstreamStats {
	hits: number;
	authRequests: number;
	authFailures: number;
	lastAuthorization: string | null;
	lastRejectedAuthorization: string | null;
	authorizationHistory: string[];
	lastPayload: { sub?: string; tenant_id?: string; iss?: string } | null;
	lastJobPayload: Record<string, any> | null;
	jobPayloads: Record<string, any>[];
	sourceUploads: { id: string; sha256: string; bytes: number; files: number }[];
	lastBuildRequest: Record<string, any> | null;
	buildRequests: Record<string, any>[];
	workspaceApplyRequests: { id: string; expected_revision?: number; ops: any[] }[];
}

async function kcStats(request: APIRequestContext): Promise<KeycloakStats> {
	return jsonFrom<KeycloakStats>(await request.get(`${KC}/__stats`));
}

async function upstreamStats(request: APIRequestContext): Promise<UpstreamStats> {
	return jsonFrom<UpstreamStats>(await request.get(`${STUB}/__stats`));
}

async function kcControl(request: APIRequestContext, data: Record<string, unknown>) {
	const res = await request.post(`${KC}/__control`, { data });
	expect(res.ok()).toBe(true);
}

async function upstreamControl(request: APIRequestContext, data: Record<string, unknown>) {
	const res = await request.post(`${STUB}/__control`, { data });
	expect(res.ok()).toBe(true);
}

function bearerToken(stats: UpstreamStats): string {
	expect(stats.lastAuthorization).toMatch(/^Bearer /);
	return (stats.lastAuthorization ?? '').slice('Bearer '.length);
}

// The encrypted session is stored across ordered `coding_s0`, `coding_s1`, … chunk cookies
// (value format `index.total.data`); `coding_session` is the legacy single-cookie name.
type CookieLike = { name: string; value: string };

function sessionChunkCookies(cookies: CookieLike[]): CookieLike[] {
	return cookies
		.filter((c) => /^coding_s\d+$/.test(c.name))
		.sort((a, b) => Number(a.name.slice('coding_s'.length)) - Number(b.name.slice('coding_s'.length)));
}

function hasSessionCookie(cookies: CookieLike[]): boolean {
	return cookies.some((c) => c.name === 'coding_session' || /^coding_s\d+$/.test(c.name));
}

function chunkPayload(value: string): string {
	const first = value.indexOf('.');
	const second = value.indexOf('.', first + 1);
	return value.slice(second + 1);
}

function sessionCookiePayload(cookies: CookieLike[]): string {
	return sessionChunkCookies(cookies)
		.map((c) => chunkPayload(c.value))
		.join('');
}

// Visiting a protected path while signed out runs the full OIDC redirect chain through the
// deterministic mock Keycloak, whose /auth endpoint auto-approves and returns a code.
async function signInViaKeycloak(page: Page, next = '/') {
	await page.goto(next);
	await waitForHydration(page);
}

async function expectNoHorizontalScroll(page: Page) {
	const sizes = await page.evaluate(() => ({
		doc: document.documentElement.scrollWidth,
		body: document.body.scrollWidth,
		win: window.innerWidth,
	}));
	expect(sizes.doc, JSON.stringify(sizes)).toBeLessThanOrEqual(sizes.win + 1);
	expect(sizes.body, JSON.stringify(sizes)).toBeLessThanOrEqual(sizes.win + 1);
}

// ── Test fixtures: small ustar archives uploaded through the Repositories page ─────────────

function tarOctal(value: number, width: number): string {
	return value.toString(8).padStart(width - 1, '0') + '\0';
}

function makeTarGz(files: Record<string, string>): Buffer {
	const parts: Buffer[] = [];
	for (const [path, text] of Object.entries(files)) {
		const data = Buffer.from(text, 'utf8');
		const header = Buffer.alloc(512, 0);
		header.write(path, 0, 100, 'utf8');
		header.write('0000644\0', 100, 8, 'ascii');
		header.write('0000000\0', 108, 8, 'ascii');
		header.write('0000000\0', 116, 8, 'ascii');
		header.write(tarOctal(data.length, 12), 124, 12, 'ascii');
		header.write(tarOctal(Math.floor(Date.now() / 1000), 12), 136, 12, 'ascii');
		header.fill(0x20, 148, 156);
		header.write('0', 156, 1, 'ascii');
		header.write('ustar\0', 257, 6, 'ascii');
		header.write('00', 263, 2, 'ascii');
		let sum = 0;
		for (const byte of header) sum += byte;
		header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
		parts.push(header, data);
		const pad = (512 - (data.length % 512)) % 512;
		if (pad > 0) parts.push(Buffer.alloc(pad, 0));
	}
	parts.push(Buffer.alloc(1024, 0));
	return gzipSync(Buffer.concat(parts));
}

const PY_REPO_FILES: Record<string, string> = {
	'src/main.py':
		'def greet(name):\n    return f"hello {name}"\n\ndef main():\n    print(greet("world"))\n',
	'src/util.py': 'def add(a, b):\n    return a + b\n',
};

const TS_REPO_FILES: Record<string, string> = {
	'src/app.ts':
		'export function handle(name: string) {\n  return `hello ${name}`;\n}\n\nexport const version = 1;\n',
	'src/index.ts': 'export const ready = true;\n',
};

interface SetupRepo {
	name: string;
	files: Record<string, string>;
}

async function createProjectViaUi(page: Page, name: string): Promise<string> {
	await signInViaKeycloak(page, '/');
	await expect(page).toHaveURL(`${WEB}/projects`);
	await page.locator('#project-name').fill(name);
	await page.getByRole('button', { name: 'Create project' }).click();
	await page.waitForURL(/\/projects\/proj-\d+$/);
	await expect(page.getByRole('heading', { name, level: 1 })).toBeVisible();
	const id = new URL(page.url()).pathname.split('/').pop() ?? '';
	expect(id).toMatch(/^proj-\d+$/);
	return id;
}

async function addRepositoryViaUpload(page: Page, repo: SetupRepo) {
	const archiveName = `${repo.name}.tar.gz`;
	await page.locator('#repo-name').fill(repo.name);
	await page
		.locator('#repo-archive')
		.setInputFiles({ name: archiveName, mimeType: 'application/gzip', buffer: makeTarGz(repo.files) });
	await expect(page.locator('.selected-file')).toContainText(archiveName);
	await page.getByRole('button', { name: 'Upload archive and add repository' }).click();
	await expect(page.getByTestId('repo-notice')).toContainText(`Added repository "${repo.name}"`);
	await expect(page.locator('table.tbl tbody')).toContainText(repo.name);
}

async function createProjectWithRepos(
	page: Page,
	name: string,
	repos: SetupRepo[],
): Promise<{ projectId: string; workspaceIds: string[] }> {
	const projectId = await createProjectViaUi(page, name);
	await page.getByTestId('project-tab-repositories').click();
	await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/repositories$`));
	for (const repo of repos) {
		await addRepositoryViaUpload(page, repo);
	}
	const workspaceIds = repos.map((_, index) => {
		const n = String(index + 1).padStart(4, '0');
		return `ws-${n}`;
	});
	return { projectId, workspaceIds };
}

async function postSameOrigin(page: Page, path: string, data: Record<string, unknown>) {
	return page.request.post(`${WEB}${path}`, {
		data,
		headers: {
			origin: WEB,
			'sec-fetch-site': 'same-origin',
			'content-type': 'application/json',
		},
	});
}

test.beforeEach(async ({ request }) => {
	await kcControl(request, { reset: true });
	await upstreamControl(request, { reset: true });
});

test('healthz answers 200 without authentication', async ({ request }) => {
	const res = await request.get('/healthz');
	expect(res.status()).toBe(200);
	expect(await res.text()).toBe('ok');
});

test('an unauthenticated visit signs in through Keycloak and stores only an encrypted v2 cookie', async ({
	page,
	context,
	request,
}) => {
	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(page.getByRole('heading', { name: 'Jobs', level: 1 })).toBeVisible();

	const cookies = await context.cookies();
	const sessionChunks = sessionChunkCookies(cookies);
	expect(sessionChunks.length).toBeGreaterThanOrEqual(1);
	expect(sessionChunks.map((c) => c.name)).toEqual(sessionChunks.map((_, i) => `coding_s${i}`));
	for (const chunk of sessionChunks) {
		expect(chunk.value).toMatch(/^\d+\.\d+\./);
		expect(Buffer.byteLength(chunk.value, 'utf8')).toBeLessThanOrEqual(3200);
		const full = (await context.cookies()).find((c) => c.name === chunk.name);
		expect(full?.value).toBe(chunk.value);
		expect(full?.httpOnly).toBe(true);
		expect((full?.sameSite ?? '').toLowerCase()).toBe('lax');
	}
	const sessionPayload = sessionCookiePayload(cookies);
	expect(sessionPayload.startsWith('v2.')).toBe(true);
	expect(hasSessionCookie(cookies)).toBe(true);
	expect(cookies.find((c) => c.name === 'coding_session')).toBeUndefined();
	expect(cookies.find((c) => c.name === 'coding_oidc')).toBeUndefined();
	const idCookie = cookies.find((c) => c.name === 'coding_id');
	expect(idCookie?.value.startsWith('v2.')).toBe(true);
	expect(idCookie?.httpOnly).toBe(true);

	const stats = await upstreamStats(request);
	const token = bearerToken(stats);
	expect(token.split('.')).toHaveLength(3);
	expect(stats.lastPayload?.tenant_id).toBe('0195f48b-d000-7000-8000-000000000099');
	expect(sessionPayload).not.toContain(token);
	expect(sessionChunks.map((c) => c.value).join('')).not.toContain(token);
	expect(idCookie?.value).not.toContain(token);

	const leak = await page.evaluate(() => ({
		local: JSON.stringify(localStorage),
		session: JSON.stringify(sessionStorage),
		html: document.documentElement.innerHTML,
		href: location.href,
	}));
	expect(JSON.stringify(leak)).not.toContain(token);
	expect(leak.href).not.toContain('code=');
	expect(leak.href).not.toContain('state=');
	expect(leak.html).not.toContain(token);

	const kc = await kcStats(request);
	expect(kc.authRequests).toBeGreaterThanOrEqual(1);
	expect(kc.codeExchanges).toBeGreaterThanOrEqual(1);
	expect(kc.tokenRequests).toBeGreaterThanOrEqual(1);
});

test('a tampered OIDC state is rejected and lands on the login error page', async ({ page, context }) => {
	// Capture the transaction without following the redirect to Keycloak (shares the context
	// cookie jar, so the sealed coding_oidc state cookie is stored for the callback).
	const start = await context.request.get('/login?next=%2Fjobs', { maxRedirects: 0 });
	expect(start.status()).toBe(303);
	const authUrl = new URL(start.headers()['location'] ?? '');
	const state = authUrl.searchParams.get('state') ?? '';
	const redirect = authUrl.searchParams.get('redirect_uri') ?? '';
	expect(state).not.toBe('');
	expect(redirect).toBe(`${WEB}/auth/callback`);
	expect((await context.cookies()).find((c) => c.name === 'coding_oidc')).toBeTruthy();

	const callback = new URL(redirect);
	callback.searchParams.set('code', 'tampered-code');
	callback.searchParams.set('state', `${state}-tampered`);
	await page.goto(callback.toString());
	await waitForHydration(page);
	await expect(page).toHaveURL(/\/login\?error=auth_failed$/);
	await expect(page.getByText('Sign-in could not be completed. Please try again.')).toBeVisible();
	await expect(page.getByRole('link', { name: 'Sign in with Keycloak' })).toBeVisible();
	const cookies = await context.cookies();
	expect(hasSessionCookie(cookies)).toBe(false);
	expect(cookies.find((c) => c.name === 'coding_oidc')).toBeUndefined();
});

test('a denied Keycloak login shows the denied message without a session', async ({
	page,
	context,
	request,
}) => {
	await kcControl(request, { denyNextAuth: true });
	await page.goto('/login');
	await waitForHydration(page);
	await expect(page).toHaveURL(/\/login\?error=keycloak_denied$/);
	await expect(page.getByText('Sign-in was cancelled or denied by Keycloak.')).toBeVisible();
	expect(hasSessionCookie(await context.cookies())).toBe(false);
});

test('an expired access token is refreshed server-side and upstream receives a new bearer', async ({
	page,
	context,
	request,
}) => {
	await kcControl(request, { accessTokenTtl: 1 });
	// /projects makes a single upstream read after its session guard, so the near-expiry
	// refresh sequence is deterministic without concurrent refresh-token rotation.
	await signInViaKeycloak(page, '/projects');
	await expect(page).toHaveURL(`${WEB}/projects`);

	const firstStub = await upstreamStats(request);
	const firstToken = bearerToken(firstStub);
	const firstKc = await kcStats(request);
	const firstCookie = sessionChunkCookies(await context.cookies())
		.map((c) => c.value)
		.join('|');
	expect(sessionCookiePayload(await context.cookies()).startsWith('v2.')).toBe(true);

	// Let the short-lived access token expire, then load again: the server refreshes first.
	await page.waitForTimeout(1300);
	await page.goto('/projects');
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/projects`);

	const secondStub = await upstreamStats(request);
	const secondToken = bearerToken(secondStub);
	const secondKc = await kcStats(request);
	const secondCookie = sessionChunkCookies(await context.cookies())
		.map((c) => c.value)
		.join('|');
	expect(sessionCookiePayload(await context.cookies()).startsWith('v2.')).toBe(true);
	expect(secondKc.refreshCount).toBeGreaterThan(firstKc.refreshCount);
	expect(secondToken).not.toBe(firstToken);
	expect(secondCookie).not.toBe(firstCookie);
	expect(secondStub.authFailures).toBe(0);
});

test('refresh failure invalidates the session cookie and the proxy answers 401', async ({
	page,
	context,
	request,
}) => {
	await signInViaKeycloak(page, '/jobs');
	await expect(page).toHaveURL(`${WEB}/jobs`);

	await kcControl(request, { invalidateRefresh: true });
	// Upstream rejects once so the proxy must force a refresh; the mock returns invalid_grant.
	await upstreamControl(request, { force401Times: 1 });
	const before = await kcStats(request);

	const res = await context.request.post('/api/jobs/list', {
		data: { limit: 1 },
		headers: {
			origin: WEB,
			'sec-fetch-site': 'same-origin',
			'content-type': 'application/json',
		},
	});
	expect(res.status()).toBe(401);
	expect(await res.json()).toEqual({
		error: { code: 'unauthorized', message: 'Sign in to continue', retryable: false },
	});
	const cookies = await context.cookies();
	expect(hasSessionCookie(cookies)).toBe(false);
	expect(cookies.find((c) => c.name === 'coding_id')).toBeUndefined();
	const after = await kcStats(request);
	expect(after.refreshFailures).toBeGreaterThan(before.refreshFailures);
});

test('an upstream 401 triggers one server-side refresh and a retry with the new bearer', async ({
	page,
	context,
	request,
}) => {
	await signInViaKeycloak(page, '/jobs');
	await expect(page).toHaveURL(`${WEB}/jobs`);
	const beforeStub = await upstreamStats(request);
	const beforeToken = bearerToken(beforeStub);
	const beforeKc = await kcStats(request);

	await upstreamControl(request, { force401Times: 1 });
	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(page.getByRole('heading', { name: 'Jobs', level: 1 })).toBeVisible();

	const afterStub = await upstreamStats(request);
	const afterToken = bearerToken(afterStub);
	const afterKc = await kcStats(request);
	expect(afterToken).not.toBe(beforeToken);
	expect(afterStub.lastRejectedAuthorization).toBe(`Bearer ${beforeToken}`);
	expect(afterKc.refreshCount).toBeGreaterThan(beforeKc.refreshCount);
	expect(hasSessionCookie(await context.cookies())).toBe(true);
});

test('402 and 403 licence denials show actionable messages and keep the session', async ({
	page,
	context,
	request,
}) => {
	await signInViaKeycloak(page, '/jobs');
	await expect(page).toHaveURL(`${WEB}/jobs`);

	await upstreamControl(request, { licenceDenial: 'license_required' });
	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(
		page
			.getByText('Your Keycloak account has no active coding licence (tenant/app not entitled).')
			.first(),
	).toBeVisible();
	expect(hasSessionCookie(await context.cookies())).toBe(true);
	await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();

	await upstreamControl(request, { licenceDenial: 'realm_owner_mismatch' });
	await page.reload();
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(
		page.getByText('Your account is not authorized for the coding app.').first(),
	).toBeVisible();
	expect(hasSessionCookie(await context.cookies())).toBe(true);
});

test('sign out clears the local session and ends the Keycloak session', async ({
	page,
	context,
	request,
}) => {
	await signInViaKeycloak(page, '/');
	await expect(page).toHaveURL(`${WEB}/projects`);
	const before = await kcStats(request);

	await page.getByRole('button', { name: 'Sign out' }).click();
	await expect(page).toHaveURL(`${WEB}/login?logged_out=1`);
	await waitForHydration(page);
	await expect(page.getByText('You have been signed out.')).toBeVisible();
	await expect(page.getByRole('link', { name: 'Sign in with Keycloak' })).toBeVisible();

	const cookies = await context.cookies();
	expect(hasSessionCookie(cookies)).toBe(false);
	expect(cookies.find((c) => c.name === 'coding_id')).toBeUndefined();
	expect(cookies.find((c) => c.name === 'coding_oidc')).toBeUndefined();
	expect(cookies.find((c) => c.name === 'coding_logout')).toBeUndefined();

	const after = await kcStats(request);
	expect(after.logoutCount).toBe(before.logoutCount + 1);
	expect(after.lastLogout).toEqual({
		client_id: 'coding-web',
		post_logout_redirect_uri: `${WEB}/login`,
		id_token_hint_present: true,
	});
});

test('the access page keeps the licence-token MCP snippet and explains Keycloak sign-in', async ({
	page,
	context,
}) => {
	await signInViaKeycloak(page, '/access');
	await expect(page).toHaveURL(`${WEB}/access`);
	await expect(page.getByRole('heading', { name: 'Access' })).toBeVisible();
	await expect(page.getByTestId('api-base')).toHaveText('https://api.nonagentic.ai/coding');
	await expect(page.getByTestId('mcp-endpoint')).toHaveText('https://api.nonagentic.ai/coding/mcp');
	await expect(page.getByTestId('auth-header')).toHaveText('Authorization: Bearer <licence-token>');
	await expect(page.getByTestId('curl-snippet')).toContainText('https://api.nonagentic.ai/coding/mcp');
	await expect(page.getByTestId('curl-snippet')).toContainText('"method":"initialize"');
	const config = (await page.getByTestId('client-config').textContent()) ?? '';
	const parsed = JSON.parse(config) as { command: string; env: Record<string, string> };
	expect(parsed.command).toBe('coding-mcp');
	expect(parsed.env.CODING_URL).toBe('https://api.nonagentic.ai/coding');
	expect(parsed.env.CODING_TOKEN).toBe('<licence-token>');
	expect(parsed.env.CODING_TENANT).toBe('<tenant-id>');
	expect(parsed.env.CODING_MCP_JOURNAL).toBeTruthy();
	await expect(page.getByText('Console sign-in vs API credential')).toBeVisible();
	const bodyText = ((await page.locator('body').textContent()) ?? '').replace(/\s+/g, ' ');
	expect(bodyText).toContain('not the MCP/API/CLI credential');
	expect(bodyText).toContain('never shown by this console');
	expect(await page.content()).not.toContain('eyJ');
	const sessionChunkList = sessionChunkCookies(await context.cookies());
	expect(sessionChunkList.length).toBeGreaterThanOrEqual(1);
	expect(sessionChunkList.every((c) => Buffer.byteLength(c.value, 'utf8') <= 3200)).toBe(true);
	expect(sessionCookiePayload(await context.cookies()).startsWith('v2.')).toBe(true);
});

test('an unauthenticated proxy request gets 401 and never reaches upstream', async ({ request }) => {
	const before = await upstreamStats(request);
	const res = await request.post('/api/jobs/list', {
		data: { limit: 1 },
		headers: {
			origin: WEB,
			'sec-fetch-site': 'same-origin',
			'content-type': 'application/json',
		},
	});
	expect(res.status()).toBe(401);
	expect(await res.json()).toEqual({
		error: { code: 'unauthorized', message: 'Sign in to continue', retryable: false },
	});
	const get = await request.get('/api/jobs/list');
	expect(get.status()).toBe(401);
	const after = await upstreamStats(request);
	expect(after.hits).toBe(before.hits);
});

// ── New IA acceptance flows ────────────────────────────────────────────────────────────────

test('app lands on Projects, creates a project, uploads two repositories and shows overview stats and language mix', async ({
	page,
	request,
}) => {
	// Opening the app while signed out signs in and lands on /projects (redirect from /).
	await page.goto('/');
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/projects`);
	await expect(page.getByRole('heading', { name: 'Projects', level: 1 })).toBeVisible();
	await expect(page.getByTestId('projects-empty')).toBeVisible();

	await page.locator('#project-name').fill('Demo project');
	await page.getByRole('button', { name: 'Create project' }).click();
	await page.waitForURL(/\/projects\/proj-\d+$/);
	const projectId = new URL(page.url()).pathname.split('/').pop() ?? '';
	expect(projectId).toMatch(/^proj-\d+$/);
	await expect(page.getByRole('heading', { name: 'Demo project', level: 1 })).toBeVisible();
	await expect(page.getByTestId('overview-no-repos')).toBeVisible();

	// Repositories tab: upload two archives with different languages via POST /api/sources,
	// POST /api/workspaces and POST /api/projects/add_repo.
	await page.getByTestId('project-tab-repositories').click();
	await expect(page).toHaveURL(`${WEB}/projects/${projectId}/repositories`);
	await addRepositoryViaUpload(page, { name: 'python-svc', files: PY_REPO_FILES });
	await addRepositoryViaUpload(page, { name: 'ts-app', files: TS_REPO_FILES });

	const repoTable = page.locator('table.tbl tbody');
	await expect(repoTable).toContainText('python-svc');
	await expect(repoTable).toContainText('ws-0001');
	await expect(repoTable).toContainText('ts-app');
	await expect(repoTable).toContainText('ws-0002');
	await expect(repoTable).toContainText('uploaded archive');

	// Overview: combined stats and language mix from both repositories.
	await page.getByTestId('project-tab-overview').click();
	await expect(page).toHaveURL(`${WEB}/projects/${projectId}`);
	const statsSection = page.getByLabel('Combined project statistics');
	await expect(statsSection.locator('.kpi', { hasText: 'Files' }).locator('.kv-val')).toHaveText('4');
	await expect(statsSection.locator('.kpi', { hasText: 'Languages' }).locator('.kv-val')).toHaveText('2');
	await expect(statsSection.locator('.kpi', { hasText: 'Symbols' }).locator('.kv-val')).toHaveText('6');

	const languagesCard = page
		.locator('section.card')
		.filter({ has: page.getByRole('heading', { name: 'Languages', exact: true }) });
	await expect(languagesCard.locator('.bar-row', { hasText: 'Python' })).toContainText('2 files');
	await expect(languagesCard.locator('.bar-row', { hasText: 'TypeScript' })).toContainText('2 files');
	const repoCard = page
		.locator('section.card section.card')
		.filter({ has: page.getByRole('heading', { name: 'python-svc', exact: true }) })
		.first();
	await expect(repoCard).toContainText('uploaded archive');
	await expect(repoCard).toContainText('Python');

	const listRes = await page.request.post(`${WEB}/api/projects/list`, {
		data: { limit: 10 },
		headers: { origin: WEB, 'sec-fetch-site': 'same-origin', 'content-type': 'application/json' },
	});
	expect(listRes.ok()).toBe(true);
	const listBody = (await listRes.json()) as { projects: { id: string; name: string; repos: unknown[] }[] };
	expect(listBody.projects[0]).toMatchObject({ id: projectId, name: 'Demo project' });
	expect(listBody.projects[0]?.repos).toHaveLength(2);

	const upstream = await upstreamStats(request);
	expect(upstream.authFailures).toBe(0);
	expect(upstream.lastPayload?.tenant_id).toBe('0195f48b-d000-7000-8000-000000000099');
});

test('project Graph, Architecture and Insights pages render both repositories', async ({ page }) => {
	const { projectId } = await createProjectWithRepos(page, 'Graph project', [
		{ name: 'python-svc', files: PY_REPO_FILES },
		{ name: 'ts-app', files: TS_REPO_FILES },
	]);

	await page.getByTestId('project-tab-graph').click();
	await expect(page).toHaveURL(`${WEB}/projects/${projectId}/graph`);
	const summary = page.getByTestId('graph-summary');
	await expect(summary).toContainText('12');
	await expect(summary).toContainText('nodes');
	const repoFilter = page.locator('#graph-repo-filter');
	await expect(repoFilter.locator('option', { hasText: 'python-svc' })).toHaveCount(1);
	await expect(repoFilter.locator('option', { hasText: 'ts-app' })).toHaveCount(1);
	const parseStatusCard = page
		.locator('section.card')
		.filter({ has: page.getByRole('heading', { name: 'Repository parse status' }) })
		.first();
	await expect(parseStatusCard.locator('table.tbl')).toContainText('python-svc');
	await expect(parseStatusCard.locator('table.tbl')).toContainText('ts-app');
	await page.locator('#graph-search').fill('main.py');
	await expect(summary).toContainText('1');
	await page.locator('#graph-search').fill('');
	await expect(summary).toContainText('12');

	await page.getByTestId('graph-tab-architecture').click();
	await expect(page.locator('section.card', { hasText: 'Components ·' }).first()).toBeVisible();
	await expect(page.locator('section.card').filter({ hasText: 'python-svc' }).first()).toContainText('src');
	await expect(page.locator('section.card').filter({ hasText: 'ts-app' }).first()).toContainText('src');

	await page.getByTestId('project-tab-insights').click();
	await expect(page).toHaveURL(`${WEB}/projects/${projectId}/insights`);
	const languageMix = page
		.locator('section.card')
		.filter({ has: page.getByRole('heading', { name: 'Language mix', exact: true }) });
	await expect(languageMix.locator('.bar-row', { hasText: 'Python' })).toContainText('2 files');
	await expect(languageMix.locator('.bar-row', { hasText: 'TypeScript' })).toContainText('2 files');
	const repoStatsCard = page
		.locator('section.card')
		.filter({ has: page.getByRole('heading', { name: 'Repositories', exact: true }) })
		.first();
	await expect(repoStatsCard).toContainText('python-svc');
	await expect(repoStatsCard).toContainText('ts-app');
	await expect(page.getByTestId('insights-analyses')).toContainText('python-svc');
	await expect(page.getByTestId('insights-analyses')).toContainText('ts-app');
	await expect(page.getByTestId('insights-security')).toContainText('python-svc');
	await expect(page.getByTestId('insights-contracts')).toContainText('No contract job results yet');
});

test('Actions page renders the catalog, submits a typed analyze action and the job polls to a typed result with artifacts', async ({
	page,
	request,
}) => {
	const { projectId } = await createProjectWithRepos(page, 'Action project', [
		{ name: 'python-svc', files: PY_REPO_FILES },
	]);

	await page.getByTestId('project-tab-actions').click();
	await expect(page).toHaveURL(`${WEB}/projects/${projectId}/actions`);
	await expect(page.getByTestId('action-count')).toHaveText(/\d+ of \d+ actions/);
	await expect(page.getByTestId('action-group-execution')).toBeVisible();
	await expect(page.getByTestId('action-group-contracts')).toBeVisible();
	await expect(page.getByTestId('action-none')).toBeVisible();

	// Search filters the catalogue.
	await page.getByLabel('Search actions').fill('analyze');
	await expect(page.getByTestId('action-job.analyze')).toBeVisible();
	await expect(page.getByTestId('action-job.test')).toHaveCount(0);
	await page.getByLabel('Search actions').fill('');

	await page.getByTestId('action-job.analyze').click();
	await expect(page.getByTestId('field-source')).toBeVisible();
	const sourceField = page.getByTestId('field-source');
	await expect(sourceField.locator('select').first()).toHaveValue('workspace');
	await expect(sourceField.locator('input').first()).toHaveValue('ws-0001');
	const families = page.getByTestId('field-families');
	await families.getByRole('button', { name: 'Add item' }).click();
	await families.locator('select').selectOption('duplication');
	await expect(page.getByTestId('action-badges')).toContainText('Job');

	await page.getByRole('button', { name: 'Submit action' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);
	const jobId = new URL(page.url()).pathname.split('/').pop() ?? '';
	expect(jobId).toMatch(/^job-\d+$/);
	await expect(page.getByRole('heading', { name: `Job ${jobId}`, level: 1 })).toBeVisible();

	// Job page polls events until the job reaches a terminal state and renders the typed result.
	await expect(page.locator('.detail-status')).toContainText('succeeded', { timeout: 15_000 });
	await expect(page.getByTestId('duplication-report')).toBeVisible();
	const report = page.getByTestId('duplication-report');
	await expect(report).toContainText('Files analysed');
	await expect(report).toContainText('1,840');
	await expect(report).toContainText('Duplicated lines');
	await expect(report).toContainText('96');
	const clusters = page.getByTestId('duplication-cluster');
	await expect(clusters).toHaveCount(2);
	await expect(clusters.first()).toContainText('exact');
	await expect(clusters.first()).toContainText('src/billing/charge.rs:12–33');
	await expect(clusters.nth(1)).toContainText('near');
	await expect(clusters.nth(1)).toContainText('75%');
	await expect(page.getByTestId('raw-json')).toHaveCount(1);
	await expect(page.locator('.timeline')).toContainText('queued');
	await expect(page.locator('.timeline')).toContainText('finished');

	// Job context and stored artifact are shown on the detail page.
	await expect(page.getByTestId('job-context-project')).toContainText('Action project');
	await expect(page.getByTestId('job-context-action')).toContainText('job.analyze');
	await expect(page.getByTestId('artifact-list')).toBeVisible();
	const artifact = page.getByTestId('artifact-item');
	await expect(artifact).toContainText('duplication_report');
	await expect(artifact).toContainText('json');
	await expect(artifact).toContainText('complete');
	await expect(artifact).toContainText('sha256');
	const downloadHref = await page.getByTestId('artifact-download').getAttribute('href');
	expect(downloadHref).toContain(`/jobs/${jobId}/artifact?kind=duplication_report`);
	const download = await page.request.get(`${WEB}${downloadHref}`);
	expect(download.status()).toBe(200);
	expect(download.headers()['content-type']).toContain('application/json');
	const artifactJson = (await download.json()) as { duplicated_lines: number };
	expect(artifactJson.duplicated_lines).toBe(96);

	const stats = await upstreamStats(request);
	expect(stats.authFailures).toBe(0);
	expect(stats.lastBuildRequest).toMatchObject({
		action_id: 'job.analyze',
		fields: {
			source: { kind: 'workspace', id: 'ws-0001' },
			families: ['duplication'],
			timeout_seconds: 900,
		},
	});
	expect(stats.lastJobPayload).toMatchObject({
		kind: 'analyze',
		input: {
			source: { kind: 'workspace', id: 'ws-0001' },
			analyze: { families: ['duplication'] },
		},
		timeout_seconds: 900,
		context: {
			project_id: projectId,
			project_name: 'Action project',
			action_id: 'job.analyze',
			workspace_id: 'ws-0001',
		},
	});
	expect(stats.lastPayload?.tenant_id).toBe('0195f48b-d000-7000-8000-000000000099');
});

test('Actions page contract check renders violations, warnings and parse errors', async ({
	page,
	request,
}) => {
	const { projectId } = await createProjectWithRepos(page, 'Contract project', [
		{ name: 'python-svc', files: PY_REPO_FILES },
	]);
	await page.getByTestId('project-tab-actions').click();
	await expect(page).toHaveURL(`${WEB}/projects/${projectId}/actions`);

	await page.getByTestId('action-contract.check').click();
	await expect(page.getByTestId('field-source')).toBeVisible();
	await expect(page.locator('#action-contract\\.check-mode')).toHaveValue('check');
	await page.getByRole('button', { name: 'Submit action' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);
	await expect(page.locator('.detail-status')).toContainText('succeeded', { timeout: 15_000 });

	// Structured coding.contracts/1 report.
	await expect(page.getByTestId('contract-report-section')).toBeVisible();
	const report = page.getByTestId('contract-report');
	await expect(report).toHaveCount(1);
	await expect(report).toContainText('API contract check');
	await expect(report).toContainText('coding.contracts/1');
	await expect(report).toContainText('failed');
	await expect(report).toContainText('Files scanned');
	await expect(report).toContainText('42');
	await expect(report).toContainText('FAIL findings');
	const violation = page.getByTestId('contract-violation');
	await expect(violation).toHaveCount(1);
	await expect(violation.first()).toContainText('FAIL');
	await expect(violation.first()).toContainText('unknown_route');
	await expect(violation.first()).toContainText('no matching server route exists');
	await expect(violation.first()).toContainText('GET /api/missing');
	await expect(violation.first()).toContainText('src/api.ts:12');
	await expect(violation.first()).toContainText('Suggestion:');
	const warning = page.getByTestId('contract-warning');
	await expect(warning).toHaveCount(1);
	await expect(warning.first()).toContainText('WARN');
	await expect(warning.first()).toContainText('opaque_call');
	await expect(warning.first()).toContainText('Dynamic client path cannot be resolved statically');
	const parseError = page.getByTestId('contract-parse-error');
	await expect(parseError).toHaveCount(1);
	await expect(parseError.first()).toContainText('src/weird.ts:7');
	await expect(parseError.first()).toContainText('Unexpected token');
	await expect(report.getByTestId('contract-routes')).toContainText('/api/projects/list');
	await expect(page.getByTestId('checks-result')).toContainText('contract.check');
	await expect(page.getByTestId('raw-json')).toHaveCount(1);

	const stats = await upstreamStats(request);
	expect(stats.lastJobPayload).toMatchObject({
		kind: 'contract',
		input: { source: { kind: 'workspace', id: 'ws-0001' }, mode: 'check' },
		timeout_seconds: 900,
		context: { project_id: projectId, action_id: 'contract.check', workspace_id: 'ws-0001' },
	});
});

test('Files page opens a file, selects a symbol, previews a diff, applies with expected_revision, uploads and copies', async ({
	page,
	request,
}) => {
	const { projectId } = await createProjectWithRepos(page, 'Files project', [
		{ name: 'python-svc', files: PY_REPO_FILES },
	]);

	await page.getByTestId('project-tab-files').click();
	await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/files`));
	await expect(page.getByTestId('files-workspace-meta')).toContainText('Workspace ws-0001 · revision r0');

	// Open src/main.py from the tree.
	await page.locator('.tree-row.dir', { hasText: 'src' }).click();
	const fileButton = page.locator('.tree-row.file', { hasText: 'main.py' });
	await expect(fileButton).toBeVisible();
	await fileButton.click();
	await expect(page.getByTestId('files-code-view')).toContainText('def greet(name):');
	await expect(page.locator('#files-workspace')).toHaveValue('ws-0001');

	// Select the greet symbol; the line range and replacement are seeded.
	const symbol = page.locator('.sym', { hasText: 'greet' });
	await expect(symbol).toBeVisible();
	await symbol.click();
	await expect(page.locator('#files-start-line')).toHaveValue('1');
	await expect(page.locator('#files-end-line')).toHaveValue('2');
	await expect(page.locator('#files-replacement')).toHaveValue('def greet(name):\n    return f"hello {name}"');

	await page
		.locator('#files-replacement')
		.fill('def greet(who):\n    return f"hi {who}"');
	const diff = page.getByTestId('unified-diff');
	await expect(diff).toBeVisible();
	await expect(diff).toContainText('-def greet(name):');
	await expect(diff).toContainText('+def greet(who):');
	await expect(page.getByText('preview only — not saved until applied')).toBeVisible();

	await page.getByRole('button', { name: 'Apply to workspace' }).click();
	await expect(page.locator('.toast:not(.err)')).toContainText('workspace revision r1');
	await expect(page.getByTestId('files-workspace-meta')).toContainText('revision r1');
	await expect(page.getByTestId('files-code-view')).toContainText('def greet(who):');
	await expect(page.getByTestId('files-revisions')).toContainText('r1');

	let stats = await upstreamStats(request);
	expect(stats.workspaceApplyRequests).toHaveLength(1);
	expect(stats.workspaceApplyRequests[0]).toMatchObject({
		id: 'ws-0001',
		expected_revision: 0,
		ops: [
			{
				op: 'edit',
				path: 'src/main.py',
				old_text: 'def greet(name):\n    return f"hello {name}"\n',
				new_text: 'def greet(who):\n    return f"hi {who}"\n',
				replace_all: false,
			},
		],
	});

	// Upload a file through the whole-file operations panel.
	await page
		.locator('.seg[aria-label="File operation"]')
		.getByRole('button', { name: 'Upload file' })
		.click();
	await page.locator('#ops-upload-file').setInputFiles({
		name: 'notes.txt',
		mimeType: 'text/plain',
		buffer: Buffer.from('notes from e2e\n', 'utf8'),
	});
	await expect(page.locator('.op-panel')).toContainText('Selected notes.txt');
	await page.locator('#ops-upload-path').fill('docs/notes.txt');
	await page.locator('.op-panel').getByRole('button', { name: 'Upload file', exact: true }).click();
	await expect(page.locator('.toast:not(.err)')).toContainText('workspace revision r2');
	await expect(page.getByTestId('files-workspace-meta')).toContainText('revision r2');
	stats = await upstreamStats(request);
	expect(stats.workspaceApplyRequests).toHaveLength(2);
	expect(stats.workspaceApplyRequests[1]).toMatchObject({
		id: 'ws-0001',
		expected_revision: 1,
		ops: [{ op: 'write', path: 'docs/notes.txt', text: 'notes from e2e\n' }],
	});

	// Copy the open file to a new path.
	await page.locator('.seg[aria-label="File operation"]').getByRole('button', { name: 'Copy' }).click();
	await page.locator('#ops-copy-from').fill('src/main.py');
	await page.locator('#ops-copy-to').fill('src/main_copy.py');
	await page.locator('.op-panel').getByRole('button', { name: 'Copy', exact: true }).click();
	await expect(page.locator('.toast:not(.err)')).toContainText('workspace revision r3');
	await expect(page.getByTestId('files-workspace-meta')).toContainText('revision r3');
	stats = await upstreamStats(request);
	expect(stats.workspaceApplyRequests).toHaveLength(3);
	expect(stats.workspaceApplyRequests[2]).toMatchObject({
		id: 'ws-0001',
		expected_revision: 2,
		ops: [{ op: 'copy', from: 'src/main.py', to: 'src/main_copy.py' }],
	});
	await page.locator('#files-path-filter').fill('main_copy.py');
	await expect(page.locator('.tree-row.file', { hasText: 'main_copy.py' })).toBeVisible();

	// The regenerated revision history lists r0 through r3.
	await expect(page.getByTestId('files-revisions')).toContainText('r0');
	await expect(page.getByTestId('files-revisions')).toContainText('r3');
});

test('Jobs history lists runs with context, filters by kind and status, and job detail shows artifacts', async ({
	page,
	request,
}) => {
	const projectName = 'History project';
	const { projectId, workspaceIds } = await createProjectWithRepos(page, projectName, [
		{ name: 'python-svc', files: PY_REPO_FILES },
	]);
	const workspaceId = workspaceIds[0];

	// Seed two finished jobs carrying project/repo/action context.
	const headers = {
		origin: WEB,
		'sec-fetch-site': 'same-origin',
		'content-type': 'application/json',
	};
	const first = await page.request.post(`${WEB}/api/jobs`, {
		data: {
			kind: 'analyze',
			input: {
				source: { kind: 'workspace', id: workspaceId },
				analyze: { families: ['duplication'] },
			},
			timeout_seconds: 900,
			context: {
				project_id: projectId,
				project_name: projectName,
				action_id: 'job.analyze',
				workspace_id: workspaceId,
			},
		},
		headers,
	});
	expect(first.status()).toBe(202);
	const analyzeJob = (await first.json()) as { id: string };
	const second = await page.request.post(`${WEB}/api/jobs`, {
		data: {
			kind: 'contract',
			input: { source: { kind: 'workspace', id: workspaceId }, mode: 'check' },
			timeout_seconds: 900,
			context: {
				project_id: projectId,
				project_name: projectName,
				action_id: 'contract.check',
				workspace_id: workspaceId,
			},
		},
		headers,
	});
	expect(second.status()).toBe(202);
	const contractJob = (await second.json()) as { id: string };
	for (const id of [analyzeJob.id, contractJob.id]) {
		// One poll past the queued event drives the mock job to its terminal state.
		const poll = await page.request.get(`${WEB}/api/jobs/${id}/events?after=1`);
		expect(poll.status()).toBe(200);
	}

	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page.getByRole('heading', { name: 'Jobs', level: 1 })).toBeVisible();
	await expect(page.getByTestId(`project-actions-${projectId}`)).toHaveAttribute(
		'href',
		`/projects/${projectId}/actions`,
	);

	const table = page.getByTestId('jobs-table');
	const contractRow = page.getByTestId(`job-row-${contractJob.id}`);
	const analyzeRow = page.getByTestId(`job-row-${analyzeJob.id}`);
	await expect(table).toBeVisible();
	await expect(contractRow).toContainText('contract');
	await expect(contractRow).toContainText(`project ${projectName}`);
	await expect(contractRow).toContainText('action contract.check');
	await expect(contractRow).toContainText(`workspace ${workspaceId}`);
	await expect(contractRow).toContainText('succeeded');
	await expect(analyzeRow).toContainText('analyze');
	await expect(analyzeRow).toContainText(`project ${projectName}`);
	await expect(analyzeRow).toContainText('action job.analyze');

	// Filter by kind and status through the history form.
	await page.selectOption('#filter-kind', 'analyze');
	await page.selectOption('#filter-status', 'succeeded');
	await page.getByRole('button', { name: 'Apply', exact: true }).click();
	await expect(page).toHaveURL(/\/jobs\?kind=analyze&status=succeeded$/);
	await expect(page.getByTestId('jobs-table').locator('tbody tr')).toHaveCount(1);
	await expect(page.getByTestId(`job-row-${analyzeJob.id}`)).toBeVisible();
	await expect(page.getByTestId(`job-row-${contractJob.id}`)).toHaveCount(0);

	await page.getByRole('link', { name: 'Clear' }).click();
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(page.getByTestId('jobs-table').locator('tbody tr')).toHaveCount(2);

	// Job detail shows context and stored artifacts.
	await page.getByTestId(`job-row-${analyzeJob.id}`).locator('td a').first().click();
	await expect(page).toHaveURL(new RegExp(`/jobs/${analyzeJob.id}$`));
	await waitForHydration(page);
	await expect(page.getByTestId('job-context-project')).toContainText(projectName);
	await expect(page.getByTestId('job-context-action')).toContainText('job.analyze');
	await expect(page.getByTestId('job-result')).toBeVisible();
	await expect(page.getByTestId('duplication-report')).toBeVisible();
	await expect(page.getByTestId('artifact-item')).toContainText('duplication_report');
	await expect(page.getByTestId('artifact-download')).toBeVisible();

	const stats = await upstreamStats(request);
	expect(stats.authFailures).toBe(0);
});

test('new IA pages are keyboard accessible and have no horizontal scroll at 390px', async ({
	page,
	request,
}) => {
	await page.setViewportSize({ width: 390, height: 844 });
	const { projectId, workspaceIds } = await createProjectWithRepos(page, 'Mobile project', [
		{ name: 'python-svc', files: PY_REPO_FILES },
	]);
	const workspaceId = workspaceIds[0];

	// Seed one finished job so the job detail page is covered too.
	const res = await postSameOrigin(page, '/api/jobs', {
		kind: 'analyze',
		input: { source: { kind: 'workspace', id: workspaceId }, analyze: { families: ['duplication'] } },
		timeout_seconds: 900,
		context: {
			project_id: projectId,
			project_name: 'Mobile project',
			action_id: 'job.analyze',
			workspace_id: workspaceId,
		},
	});
	expect(res.status()).toBe(202);
	const job = (await res.json()) as { id: string };
	await page.request.get(`${WEB}/api/jobs/${job.id}/events?after=1`);

	const checks: { path: string; ready: () => Promise<void> }[] = [
		{
			path: '/projects',
			ready: async () => {
				await expect(page.getByRole('heading', { name: 'Projects', level: 1 })).toBeVisible();
			},
		},
		{
			path: `/projects/${projectId}`,
			ready: async () => {
				await expect(page.getByLabel('Combined project statistics')).toBeVisible();
			},
		},
		{
			path: `/projects/${projectId}/repositories`,
			ready: async () => {
				await expect(page.locator('table.tbl tbody')).toContainText('python-svc');
			},
		},
		{
			path: `/projects/${projectId}/graph`,
			ready: async () => {
				await expect(page.getByTestId('graph-summary')).toBeVisible();
			},
		},
		{
			path: `/projects/${projectId}/insights`,
			ready: async () => {
				await expect(page.getByText('Language mix')).toBeVisible();
			},
		},
		{
			path: `/projects/${projectId}/actions`,
			ready: async () => {
				await expect(page.getByTestId('action-count')).toBeVisible();
			},
		},
		{
			path: `/projects/${projectId}/files`,
			ready: async () => {
				await expect(page.getByTestId('files-workspace-meta')).toBeVisible();
			},
		},
		{
			path: '/jobs',
			ready: async () => {
				await expect(page.getByTestId('jobs-table')).toBeVisible();
			},
		},
		{
			path: `/jobs/${job.id}`,
			ready: async () => {
				await expect(page.getByTestId('duplication-report')).toBeVisible();
			},
		},
	];
	for (const entry of checks) {
		await page.goto(entry.path);
		await waitForHydration(page);
		await entry.ready();
		await expectNoHorizontalScroll(page);
	}

	// Keyboard: project tabs are real links activated with Enter.
	await page.goto(`/projects/${projectId}`);
	await waitForHydration(page);
	const graphTab = page.getByTestId('project-tab-graph');
	await graphTab.focus();
	await expect(graphTab).toBeFocused();
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/graph$`));

	// Keyboard: actions page search -> target select tab order and action form opens with Enter.
	await page.goto(`/projects/${projectId}/actions`);
	await waitForHydration(page);
	await page.locator('#action-search').focus();
	await expect(page.locator('#action-search')).toBeFocused();
	await page.keyboard.press('Tab');
	await expect(page.locator('#action-target')).toBeFocused();
	const actionButton = page.getByTestId('action-job.analyze');
	await actionButton.focus();
	await page.keyboard.press('Enter');
	await expect(actionButton).toHaveAttribute('aria-pressed', 'true');
	await expect(page.getByTestId('field-source')).toBeVisible();
	await expectNoHorizontalScroll(page);
});
