import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const WEB = 'http://127.0.0.1:3410';
const STUB = 'http://127.0.0.1:3411';
const KC = 'http://127.0.0.1:3412';

// Minimal gzip-magic buffer accepted by the client-side prefix check (the mock does not
// decompress uploaded archives listed in the generic flow; folder packs are real gzip tars).
const GZIP_BUFFER = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02]);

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

async function uploadArchive(page: Page) {
	await page.locator('#source-file').setInputFiles({
		name: 'src.tar.gz',
		mimeType: 'application/gzip',
		buffer: GZIP_BUFFER,
	});
	await page.getByRole('button', { name: 'Upload archive' }).click();
	await expect(page.getByText('Source uploaded')).toBeVisible();
	await expect(page.getByTestId('uploaded-id')).toHaveText(/^src-\d+$/);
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
	await signInViaKeycloak(page, '/jobs');
	await expect(page).toHaveURL(`${WEB}/jobs`);

	const firstStub = await upstreamStats(request);
	const firstToken = bearerToken(firstStub);
	const firstKc = await kcStats(request);
	const firstCookie = sessionChunkCookies(await context.cookies())
		.map((c) => c.value)
		.join('|');
	expect(sessionCookiePayload(await context.cookies()).startsWith('v2.')).toBe(true);

	// Let the short-lived access token expire, then load again: the server refreshes first.
	await page.waitForTimeout(1300);
	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);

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
		page.getByText('Your Keycloak account has no active coding licence (tenant/app not entitled).'),
	).toBeVisible();
	expect(hasSessionCookie(await context.cookies())).toBe(true);
	await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();

	await upstreamControl(request, { licenceDenial: 'realm_owner_mismatch' });
	await page.reload();
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(page.getByText('Your account is not authorized for the coding app.')).toBeVisible();
	expect(hasSessionCookie(await context.cookies())).toBe(true);
});

test('sign out clears the local session and ends the Keycloak session', async ({
	page,
	context,
	request,
}) => {
	await signInViaKeycloak(page, '/');
	await expect(page).toHaveURL(`${WEB}/`);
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

test('list, upload, submit, poll events and cancel a generic job through the proxy', async ({
	page,
	request,
}) => {
	await signInViaKeycloak(page, '/jobs');
	await expect(page).toHaveURL(`${WEB}/jobs`);

	// Upload a .tar.gz source and check the returned id/sha256/bytes/files summary.
	await uploadArchive(page);
	const uploadedCallout = page.locator('.callout', { hasText: 'Source uploaded' });
	await expect(uploadedCallout).toContainText('src-0001');
	await expect(uploadedCallout).toContainText('sha256');
	await expect(uploadedCallout).toContainText('files');
	await expect(uploadedCallout).toContainText('bytes');

	// Choose the raw lint kind (advanced toggle), the rust profile and submit.
	await page.getByRole('button', { name: 'Other job kind' }).click();
	await page.selectOption('#job-kind', 'lint');
	await page.selectOption('#job-profile', 'rust');
	await expect(page.getByTestId('request-preview')).toContainText('"lint"');
	await expect(page.getByTestId('request-preview')).toContainText('"rust"');
	await page.getByRole('button', { name: 'Submit job' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);
	await expect(page.getByRole('heading', { name: /Job job-\d+/ })).toBeVisible();
	await expect(page.locator('.detail-status')).toContainText('running');

	// The event log starts with the queued event; polling adds the mock upstream's heartbeat.
	await expect(page.getByText('queued').first()).toBeVisible();
	await expect(page.getByText('heartbeat').first()).toBeVisible({ timeout: 10_000 });
	await expect(page.locator('.event-payload').first()).toBeVisible();

	// Cancellation: status becomes cancelled, the cancelled event arrives and the button disables.
	await page.getByRole('button', { name: 'Cancel job' }).click();
	await waitForHydration(page);
	await expect(page.locator('.detail-status')).toContainText('cancelled', { timeout: 10_000 });
	await expect(page.getByRole('button', { name: 'Cancel job' })).toBeDisabled();

	// The list page shows the job with its cancelled status.
	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page.locator('table.tbl tbody tr').first()).toContainText('lint');
	await expect(page.locator('table.tbl tbody tr').first()).toContainText('cancelled');

	// Every upstream call carried a verified Keycloak JWT bearer (never the licence token).
	const stats = await upstreamStats(request);
	expect(stats.authRequests).toBeGreaterThan(0);
	expect(stats.authFailures).toBe(0);
	expect(stats.lastPayload?.tenant_id).toBe('0195f48b-d000-7000-8000-000000000099');
	expect(stats.lastJobPayload).toMatchObject({
		kind: 'lint',
		input: {
			profile: 'rust',
			source: { kind: 'upload', id: 'src-0001' },
		},
		timeout_seconds: 900,
	});
	expect(typeof stats.lastJobPayload?.idempotency_key).toBe('string');
});

test('duplicate-code flow: pack a folder, submit analyze duplication and read the clusters', async ({
	page,
	request,
}) => {
	const tempRoot = await mkdtemp(join(tmpdir(), 'coding-web-pack-'));
	const project = join(tempRoot, 'sample-project');
	await mkdir(join(project, 'src'), { recursive: true });
	await mkdir(join(project, 'node_modules', 'pkg'), { recursive: true });
	await mkdir(join(project, '.git'), { recursive: true });
	await writeFile(
		join(project, 'src', 'dup_a.ts'),
		'export function charge(invoice: Invoice) { return invoice.lines.reduce((sum, line) => sum + line.amount, 0); }\n',
	);
	await writeFile(
		join(project, 'src', 'dup_b.ts'),
		'export function chargeCopy(invoice: Invoice) { return invoice.lines.reduce((sum, line) => sum + line.amount, 0); }\n',
	);
	await writeFile(join(project, 'node_modules', 'pkg', 'ignored.js'), 'module.exports = 1;\n');
	await writeFile(join(project, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n');

	try {
		await signInViaKeycloak(page, '/jobs');
		await expect(page).toHaveURL(`${WEB}/jobs`);

		// The task-first composer defaults to duplicate-code analysis and explains what will be scanned.
		const duplicateRadio = page.getByRole('radio', { name: /Find duplicate code/ });
		await expect(duplicateRadio).toBeChecked();
		const summary = page.getByTestId('scan-summary');
		await expect(summary).toContainText('Find duplicate code');
		await expect(summary).toContainText('Languages:');
		await expect(summary).toContainText('Rust');
		await expect(summary).toContainText('min_unit_tokens');
		await expect(summary).toContainText('Fixed exclusions:');

		// Pack the folder in the browser (sorted tar.gz; default exclusions hide .git and node_modules).
		await page.getByRole('radio', { name: 'Pack a folder' }).check();
		await page.locator('#folder-input').setInputFiles(project);
		await expect(page.locator('#folder-exclusions')).toHaveValue(
			/\.git, node_modules, target, dist, build, \.venv, vendor, caches/,
		);
		await expect(page.getByTestId('folder-selection')).toContainText('4 files selected');
		await expect(page.getByTestId('folder-selection')).toContainText('2 will be packed');
		await expect(page.getByTestId('folder-selection')).toContainText('2 excluded');
		await page.getByRole('button', { name: 'Pack & upload folder' }).click();
		await expect(page.getByText('Source uploaded')).toBeVisible();
		await expect(page.locator('.callout', { hasText: 'Source uploaded' })).toContainText('src-0001');
		// The mock counts the real tar entries after gunzip; only the two kept files arrived.
		await expect(page.locator('.callout', { hasText: 'Source uploaded' })).toContainText('2 files');

		const preview = page.getByTestId('request-preview');
		await expect(preview).toContainText('"kind"');
		await expect(preview).toContainText('"analyze"');
		await expect(preview).toContainText('"duplication"');
		await expect(preview).toContainText('"src-0001"');
		await expect(preview).toContainText('"timeout_seconds": 900');

		const submit = page.getByRole('button', { name: 'Submit job' });
		await expect(submit).toBeEnabled();
		await submit.click();
		await page.waitForURL(/\/jobs\/job-\d+$/);
		await waitForHydration(page);

		// Readable duplication result: summary, cluster cards and locations.
		const report = page.getByTestId('duplication-report');
		await expect(report).toBeVisible();
		await expect(report).toContainText('Files analysed');
		await expect(report).toContainText('1,840');
		await expect(report).toContainText('Duplicated lines');
		await expect(report).toContainText('96');
		const clusters = page.getByTestId('duplication-cluster');
		await expect(clusters).toHaveCount(2);
		await expect(clusters.first()).toContainText('exact');
		await expect(clusters.first()).toContainText('Rust');
		await expect(clusters.first()).toContainText('100%');
		await expect(clusters.first()).toContainText('48');
		await expect(clusters.first()).toContainText('22');
		await expect(clusters.first()).toContainText('src/billing/charge.rs:12–33');
		await expect(clusters.first()).toContainText('charge_invoice');
		await expect(clusters.nth(1)).toContainText('near');
		await expect(clusters.nth(1)).toContainText('75%');
		await expect(clusters.nth(1)).toContainText('src/api/legacy_handler.rs:15–44');

		// Raw JSON stays available, events render as a timeline with expandable payloads.
		const raw = page.getByTestId('raw-json');
		await expect(raw).toContainText('Raw JSON');
		await raw.locator('summary').click();
		await expect(raw).toContainText('"duplicated_lines": 96');
		await expect(page.locator('.timeline')).toContainText('job kind analyze');
		await expect(page.locator('.timeline')).toContainText('status succeeded');
		await expect(page.locator('.event-payload')).toHaveCount(2);
		await page.locator('.event-payload summary').first().click();
		await expect(page.locator('.event-payload').first()).toContainText('"analyze"');
		await expect(page.getByRole('button', { name: 'Cancel job' })).toBeDisabled();

		// The exact analyze request reached the API with duplication selected and the upload id.
		const stats = await upstreamStats(request);
		expect(stats.sourceUploads).toHaveLength(1);
		expect(stats.sourceUploads[0]).toMatchObject({ id: 'src-0001', files: 2 });
		expect(stats.lastJobPayload).toMatchObject({
			kind: 'analyze',
			input: {
				source: { kind: 'upload', id: 'src-0001' },
				analyze: { families: ['duplication'] },
			},
			timeout_seconds: 900,
		});
		expect(typeof stats.lastJobPayload?.idempotency_key).toBe('string');
		expect(stats.lastPayload?.tenant_id).toBe('0195f48b-d000-7000-8000-000000000099');
	} finally {
		await rm(tempRoot, { recursive: true, force: true });
	}
});

test('full static analysis renders other families including an unsupported one', async ({
	page,
	request,
}) => {
	await signInViaKeycloak(page, '/jobs');
	await page.getByRole('radio', { name: /Full static analysis/ }).check();
	await uploadArchive(page);
	await page.getByRole('button', { name: 'Submit job' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);

	await expect(page.getByTestId('duplication-report')).toBeVisible();
	const families = page.getByTestId('analysis-family');
	await expect(families).toHaveCount(2);
	await expect(families.nth(1)).toContainText('quality');
	await expect(families.nth(1)).toContainText('unsupported');
	await expect(families.nth(1)).toContainText('no quality linter is available for html trees');
	await expect(families.nth(1).getByTestId('supported-languages')).toContainText('Supported languages');
	await expect(families.nth(1).getByTestId('supported-languages')).toContainText('Rust');
	await expect(page.getByTestId('raw-json')).toBeVisible();

	const stats = await upstreamStats(request);
	expect(stats.lastJobPayload).toMatchObject({
		kind: 'analyze',
		input: { source: { kind: 'upload', id: 'src-0001' } },
	});
	// Full static analysis omits the family filter so the service runs every applicable family.
	expect(stats.lastJobPayload?.input?.analyze).toBeUndefined();
});

test('security scan results render checks and findings', async ({ page }) => {
	await signInViaKeycloak(page, '/jobs');
	await page.getByRole('radio', { name: /Security & dependency scan/ }).check();
	await uploadArchive(page);
	await page.getByRole('button', { name: 'Submit job' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);

	const checks = page.getByTestId('checks-result');
	await expect(checks).toBeVisible();
	await expect(checks).toContainText('scan:secret');
	await expect(checks).toContainText('AWS access key committed');
	await expect(checks).toContainText('high');
	await expect(checks).toContainText('src/config.ts:4');
	await expect(page.getByTestId('raw-json')).toBeVisible();
});

test('a licence denial on submit shows an actionable callout, keeps the draft and reuses the idempotency key on retry', async ({
	page,
	context,
	request,
}) => {
	await signInViaKeycloak(page, '/jobs');
	await uploadArchive(page);

	await upstreamControl(request, { licenceDenial: 'license_required' });
	await page.getByRole('button', { name: 'Submit job' }).click();
	const error = page.getByTestId('submit-error');
	await expect(error).toBeVisible();
	await expect(error).toContainText('Licence required (HTTP 402)');
	await expect(error).toContainText(
		'Your Keycloak account has no active coding licence (tenant/app not entitled).',
	);
	await expect(error).toContainText('draft is preserved');
	await expect(error).toBeFocused();
	// Draft preserved: upload, preset and URL stay put; the session is not cleared.
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(page.getByTestId('uploaded-id')).toHaveText('src-0001');
	await expect(page.getByRole('radio', { name: /Find duplicate code/ })).toBeChecked();
	expect(hasSessionCookie(await context.cookies())).toBe(true);
	await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();

	const keyBefore = ((await page.getByTestId('idempotency-key').textContent()) ?? '').trim();
	expect(keyBefore.length).toBeGreaterThan(10);
	let stats = await upstreamStats(request);
	// The licence gate refused before the job route recorded a payload.
	expect(stats.jobPayloads).toHaveLength(0);

	// 403 licence denial on submit also stays on the page with a clear message.
	await upstreamControl(request, { licenceDenial: 'realm_owner_mismatch' });
	await page.getByRole('button', { name: 'Submit job' }).click();
	await expect(error).toContainText('Not authorized (HTTP 403)');
	await expect(error).toContainText('Your account is not authorized for the coding app.');
	await expect(page.getByTestId('idempotency-key')).toHaveText(keyBefore);
	stats = await upstreamStats(request);
	expect(stats.jobPayloads).toHaveLength(0);

	// Retrying the same request after the licence is restored reuses the same key.
	await upstreamControl(request, { licenceDenial: null });
	await page.getByRole('button', { name: 'Submit job' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);
	stats = await upstreamStats(request);
	expect(stats.jobPayloads).toHaveLength(1);
	expect(stats.jobPayloads[0]?.idempotency_key).toBe(keyBefore);
	expect(stats.lastJobPayload).toMatchObject({
		kind: 'analyze',
		input: { analyze: { families: ['duplication'] } },
		timeout_seconds: 900,
	});
});

test('changing the request rotates the idempotency key while the preview updates live', async ({ page }) => {
	await signInViaKeycloak(page, '/jobs');
	await uploadArchive(page);
	const keyBefore = ((await page.getByTestId('idempotency-key').textContent()) ?? '').trim();
	const preview = page.getByTestId('request-preview');
	await expect(preview).toContainText('"timeout_seconds": 900');

	const timeout = page.locator('#timeout-seconds');
	await timeout.fill('901');
	await expect(preview).toContainText('"timeout_seconds": 901');
	await expect(page.getByTestId('idempotency-key')).not.toHaveText(keyBefore);

	// Invalid timeout blocks submit with an explicit reason.
	await timeout.fill('0');
	await expect(page.getByText(/Timeout must be a whole number of seconds/)).toBeVisible();
	await expect(page.getByRole('button', { name: 'Submit job' })).toBeDisabled();
});

test('jobs page is keyboard accessible and has no horizontal scroll at 390px', async ({ page }) => {
	await page.setViewportSize({ width: 390, height: 844 });
	await signInViaKeycloak(page, '/jobs');
	await expectNoHorizontalScroll(page);

	// Native radio group: arrow keys move the task selection and the summary follows.
	const duplicate = page.getByRole('radio', { name: /Find duplicate code/ });
	await duplicate.focus();
	await page.keyboard.press('ArrowDown');
	await expect(page.getByRole('radio', { name: /Full static analysis/ })).toBeChecked();
	await expect(page.getByTestId('scan-summary')).toContainText('Full static analysis');

	// Advanced raw selector opens from the keyboard.
	const toggle = page.getByRole('button', { name: 'Other job kind' });
	await toggle.focus();
	await page.keyboard.press('Enter');
	await expect(toggle).toHaveAttribute('aria-expanded', 'true');
	await expect(page.locator('#job-kind')).toBeVisible();
	await page.keyboard.press('Enter');
	await expect(toggle).toHaveAttribute('aria-expanded', 'false');

	// Visible labels for the key controls and the fixed source exclusions.
	await expect(page.getByLabel('Timeout (seconds)')).toBeVisible();
	await expect(page.getByLabel('Excluded folders and files')).toHaveCount(0);
	await page.getByRole('radio', { name: 'Pack a folder' }).check();
	await expect(page.getByLabel('Excluded folders and files')).toHaveValue(
		/\.git, node_modules, target, dist, build, \.venv, vendor, caches/,
	);

	// Run a result on mobile and check the rendered report also fits.
	await page.getByRole('radio', { name: /Find duplicate code/ }).check();
	await page.getByRole('radio', { name: 'Upload archive' }).check();
	await uploadArchive(page);
	await expectNoHorizontalScroll(page);
	await page.getByRole('button', { name: 'Submit job' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);
	await expect(page.getByTestId('duplication-report')).toBeVisible();
	await expectNoHorizontalScroll(page);
});
