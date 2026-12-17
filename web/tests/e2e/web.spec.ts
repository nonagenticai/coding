import { expect, test, type APIRequestContext, type Page } from '@playwright/test';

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

// Visiting a protected path while signed out runs the full OIDC redirect chain through the
// deterministic mock Keycloak, whose /auth endpoint auto-approves and returns a code.
async function signInViaKeycloak(page: Page, next = '/') {
	await page.goto(next);
	await waitForHydration(page);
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
	const session = cookies.find((c) => c.name === 'coding_session');
	expect(session).toBeTruthy();
	expect(session?.value.startsWith('v2.')).toBe(true);
	expect(session?.httpOnly).toBe(true);
	expect((session?.sameSite ?? '').toLowerCase()).toBe('lax');
	expect(cookies.find((c) => c.name === 'coding_oidc')).toBeUndefined();
	const idCookie = cookies.find((c) => c.name === 'coding_id');
	expect(idCookie?.value.startsWith('v2.')).toBe(true);
	expect(idCookie?.httpOnly).toBe(true);

	const stats = await upstreamStats(request);
	const token = bearerToken(stats);
	expect(token.split('.')).toHaveLength(3);
	expect(stats.lastPayload?.tenant_id).toBe('0195f48b-d000-7000-8000-000000000099');
	expect(session?.value).not.toContain(token);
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
	expect(cookies.find((c) => c.name === 'coding_session')).toBeUndefined();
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
	expect((await context.cookies()).find((c) => c.name === 'coding_session')).toBeUndefined();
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
	const firstCookie = (await context.cookies()).find((c) => c.name === 'coding_session')?.value;
	expect(firstCookie?.startsWith('v2.')).toBe(true);

	// Let the short-lived access token expire, then load again: the server refreshes first.
	await page.waitForTimeout(1300);
	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);

	const secondStub = await upstreamStats(request);
	const secondToken = bearerToken(secondStub);
	const secondKc = await kcStats(request);
	const secondCookie = (await context.cookies()).find((c) => c.name === 'coding_session')?.value;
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
	expect(cookies.find((c) => c.name === 'coding_session')).toBeUndefined();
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
	expect((await context.cookies()).find((c) => c.name === 'coding_session')).toBeTruthy();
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
	expect((await context.cookies()).find((c) => c.name === 'coding_session')).toBeTruthy();
	await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();

	await upstreamControl(request, { licenceDenial: 'realm_owner_mismatch' });
	await page.reload();
	await waitForHydration(page);
	await expect(page).toHaveURL(`${WEB}/jobs`);
	await expect(page.getByText('Your account is not authorized for the coding app.')).toBeVisible();
	expect((await context.cookies()).find((c) => c.name === 'coding_session')).toBeTruthy();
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
	expect(cookies.find((c) => c.name === 'coding_session')).toBeUndefined();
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
	const session = (await context.cookies()).find((c) => c.name === 'coding_session');
	expect(session?.value.startsWith('v2.')).toBe(true);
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

test('list, upload, submit, poll events and cancel a job through the proxy', async ({ page, request }) => {
	await signInViaKeycloak(page, '/jobs');
	await expect(page).toHaveURL(`${WEB}/jobs`);

	// Upload a .tar.gz source.
	await page.setInputFiles('#source-file', {
		name: 'src.tar.gz',
		mimeType: 'application/gzip',
		buffer: Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02]),
	});
	await page.getByRole('button', { name: 'Upload source' }).click();
	await waitForHydration(page);
	await expect(page.getByText('Source uploaded')).toBeVisible();
	// The mock upstream assigns deterministic zero-padded ids (src-0001 for the first upload).
	await expect(page.locator('#source-id')).toHaveValue('src-0001');

	// Submit a job using the uploaded source.
	await page.selectOption('#job-kind', 'lint');
	await page.selectOption('#job-profile', 'rust');
	await page.getByRole('button', { name: 'Submit job' }).click();
	await page.waitForURL(/\/jobs\/job-\d+$/);
	await waitForHydration(page);
	await expect(page.getByRole('heading', { name: /Job job-\d+/ })).toBeVisible();
	await expect(page.locator('.detail-status')).toContainText('running');

	// The event log starts with the queued event; polling adds the mock upstream's heartbeat.
	await expect(page.getByText('queued').first()).toBeVisible();
	await expect(page.getByText('heartbeat').first()).toBeVisible({ timeout: 10_000 });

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
});
