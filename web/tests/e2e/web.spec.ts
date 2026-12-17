import { expect, test, type Page } from '@playwright/test';

const VALID_TOKEN = 'good-token';
const WEB = 'http://127.0.0.1:3410';
const STUB = 'http://127.0.0.1:3411';

// The root layout sets data-hydrated on <html> in onMount. Server-rendered controls are
// visible before Svelte attaches its bindings, so every full-page navigation must wait
// for this marker before interacting with selects/buttons.
async function waitForHydration(page: Page) {
	await expect(page.locator('html')).toHaveAttribute('data-hydrated', 'true');
}

async function signIn(page: Page, token = VALID_TOKEN, next = '/') {
	await page.goto(`/login${next === '/' ? '' : `?next=${encodeURIComponent(next)}`}`);
	await waitForHydration(page);
	await page.fill('input[name="token"]', token);
	await page.click('button[type="submit"]');
	await waitForHydration(page);
}

test('an unauthenticated page redirects to login', async ({ page }) => {
	await page.goto('/jobs');
	await waitForHydration(page);
	await expect(page).toHaveURL(/\/login\?next=%2Fjobs$/);
	await expect(page.getByRole('heading', { name: 'Sign in to Coding' })).toBeVisible();
});

test('an invalid or missing token is rejected without creating a session', async ({ page, context }) => {
	await signIn(page, 'wrong-token');
	await expect(page.getByText('Invalid or expired licence token')).toBeVisible();
	await expect(page).toHaveURL(/\/login/);
	expect((await context.cookies()).find((c) => c.name === 'coding_session')).toBeUndefined();

	// Bypass the HTML required attribute and submit an empty token: still rejected server-side.
	await page.goto('/login');
	await waitForHydration(page);
	await page.evaluate(() => {
		const input = document.querySelector('input[name="token"]');
		input?.removeAttribute('required');
	});
	await page.fill('input[name="token"]', '   ');
	await page.click('button[type="submit"]');
	await waitForHydration(page);
	await expect(page.getByText('Invalid or expired licence token')).toBeVisible();
	expect((await context.cookies()).find((c) => c.name === 'coding_session')).toBeUndefined();
});

test('a valid login sets an encrypted httpOnly cookie and never exposes the token', async ({
	page,
	context,
}) => {
	await signIn(page, VALID_TOKEN, '/');
	await expect(page).toHaveURL(`${WEB}/`);
	await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
	await expect(page.getByText('lint').first()).toBeVisible();
	await expect(page.getByText('rust').first()).toBeVisible();

	const cookie = (await context.cookies()).find((c) => c.name === 'coding_session');
	expect(cookie).toBeTruthy();
	expect(cookie?.httpOnly).toBe(true);
	expect((cookie?.sameSite ?? '').toLowerCase()).toBe('lax');
	expect(cookie?.value.startsWith('v1.')).toBe(true);
	expect(cookie?.value).not.toContain(VALID_TOKEN);
	expect(cookie?.value).not.toContain(encodeURIComponent(VALID_TOKEN));

	const leak = await page.evaluate(() => ({
		local: JSON.stringify(localStorage),
		session: JSON.stringify(sessionStorage),
		html: document.documentElement.innerHTML,
		href: location.href,
	}));
	expect(JSON.stringify(leak)).not.toContain(VALID_TOKEN);
});

test('an unauthenticated proxy request gets 401 and never reaches upstream', async ({ request }) => {
	const before = (await (await request.get(`${STUB}/__stats`)).json()) as { hits: number };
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
	const after = (await (await request.get(`${STUB}/__stats`)).json()) as { hits: number };
	expect(after.hits).toBe(before.hits);
});

test('list, upload, submit, poll events and cancel a job through the proxy', async ({ page }) => {
	await signIn(page, VALID_TOKEN, '/jobs');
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
});

test('the access page names the live API and MCP endpoints and copyable config', async ({ page }) => {
	await signIn(page, VALID_TOKEN, '/access');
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
	await expect(page.getByText(/never shown by this console/)).toBeVisible();
	expect(await page.content()).not.toContain(VALID_TOKEN);
});

test('sign out clears the session cookie and protects pages again', async ({ page, context }) => {
	await signIn(page, VALID_TOKEN, '/');
	await expect(page).toHaveURL(`${WEB}/`);
	await page.getByRole('button', { name: 'Sign out' }).click();
	await waitForHydration(page);
	await expect(page).toHaveURL(/\/login$/);
	expect((await context.cookies()).find((c) => c.name === 'coding_session')).toBeUndefined();

	await page.goto('/');
	await waitForHydration(page);
	await expect(page).toHaveURL(/\/login\?next=%2F$/);
});
