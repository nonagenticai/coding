import { defineConfig, devices } from '@playwright/test';

// Local e2e: a mock coding upstream (in-memory, port 3411) and the SvelteKit dev server
// (port 3410). Port 8000 is never used. Fully mocked, so the suite is PR-safe in CI.
const WEB_PORT = 3410;
const STUB_PORT = 3411;
const E2E_SECRET = 'e2e-secret-at-least-32-characters-long';
const baseEnv = Object.fromEntries(
	Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined),
);

export default defineConfig({
	testDir: 'tests/e2e',
	outputDir: 'test-results/playwright',
	fullyParallel: false,
	workers: 1,
	timeout: 60_000,
	expect: { timeout: 10_000 },
	reporter: [['list']],
	use: {
		baseURL: `http://127.0.0.1:${WEB_PORT}`,
		trace: 'retain-on-failure',
	},
	webServer: [
		{
			command: 'node tests/e2e/mock-upstream.mjs',
			url: `http://127.0.0.1:${STUB_PORT}/api/health`,
			env: { ...baseEnv, PORT: String(STUB_PORT) },
			reuseExistingServer: !process.env.CI,
			timeout: 30_000,
		},
		{
			command: `npx vite dev --host 127.0.0.1 --port ${WEB_PORT} --strictPort`,
			url: `http://127.0.0.1:${WEB_PORT}/login`,
			env: {
				...baseEnv,
				CODING_UPSTREAM: `http://127.0.0.1:${STUB_PORT}`,
				SESSION_SECRET: E2E_SECRET,
				ORIGIN: `http://127.0.0.1:${WEB_PORT}`,
				PUBLIC_CODING_API_URL: 'https://api.nonagentic.ai/coding',
				PUBLIC_CODING_MCP_URL: 'https://api.nonagentic.ai/coding/mcp',
			},
			reuseExistingServer: !process.env.CI,
			timeout: 120_000,
		},
	],
	projects: [
		{
			name: 'desktop',
			use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } },
		},
	],
});
