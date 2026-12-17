import { defineEnvVars } from '@sveltejs/kit/env';

const stripTrailingSlash = (value: string) => value.replace(/\/+$/, '');

// Runtime environment (never baked into the build for dynamic vars; SvelteKit 3 env API).
// Private vars are only importable from server code via `$app/env/private`; public vars are
// readable in browser code via `$app/env/public`.
export const variables = defineEnvVars({
	SESSION_SECRET: {
		schema: (value) => {
			if (typeof value !== 'string' || value.length < 32) {
				throw new Error('SESSION_SECRET must be set and at least 32 characters long');
			}
			return value;
		},
	},
	CODING_UPSTREAM: {
		schema: (value) => {
			const raw = (value ?? '').trim();
			return stripTrailingSlash(raw || 'https://api.nonagentic.ai/coding');
		},
	},
	PUBLIC_APP_NAME: {
		public: true,
		schema: (value) => (value ?? '').trim() || 'Coding',
	},
	PUBLIC_CODING_API_URL: {
		public: true,
		schema: (value) => stripTrailingSlash((value ?? '').trim() || 'https://api.nonagentic.ai/coding'),
	},
	PUBLIC_CODING_MCP_URL: {
		public: true,
		schema: (value) => (value ?? '').trim() || 'https://api.nonagentic.ai/coding/mcp',
	},
});
