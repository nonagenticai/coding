import { defineEnvVars } from '@sveltejs/kit/env';

const stripTrailingSlash = (value: string) => value.replace(/\/+$/, '');

// Runtime environment (never baked into the build for dynamic vars; SvelteKit 3 env API).
// Private vars are only importable from server code via `$app/env/private`; public vars are
// readable in browser code via `$app/env/public`.
//
// The `PUBLIC_KEYCLOAK_*` names are kept for house/deploy consistency with the other app
// consoles, but they are declared private here: browser code never talks to Keycloak. Login
// and logout are top-level server-side 303 redirects; token and JWKS calls are server-to-server.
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
	PUBLIC_KEYCLOAK_URL: {
		schema: (value) => stripTrailingSlash((value ?? '').trim() || 'https://auth.nonagentic.ai'),
	},
	PUBLIC_KEYCLOAK_REALM: {
		schema: (value) => (value ?? '').trim() || 'portal',
	},
	PUBLIC_KEYCLOAK_CLIENT_ID: {
		schema: (value) => (value ?? '').trim() || 'coding-web',
	},
	KEYCLOAK_CLIENT_SECRET: {
		schema: (value) => {
			if (typeof value !== 'string' || value.trim().length === 0) {
				throw new Error('KEYCLOAK_CLIENT_SECRET must be set');
			}
			return value;
		},
	},
	KEYCLOAK_SCOPES: {
		schema: (value) => (value ?? '').trim() || 'openid profile email',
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
