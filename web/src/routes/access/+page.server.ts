import { PUBLIC_APP_NAME, PUBLIC_CODING_API_URL, PUBLIC_CODING_MCP_URL } from '$app/env/public';
import { requireToken } from '$lib/server/session';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = ({ cookies, url }) => {
	requireToken(cookies, url);
	return {
		appName: PUBLIC_APP_NAME,
		apiBase: PUBLIC_CODING_API_URL,
		mcpEndpoint: PUBLIC_CODING_MCP_URL,
	};
};
