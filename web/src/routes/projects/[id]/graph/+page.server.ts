import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { ProjectGraphResponse } from '$lib/api/types';
import { normalizeArchitectureResponse } from '$lib/projects/architecture';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url }) => {
	await requireSession(cookies, url);
	const [graphRes, archRes] = await Promise.all([
		pageUpstream<ProjectGraphResponse>(cookies, url, '/api/projects/graph', {
			json: { id: params.id },
		}),
		pageUpstream<unknown>(cookies, url, '/api/projects/architecture', {
			json: { id: params.id },
		}),
	]);
	return {
		graph: graphRes.ok && graphRes.data ? graphRes.data : null,
		graphError: graphRes.ok ? null : apiErrorFrom(graphRes.status, graphRes.data).message,
		architecture: archRes.ok && archRes.data ? normalizeArchitectureResponse(archRes.data) : null,
		architectureError: archRes.ok ? null : apiErrorFrom(archRes.status, archRes.data).message,
	};
};
