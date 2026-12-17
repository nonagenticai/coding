import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { ProjectStatsResponse } from '$lib/api/types';
import { normalizeArchitectureResponse } from '$lib/projects/architecture';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url }) => {
	await requireSession(cookies, url);
	const [statsRes, archRes] = await Promise.all([
		pageUpstream<ProjectStatsResponse>(cookies, url, '/api/projects/stats', {
			json: { id: params.id },
		}),
		pageUpstream<unknown>(cookies, url, '/api/projects/architecture', {
			json: { id: params.id },
		}),
	]);
	return {
		stats: statsRes.ok && statsRes.data ? statsRes.data : null,
		statsError: statsRes.ok ? null : apiErrorFrom(statsRes.status, statsRes.data).message,
		architecture: archRes.ok && archRes.data ? normalizeArchitectureResponse(archRes.data) : null,
		architectureError: archRes.ok ? null : apiErrorFrom(archRes.status, archRes.data).message,
	};
};
