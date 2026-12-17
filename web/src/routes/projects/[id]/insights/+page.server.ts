import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { ProjectStatsResponse } from '$lib/api/types';
import { loadProjectInsights } from '$lib/insights/loader.server';
import { normalizeArchitectureResponse } from '$lib/projects/architecture';
import { projectRepos } from '$lib/projects/model';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url, parent }) => {
	await requireSession(cookies, url);
	const parentData = await parent();
	const repos = projectRepos(parentData.project).map((repo) => ({
		name: repo.name,
		workspace_id: repo.workspace_id,
	}));
	const [statsRes, archRes, insights] = await Promise.all([
		pageUpstream<ProjectStatsResponse>(cookies, url, '/api/projects/stats', {
			json: { id: params.id },
		}),
		pageUpstream<unknown>(cookies, url, '/api/projects/architecture', {
			json: { id: params.id },
		}),
		loadProjectInsights(cookies, url, repos),
	]);
	return {
		stats: statsRes.ok && statsRes.data ? statsRes.data : null,
		statsError: statsRes.ok ? null : apiErrorFrom(statsRes.status, statsRes.data).message,
		architecture: archRes.ok && archRes.data ? normalizeArchitectureResponse(archRes.data) : null,
		architectureError: archRes.ok ? null : apiErrorFrom(archRes.status, archRes.data).message,
		insights,
	};
};
