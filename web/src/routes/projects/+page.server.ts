import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { ProjectListResponse, ProjectMeta } from '$lib/api/types';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ cookies, url }) => {
	await requireSession(cookies, url);
	const res = await pageUpstream<ProjectListResponse>(cookies, url, '/api/projects/list', {
		json: { limit: 100 },
	});
	const projects: ProjectMeta[] = res.ok && Array.isArray(res.data?.projects) ? res.data.projects : [];
	return {
		projects,
		listError: res.ok ? null : apiErrorFrom(res.status, res.data).message,
	};
};
