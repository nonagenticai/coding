import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { ProjectStatsResponse } from '$lib/api/types';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url }) => {
	await requireSession(cookies, url);
	const res = await pageUpstream<ProjectStatsResponse>(cookies, url, '/api/projects/stats', {
		json: { id: params.id },
	});
	return {
		stats: res.ok && res.data ? res.data : null,
		statsError: res.ok ? null : apiErrorFrom(res.status, res.data).message,
	};
};
