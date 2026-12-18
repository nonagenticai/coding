import { error } from '@sveltejs/kit';
import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import { ACTIONS_UNAVAILABLE_NOTE } from '$lib/projects/model';
import type { ProjectMeta } from '$lib/api/types';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url }) => {
	await requireSession(cookies, url);
	const [res, projectRes] = await Promise.all([
		pageUpstream<unknown>(cookies, url, '/api/actions', {}),
		pageUpstream<ProjectMeta>(cookies, url, '/api/projects/get', { json: { id: params.id } }),
	]);
	if (projectRes.status === 404) throw error(404, 'Project not found');
	if (!projectRes.ok || !projectRes.data) {
		throw error(502, apiErrorFrom(projectRes.status, projectRes.data).message);
	}
	let actionsError: string | null = null;
	if (!res.ok) {
		actionsError =
			res.status === 404 || res.status === 405
				? ACTIONS_UNAVAILABLE_NOTE
				: apiErrorFrom(res.status, res.data).message;
	}
	return {
		actions: res.ok ? res.data : null,
		actionsError,
		project: projectRes.data,
	};
};
