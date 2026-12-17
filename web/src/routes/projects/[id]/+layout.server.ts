import { error } from '@sveltejs/kit';
import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { Capabilities, ProjectMeta } from '$lib/api/types';
import type { LayoutServerLoad } from './$types';

export const load: LayoutServerLoad = async ({ params, cookies, url }) => {
	await requireSession(cookies, url);
	const [projectRes, capsRes] = await Promise.all([
		pageUpstream<ProjectMeta>(cookies, url, '/api/projects/get', { json: { id: params.id } }),
		pageUpstream<Capabilities>(cookies, url, '/api/capabilities', {}),
	]);
	if (projectRes.status === 404) throw error(404, 'Project not found');
	if (!projectRes.ok || !projectRes.data) {
		throw error(502, apiErrorFrom(projectRes.status, projectRes.data).message);
	}
	return {
		project: projectRes.data,
		capabilities: capsRes.ok && capsRes.data ? capsRes.data : null,
		capabilitiesMessage: capsRes.ok ? null : apiErrorFrom(capsRes.status, capsRes.data).message,
	};
};
