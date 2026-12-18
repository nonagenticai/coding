import { error } from '@sveltejs/kit';
import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom, isErrorEnvelope } from '$lib/api/errors';
import type { Capabilities, ProjectMeta } from '$lib/api/types';
import type { LayoutServerLoad } from './$types';

/** Preserve the upstream status/message/code; never forward internal database error text. */
function projectUpstreamFailure(res: { status: number; data: unknown }): {
	status: number;
	message: string;
} {
	const status = res.status >= 400 && res.status <= 599 ? res.status : 502;
	if (isErrorEnvelope(res.data)) {
		const apiErr = apiErrorFrom(res.status, res.data);
		if (apiErr.code === 'internal') {
			return {
				status,
				message: 'Coding service unavailable: the coding service reported an internal error.',
			};
		}
		const code = apiErr.code ? ` (${apiErr.code})` : '';
		return { status, message: `${apiErr.message}${code}` };
	}
	if (status >= 500) return { status, message: 'Coding service unavailable' };
	return { status, message: apiErrorFrom(res.status, res.data).message };
}

export const load: LayoutServerLoad = async ({ params, cookies, url }) => {
	await requireSession(cookies, url);
	const [projectRes, capsRes] = await Promise.all([
		pageUpstream<ProjectMeta>(cookies, url, '/api/projects/get', { json: { id: params.id } }),
		pageUpstream<Capabilities>(cookies, url, '/api/capabilities', {}),
	]);
	if (projectRes.status === 404) throw error(404, 'Project not found');
	if (!projectRes.ok || !projectRes.data) {
		const failure = projectUpstreamFailure(projectRes);
		throw error(failure.status, failure.message);
	}
	return {
		project: projectRes.data,
		capabilities: capsRes.ok && capsRes.data ? capsRes.data : null,
		capabilitiesMessage: capsRes.ok ? null : apiErrorFrom(capsRes.status, capsRes.data).message,
	};
};
