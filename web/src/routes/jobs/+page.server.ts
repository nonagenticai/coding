import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import { parseTrail } from '$lib/helpers';
import { jobListRequestBody, parseJobHistoryFilters } from '$lib/jobs/history-model';
import type { Capabilities, Job, JobsListResponse, ProjectListResponse, ProjectMeta } from '$lib/api/types';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ cookies, url }) => {
	await requireSession(cookies, url);
	const filters = parseJobHistoryFilters(url.searchParams);
	const after = url.searchParams.get('after')?.trim() ?? '';
	const trail = parseTrail(url.searchParams.get('trail'));

	const body = jobListRequestBody(filters, after, 50);

	const [capabilities, list, projectsRes] = await Promise.all([
		pageUpstream<Capabilities>(cookies, url, '/api/capabilities', {}),
		pageUpstream<JobsListResponse>(cookies, url, '/api/jobs/list', { json: body }),
		pageUpstream<ProjectListResponse>(cookies, url, '/api/projects/list', {
			json: { limit: 100 },
		}),
	]);

	const jobs: Job[] = list.ok && Array.isArray(list.data?.jobs) ? list.data.jobs : [];
	const next = list.ok && typeof list.data?.next === 'string' ? list.data.next : null;
	const projects: ProjectMeta[] =
		projectsRes.ok && Array.isArray(projectsRes.data?.projects) ? projectsRes.data.projects : [];

	return {
		capabilities: capabilities.ok && capabilities.data ? capabilities.data : null,
		capabilitiesMessage: capabilities.ok
			? null
			: apiErrorFrom(capabilities.status, capabilities.data).message,
		jobs,
		next,
		after: after || null,
		trail,
		filters,
		listError: list.ok ? null : apiErrorFrom(list.status, list.data).message,
		projects,
		projectsMessage: projectsRes.ok ? null : apiErrorFrom(projectsRes.status, projectsRes.data).message,
	};
};
