import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { Capabilities, HealthResponse, Job, JobsListResponse } from '$lib/api/types';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ cookies, url }) => {
	await requireSession(cookies, url);

	const [health, capabilities, list] = await Promise.all([
		pageUpstream<HealthResponse>(cookies, url, '/api/health', {}),
		pageUpstream<Capabilities>(cookies, url, '/api/capabilities', {}),
		pageUpstream<JobsListResponse>(cookies, url, '/api/jobs/list', { json: { limit: 5 } }),
	]);

	const jobs: Job[] = list.ok && Array.isArray(list.data?.jobs) ? list.data.jobs.slice(0, 5) : [];

	return {
		health: {
			ok: health.ok,
			status: health.ok ? (health.data?.status ?? 'ok') : String(health.status),
			message: health.ok ? null : apiErrorFrom(health.status, health.data).message,
		},
		capabilities: capabilities.ok && capabilities.data ? capabilities.data : null,
		capabilitiesMessage: capabilities.ok
			? null
			: apiErrorFrom(capabilities.status, capabilities.data).message,
		jobs,
		jobsMessage: list.ok ? null : apiErrorFrom(list.status, list.data).message,
	};
};
