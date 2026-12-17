import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import { parseTrail } from '$lib/helpers';
import type { Capabilities, Job, JobsListResponse } from '$lib/api/types';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ cookies, url }) => {
	await requireSession(cookies, url);
	const kind = url.searchParams.get('kind')?.trim() ?? '';
	const status = url.searchParams.get('status')?.trim() ?? '';
	const after = url.searchParams.get('after')?.trim() ?? '';
	const trail = parseTrail(url.searchParams.get('trail'));

	const body: Record<string, unknown> = { limit: 50 };
	if (after) body.after = after;
	if (kind) body.kind = kind;
	if (status) body.status = status;

	const [capabilities, list] = await Promise.all([
		pageUpstream<Capabilities>(cookies, url, '/api/capabilities', {}),
		pageUpstream<JobsListResponse>(cookies, url, '/api/jobs/list', { json: body }),
	]);

	const jobs: Job[] = list.ok && Array.isArray(list.data?.jobs) ? list.data.jobs : [];
	const next = list.ok && typeof list.data?.next === 'string' ? list.data.next : null;

	return {
		capabilities: capabilities.ok && capabilities.data ? capabilities.data : null,
		capabilitiesMessage: capabilities.ok
			? null
			: apiErrorFrom(capabilities.status, capabilities.data).message,
		jobs,
		next,
		after: after || null,
		trail,
		filters: { kind, status },
		listError: list.ok ? null : apiErrorFrom(list.status, list.data).message,
	};
};
