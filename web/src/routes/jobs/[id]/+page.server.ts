import { error, fail } from '@sveltejs/kit';
import { requireToken } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { Job, JobEvent, JobEventsPage } from '$lib/api/types';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url, depends }) => {
	depends('app:job');
	const token = requireToken(cookies, url);
	const encoded = encodeURIComponent(params.id);

	const [jobRes, eventsRes] = await Promise.all([
		pageUpstream<Job>(token, `/api/jobs/${encoded}`, {}, cookies, url),
		pageUpstream<JobEventsPage>(token, `/api/jobs/${encoded}/events?after=0`, {}, cookies, url),
	]);

	if (jobRes.status === 404) throw error(404, 'Job not found');
	if (!jobRes.ok || !jobRes.data) throw error(502, 'Coding service unavailable');

	const events: JobEvent[] =
		eventsRes.ok && Array.isArray(eventsRes.data?.events) ? eventsRes.data.events : [];
	const next = eventsRes.ok && typeof eventsRes.data?.next === 'number' ? eventsRes.data.next : 0;

	return {
		job: jobRes.data,
		events,
		next,
		eventsError: eventsRes.ok ? null : apiErrorFrom(eventsRes.status, eventsRes.data).message,
	};
};

export const actions: Actions = {
	cancel: async ({ params, cookies, url }) => {
		const token = requireToken(cookies, url);
		const res = await pageUpstream<Job>(
			token,
			`/api/jobs/${encodeURIComponent(params.id)}/cancel`,
			{ method: 'POST' },
			cookies,
			url,
		);
		if (res.ok) return { cancelMessage: null };
		const status = res.status >= 400 && res.status <= 599 ? res.status : 502;
		return fail(status, { cancelMessage: apiErrorFrom(res.status, res.data).message });
	},
};
