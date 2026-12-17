import { error, fail } from '@sveltejs/kit';
import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { Capabilities, Job, JobEvent, JobEventsPage } from '$lib/api/types';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url, depends }) => {
	depends('app:job');
	await requireSession(cookies, url);
	const encoded = encodeURIComponent(params.id);

	const [jobRes, eventsRes, capsRes] = await Promise.all([
		pageUpstream<Job>(cookies, url, `/api/jobs/${encoded}`, {}),
		pageUpstream<JobEventsPage>(cookies, url, `/api/jobs/${encoded}/events?after=0`, {}),
		pageUpstream<Capabilities>(cookies, url, '/api/capabilities', {}),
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
		capabilities: capsRes.ok && capsRes.data ? capsRes.data : null,
	};
};

export const actions: Actions = {
	cancel: async ({ params, cookies, url }) => {
		await requireSession(cookies, url);
		const res = await pageUpstream<Job>(cookies, url, `/api/jobs/${encodeURIComponent(params.id)}/cancel`, {
			method: 'POST',
		});
		if (res.ok) return { cancelMessage: null };
		const status = res.status >= 400 && res.status <= 599 ? res.status : 502;
		return fail(status, { cancelMessage: apiErrorFrom(res.status, res.data).message });
	},
};
