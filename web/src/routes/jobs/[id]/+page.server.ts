import { error, fail } from '@sveltejs/kit';
import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom, isErrorEnvelope } from '$lib/api/errors';
import type { Capabilities, Job, JobEvent, JobEventsPage } from '$lib/api/types';
import type { Actions, PageServerLoad } from './$types';

/**
 * Preserve an upstream error envelope's status, message and code without surfacing internal
 * error text (the service's `internal` code can wrap database failures).
 */
function upstreamFailure(
	res: { status: number; data: unknown },
	fallback: string,
): { status: number; message: string } {
	const status = res.status >= 400 && res.status <= 599 ? res.status : 502;
	if (isErrorEnvelope(res.data)) {
		const apiErr = apiErrorFrom(res.status, res.data);
		if (apiErr.code === 'internal') {
			return { status, message: `${fallback}: the coding service reported an internal error.` };
		}
		const code = apiErr.code ? ` (${apiErr.code})` : '';
		return { status, message: `${apiErr.message}${code}` };
	}
	if (status >= 500) return { status, message: fallback };
	return { status, message: apiErrorFrom(res.status, res.data).message };
}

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
	if (!jobRes.ok || !jobRes.data) {
		const failure = upstreamFailure(jobRes, 'Coding service unavailable');
		throw error(failure.status, failure.message);
	}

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
