import { fail, redirect } from '@sveltejs/kit';
import { SESSION_COOKIE } from '$lib/session';
import { openSession, setSessionCookie } from '$lib/server/session';
import { callUpstream } from '$lib/server/proxy';
import { safeNext } from '$lib/helpers';
import type { Actions, PageServerLoad } from './$types';

const MAX_TOKEN_LENGTH = 4096;

export const load: PageServerLoad = ({ cookies, url }) => {
	const next = safeNext(url.searchParams.get('next'));
	if (openSession(cookies.get(SESSION_COOKIE))) throw redirect(303, next);
	return { next };
};

export const actions: Actions = {
	default: async ({ request, cookies, url }) => {
		const data = await request.formData();
		const rawToken = data.get('token');
		const next = safeNext(data.get('next') ?? url.searchParams.get('next'));
		const token = typeof rawToken === 'string' ? rawToken.trim() : '';

		if (!token || token.length > MAX_TOKEN_LENGTH) {
			return fail(401, { message: 'Invalid or expired licence token', next });
		}

		// /api/jobs/list is tenant-gated by the edge, so a 2xx proves the licence token.
		// /api/health and /api/capabilities are static/unauthenticated and prove nothing.
		const result = await callUpstream(token, '/api/jobs/list', { json: { limit: 1 } });
		if (result.ok) {
			setSessionCookie(cookies, token);
			throw redirect(303, next);
		}
		if (result.status === 401 || result.status === 403) {
			return fail(401, { message: 'Invalid or expired licence token', next });
		}
		return fail(502, { message: 'Coding service unavailable', next });
	},
};
