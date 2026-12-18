import { redirect } from '@sveltejs/kit';
import { requireSession } from '$lib/server/session';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ cookies, url }) => {
	await requireSession(cookies, url);
	throw redirect(303, '/projects');
};
