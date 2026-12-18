import { requireSession } from '$lib/server/session';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ cookies, url }) => {
	await requireSession(cookies, url);
	const workspace = url.searchParams.get('workspace')?.trim() ?? '';
	const path = url.searchParams.get('path') ?? '';
	return {
		workspace: workspace || null,
		path: path || null,
	};
};
