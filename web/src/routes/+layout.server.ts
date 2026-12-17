// Read-only session check for the shell: no upstream call, just whether the cookie opens.
import { getSession } from '$lib/server/session';
import type { LayoutServerLoad } from './$types';

export const load: LayoutServerLoad = ({ cookies }) => {
	const session = getSession(cookies);
	return {
		signedIn: !!session,
		user: session
			? {
					name: session.user.name ?? null,
					email: session.user.email ?? null,
				}
			: null,
	};
};
