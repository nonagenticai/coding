// Read-only session check for the shell: no upstream call, just whether the cookie opens.
import { SESSION_COOKIE } from '$lib/session';
import { openSession } from '$lib/server/session';
import type { LayoutServerLoad } from './$types';

export const load: LayoutServerLoad = ({ cookies }) => {
	const session = openSession(cookies.get(SESSION_COOKIE));
	return { signedIn: !!session };
};
