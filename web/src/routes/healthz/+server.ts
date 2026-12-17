import type { RequestHandler } from './$types';

// Unauthenticated liveness/readiness target for Docker and Kubernetes probes. `/login` now
// issues a 303 to Keycloak, so it can no longer answer 200 for probes.
export const GET: RequestHandler = () =>
	new Response('ok', {
		status: 200,
		headers: { 'content-type': 'text/plain; charset=utf-8' },
	});
