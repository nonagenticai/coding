// Same-origin download for one stored complete report artifact of a job.
//
// The coding service has no list or GET download route for artifacts: `POST /api/jobs/artifacts`
// takes {id, kind, source?} and returns the exact uncompressed JSON bytes the runner uploaded
// (src/routes/artifacts.rs). This route requires the console session, calls that upstream route
// server-side with the session bearer and streams the bytes back unchanged — so
// sha256(download) equals the artifact manifest's sha256 — with a Content-Disposition filename.
import type { RequestHandler } from './$types';
import { CODING_UPSTREAM } from '$app/env/private';
import { requireSession } from '$lib/server/session';
import { errorResponse } from '$lib/helpers';
import { artifactFileName } from '$lib/jobs/history-artifacts';

const KNOWN_ARTIFACT_KINDS = new Set(['duplication_report']);
const KIND_RE = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_SOURCE_NAME_BYTES = 128;
const UPSTREAM_TIMEOUT_MS = 30_000;

function validSource(source: string): boolean {
	return (
		source.length > 0 &&
		Buffer.byteLength(source, 'utf8') <= MAX_SOURCE_NAME_BYTES &&
		!/[\u0000-\u001f\u007f]/.test(source)
	);
}

export const GET: RequestHandler = async ({ params, cookies, url }) => {
	const session = await requireSession(cookies, url);
	const jobId = params.id?.trim() ?? '';
	if (!jobId) return errorResponse(400, 'invalid_artifact_request', 'Job id is required');

	const kind = (url.searchParams.get('kind') ?? '').trim();
	if (!KIND_RE.test(kind) || !KNOWN_ARTIFACT_KINDS.has(kind)) {
		return errorResponse(
			400,
			'invalid_artifact_request',
			`kind must be one of: ${[...KNOWN_ARTIFACT_KINDS].join(', ')}`,
		);
	}
	const rawSource = url.searchParams.get('source');
	const source = rawSource === null ? '' : rawSource;
	if (source && !validSource(source)) {
		return errorResponse(
			400,
			'invalid_artifact_request',
			`source must be 1..=${MAX_SOURCE_NAME_BYTES} bytes with no control characters`,
		);
	}

	const body: Record<string, string> = { id: jobId, kind };
	if (source) body.source = source;

	const base = CODING_UPSTREAM.replace(/\/+$/, '');
	let upstream: Response;
	try {
		upstream = await fetch(`${base}/api/jobs/artifacts`, {
			method: 'POST',
			headers: {
				authorization: `Bearer ${session.access_token}`,
				accept: 'application/json',
				'content-type': 'application/json',
				'accept-encoding': 'identity',
			},
			body: JSON.stringify(body),
			redirect: 'manual',
			signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
		});
	} catch (err) {
		const name = (err as { name?: string } | null)?.name;
		const timedOut = name === 'TimeoutError' || name === 'AbortError';
		return timedOut
			? errorResponse(504, 'upstream_timeout', 'Coding service timed out', true)
			: errorResponse(502, 'upstream_unavailable', 'Coding service unavailable', true);
	}

	if (!upstream.ok) {
		// Propagate the service's error envelope and status (404 artifact_not_found, 400
		// invalid_artifact_request, 503 verification failure) without leaking anything else.
		const text = await upstream.text().catch(() => '');
		const fallback = JSON.stringify({
			error: {
				code: 'artifact_unavailable',
				message: `artifact request failed (HTTP ${upstream.status})`,
				retryable: upstream.status >= 500,
			},
		});
		return new Response(text.trim().length > 0 ? text : fallback, {
			status: upstream.status,
			headers: {
				'content-type': upstream.headers.get('content-type') ?? 'application/json; charset=utf-8',
				'cache-control': 'no-store',
			},
		});
	}

	const bytes = await upstream.arrayBuffer();
	const filename = artifactFileName(jobId, { kind, source: source || null });
	return new Response(bytes, {
		status: 200,
		headers: {
			'content-type': 'application/json',
			'content-disposition': `attachment; filename="${filename}"`,
			'content-length': String(bytes.byteLength),
			'cache-control': 'no-store',
		},
	});
};
