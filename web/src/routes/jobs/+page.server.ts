import { fail, redirect } from '@sveltejs/kit';
import { requireToken } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import { parseTrail } from '$lib/helpers';
import type { Capabilities, Job, JobsListResponse, SourceUpload } from '$lib/api/types';
import type { Actions, PageServerLoad } from './$types';

const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;

function failStatus(status: number): number {
	return status >= 400 && status <= 599 ? status : 502;
}

export const load: PageServerLoad = async ({ cookies, url }) => {
	const token = requireToken(cookies, url);
	const kind = url.searchParams.get('kind')?.trim() ?? '';
	const status = url.searchParams.get('status')?.trim() ?? '';
	const after = url.searchParams.get('after')?.trim() ?? '';
	const trail = parseTrail(url.searchParams.get('trail'));

	const body: Record<string, unknown> = { limit: 50 };
	if (after) body.after = after;
	if (kind) body.kind = kind;
	if (status) body.status = status;

	const [capabilities, list] = await Promise.all([
		pageUpstream<Capabilities>(token, '/api/capabilities', {}, cookies, url),
		pageUpstream<JobsListResponse>(token, '/api/jobs/list', { json: body }, cookies, url),
	]);

	const jobs: Job[] = list.ok && Array.isArray(list.data?.jobs) ? list.data.jobs : [];
	const next = list.ok && typeof list.data?.next === 'string' ? list.data.next : null;

	return {
		capabilities: capabilities.ok && capabilities.data ? capabilities.data : null,
		capabilitiesMessage: capabilities.ok
			? null
			: apiErrorFrom(capabilities.status, capabilities.data).message,
		jobs,
		next,
		after: after || null,
		trail,
		filters: { kind, status },
		listError: list.ok ? null : apiErrorFrom(list.status, list.data).message,
	};
};

export const actions: Actions = {
	upload: async ({ request, cookies, url }) => {
		const token = requireToken(cookies, url);
		let formData: FormData;
		try {
			formData = await request.formData();
		} catch {
			return fail(400, { uploadMessage: 'Could not read the upload form.', uploaded: null });
		}
		const entry = formData.get('file');
		if (!entry || typeof entry === 'string' || typeof (entry as File).arrayBuffer !== 'function') {
			return fail(400, { uploadMessage: 'Choose a .tar.gz source archive to upload.', uploaded: null });
		}
		const file = entry as File;
		if (file.size === 0) {
			return fail(400, { uploadMessage: 'The source archive is empty.', uploaded: null });
		}
		if (file.size > MAX_ARCHIVE_BYTES) {
			return fail(413, { uploadMessage: 'The source archive exceeds the 32 MiB limit.', uploaded: null });
		}
		const bytes = new Uint8Array(await file.arrayBuffer());
		const res = await pageUpstream<SourceUpload>(
			token,
			'/api/sources',
			{ method: 'POST', body: bytes, contentType: 'application/gzip', timeoutMs: 180_000 },
			cookies,
			url,
		);
		if (res.ok && res.data) {
			return { uploaded: res.data, uploadMessage: null };
		}
		return fail(failStatus(res.status), {
			uploaded: null,
			uploadMessage: apiErrorFrom(res.status, res.data).message,
		});
	},

	submit: async ({ request, cookies, url }) => {
		const token = requireToken(cookies, url);
		const formData = await request.formData();
		const str = (name: string) => {
			const v = formData.get(name);
			return typeof v === 'string' ? v.trim() : '';
		};
		const kind = str('kind');
		const profile = str('profile');
		const sourceId = str('source_id');
		const inlinePath = str('inline_path');
		const inlineText = (() => {
			const v = formData.get('inline_text');
			return typeof v === 'string' ? v : '';
		})();
		const optionsRaw = str('options');
		const timeoutRaw = str('timeout_seconds');
		const idempotencyKey = str('idempotency_key');

		const values = {
			kind,
			profile,
			source_id: sourceId,
			inline_path: inlinePath,
			options: optionsRaw,
			timeout_seconds: timeoutRaw,
			idempotency_key: idempotencyKey,
		};

		if (!kind) {
			return fail(400, { submitMessage: 'Choose a job kind.', values });
		}

		const input: Record<string, unknown> = {};
		if (profile) input.profile = profile;
		if (sourceId) {
			input.source = { kind: 'upload', id: sourceId };
		} else if (inlinePath || inlineText) {
			if (!inlinePath) {
				return fail(400, { submitMessage: 'Inline source needs a file path.', values });
			}
			input.source = { kind: 'inline', files: [{ path: inlinePath, text: inlineText }] };
		}

		if (optionsRaw) {
			let parsed: unknown;
			try {
				parsed = JSON.parse(optionsRaw);
			} catch {
				return fail(400, { submitMessage: 'Options must be valid JSON.', values });
			}
			if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
				return fail(400, { submitMessage: 'Options must be a JSON object.', values });
			}
			input.options = parsed;
		}

		const payload: Record<string, unknown> = { kind, input };
		if (timeoutRaw) {
			const timeout = Number(timeoutRaw);
			if (!Number.isInteger(timeout) || timeout < 1 || timeout > 86400) {
				return fail(400, {
					submitMessage: 'Timeout must be a whole number of seconds between 1 and 86400.',
					values,
				});
			}
			payload.timeout_seconds = timeout;
		}
		if (idempotencyKey) payload.idempotency_key = idempotencyKey;

		const res = await pageUpstream<Job>(token, '/api/jobs', { method: 'POST', json: payload }, cookies, url);
		if (res.ok && res.data?.id) {
			throw redirect(303, `/jobs/${encodeURIComponent(res.data.id)}`);
		}
		return fail(failStatus(res.status), {
			submitMessage: apiErrorFrom(res.status, res.data).message,
			values,
		});
	},
};
