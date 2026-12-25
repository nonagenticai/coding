import { fail } from '@sveltejs/kit';
import { requireSession } from '$lib/server/session';
import { pageUpstream } from '$lib/server/proxy';
import { apiErrorFrom } from '$lib/api/errors';
import type { ProjectStatsResponse } from '$lib/api/types';
import { loadCleanCodeInsights, loadProjectInsights } from '$lib/insights/loader.server';
import {
	buildEvaluateRequest,
	buildSnippetCheckBody,
	normalizeSnippetCheck,
	type SnippetCheckActionData,
	type SnippetCheckInput,
} from '$lib/insights/snippet-check';
import { normalizeArchitectureResponse } from '$lib/projects/architecture';
import { projectRepos } from '$lib/projects/model';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ params, cookies, url, parent }) => {
	await requireSession(cookies, url);
	const parentData = await parent();
	const repos = projectRepos(parentData.project).map((repo) => ({
		name: repo.name,
		workspace_id: repo.workspace_id,
	}));
	const [statsRes, archRes, insights, cleanCode] = await Promise.all([
		pageUpstream<ProjectStatsResponse>(cookies, url, '/api/projects/stats', {
			json: { id: params.id },
		}),
		pageUpstream<unknown>(cookies, url, '/api/projects/architecture', {
			json: { id: params.id },
		}),
		loadProjectInsights(cookies, url, repos),
		loadCleanCodeInsights(cookies, url, repos),
	]);
	return {
		stats: statsRes.ok && statsRes.data ? statsRes.data : null,
		statsError: statsRes.ok ? null : apiErrorFrom(statsRes.status, statsRes.data).message,
		architecture: archRes.ok && archRes.data ? normalizeArchitectureResponse(archRes.data) : null,
		architectureError: archRes.ok ? null : apiErrorFrom(archRes.status, archRes.data).message,
		insights,
		cleanCode,
	};
};

export const actions: Actions = {
	/**
	 * Snippet check through the server-side API client: the browser posts the form here and the
	 * licence/session token stays server-side (resolved from the httpOnly cookie by pageUpstream).
	 * Snippet validation is static and read-only; the returned `evaluate` request only prepares a
	 * later POST /api/jobs evaluate job for tests.
	 */
	snippetCheck: async ({ request, cookies, url }) => {
		await requireSession(cookies, url);
		const formData = await request.formData();
		const codeValue = formData.get('code');
		const input: SnippetCheckInput = {
			id: String(formData.get('id') ?? '').trim(),
			path: String(formData.get('path') ?? '').trim(),
			code: typeof codeValue === 'string' ? codeValue : '',
			mode: String(formData.get('mode') ?? '') === 'file' ? 'file' : 'snippet',
		};
		if (!input.id || !input.path) {
			return fail(400, {
				snippetCheck: {
					input,
					result: null,
					error: 'Workspace id and file path are required.',
					status: 400,
					evaluate: null,
				} satisfies SnippetCheckActionData,
			});
		}
		if (input.code.length === 0) {
			return fail(400, {
				snippetCheck: {
					input,
					result: null,
					error: 'Code is required.',
					status: 400,
					evaluate: null,
				} satisfies SnippetCheckActionData,
			});
		}
		const body = buildSnippetCheckBody(input);
		const res = await pageUpstream<unknown>(cookies, url, '/api/validation/snippet', { json: body });
		if (!res.ok || res.data === null || res.data === undefined) {
			const status = res.status >= 400 && res.status <= 599 ? res.status : 502;
			const error = res.ok
				? 'The service returned an empty response.'
				: apiErrorFrom(res.status, res.data).message;
			return fail(status, {
				snippetCheck: {
					input,
					result: null,
					error,
					status,
					evaluate: null,
				} satisfies SnippetCheckActionData,
			});
		}
		const result = normalizeSnippetCheck(res.data);
		const evaluate = buildEvaluateRequest({
			workspaceId: input.id,
			path: input.path,
			code: input.code,
		});
		return {
			snippetCheck: {
				input,
				result,
				error: null,
				status: res.status,
				evaluate,
			} satisfies SnippetCheckActionData,
		};
	},
};
