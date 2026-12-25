import { readFileSync, readdirSync } from 'node:fs';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { pageUpstream, requireSession } = vi.hoisted(() => ({
	pageUpstream: vi.fn(),
	requireSession: vi.fn(),
}));

vi.mock('$lib/server/proxy', () => ({
	pageUpstream: (...args: unknown[]) => pageUpstream(...args),
}));
vi.mock('$lib/server/session', () => ({
	requireSession: (...args: unknown[]) => requireSession(...args),
}));
vi.mock('$app/navigation', () => ({
	goto: vi.fn(async () => {}),
	invalidateAll: vi.fn(async () => {}),
}));

import InsightsPage from '../../src/routes/projects/[id]/insights/+page.svelte';
import { actions } from '../../src/routes/projects/[id]/insights/+page.server';
import {
	buildEvaluateRequest,
	normalizeSnippetCheck,
	type SnippetCheckActionData,
} from '../../src/lib/insights/snippet-check';
import type { ProjectMeta } from '../../src/lib/api/types';

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

beforeEach(() => {
	pageUpstream.mockReset();
	requireSession.mockReset();
	requireSession.mockImplementation(async () => ({ user: { sub: 'u1' } }));
});

const read = (path: string) => readFileSync(path, 'utf8');

const project: ProjectMeta = {
	id: 'p-1',
	name: 'Snippet Project',
	created_at: '2026-12-24T10:00:00Z',
	updated_at: '2026-12-24T10:00:00Z',
	repos: [
		{
			workspace_id: 'ws-1',
			name: 'api',
			position: 0,
			revision: 2,
			files: 3,
			bytes: 300,
			base_kind: 'upload',
		},
	],
};

const SNIPPET_PATH = 'app/domain/service.py';
const SNIPPET_CODE =
	'from .booking import reserve_booking\n\ndef handle(client_id, slot_id):\n    return reserve_bookingg(client_id, slot_id)\n';

/** Real-shaped `coding.snippet_check/1` report with an unresolved reference and suggestion. */
function snippetResponse(): Record<string, unknown> {
	return {
		schema: 'coding.snippet_check/1',
		parsed: true,
		valid: true,
		status: 'valid',
		language: 'python',
		file: SNIPPET_PATH,
		start_line: 1,
		end_line: 4,
		bytes_checked: SNIPPET_CODE.length,
		issues: [
			{
				kind: 'error',
				node_kind: 'unresolved_reference',
				line: 4,
				column: 12,
				end_line: 4,
				end_column: 31,
				message: "unresolved reference 'reserve_bookingg'",
				rule: 'unresolved_reference',
				severity: 'warning',
				path: SNIPPET_PATH,
				name: 'reserve_bookingg',
				reference_kind: 'call',
				suggestion: 'reserve_booking',
				suggestions: ['reserve_booking'],
			},
		],
		issues_truncated: false,
		truncated: false,
		verdict: 'issues',
		checks: [
			{ id: 'syntax', status: 'computed' },
			{ id: 'import_binding', status: 'computed' },
			{ id: 'references', status: 'computed' },
		],
		execution: {
			status: 'not_computed',
			reason: 'snippet validation never executes code',
			executed: false,
		},
		digest: 'sha256:snippet-digest',
	};
}

function formRequest(fields: Record<string, string>): Request {
	const form = new FormData();
	for (const [key, value] of Object.entries(fields)) form.set(key, value);
	return { formData: async () => form } as unknown as Request;
}

async function runSnippetAction(fields: Record<string, string>) {
	const action = actions.snippetCheck;
	if (!action) throw new Error('snippetCheck action is not exported');
	const outcome = await action({
		request: formRequest(fields),
		cookies: { get: vi.fn(), set: vi.fn(), delete: vi.fn() },
		url: new URL('https://coding.nonagentic.ai/projects/p-1/insights'),
		params: { id: 'p-1' },
	} as never);
	return outcome as unknown as { snippetCheck: SnippetCheckActionData };
}

function renderPage(snippetCheck: SnippetCheckActionData) {
	return render(InsightsPage, {
		data: {
			project,
			stats: null,
			statsError: 'Statistics unavailable in test (sections still render)',
			architecture: null,
			architectureError: null,
			insights: { rows: [] },
			cleanCode: { rows: [] },
		},
		form: { snippetCheck },
	});
}

describe('snippet-check normalization', () => {
	it('normalizes the verdict, checks, issues and suggestion from the snippet report', () => {
		const result = normalizeSnippetCheck(snippetResponse());
		expect(result.schema).toBe('coding.snippet_check/1');
		expect(result.verdict).toBe('issues');
		expect(result.language).toBe('python');
		expect(result.file).toBe(SNIPPET_PATH);
		expect(result.checks.map((check) => check.id)).toEqual(['syntax', 'import_binding', 'references']);
		expect(result.issues).toHaveLength(1);
		expect(result.issues[0]?.rule).toBe('unresolved_reference');
		expect(result.issues[0]?.name).toBe('reserve_bookingg');
		expect(result.issues[0]?.suggestion).toBe('reserve_booking');
		expect(result.issues[0]?.location).toBe(`${SNIPPET_PATH}:4`);
		expect(result.execution?.executed).toBe(false);
	});

	it('builds the evaluate request with kind test and the replacement file change', () => {
		const request = buildEvaluateRequest({
			workspaceId: 'ws-1',
			path: SNIPPET_PATH,
			code: SNIPPET_CODE,
		});
		expect(request.kind).toBe('evaluate');
		expect(request.input.source).toEqual({ kind: 'workspace', id: 'ws-1' });
		expect(request.input.evaluate.kind).toBe('test');
		expect(request.input.evaluate.changes).toEqual([{ op: 'write', path: SNIPPET_PATH, text: SNIPPET_CODE }]);
	});
});

describe('snippet-check console view', () => {
	// @verify=CC-U8-03
	it('snippet_check_view_renders_verdict_and_issues', async () => {
		pageUpstream.mockImplementation(async () => ({
			ok: true,
			status: 200,
			data: snippetResponse(),
		}));
		const cookies = { get: vi.fn(), set: vi.fn(), delete: vi.fn() };
		const action = actions.snippetCheck;
		if (!action) throw new Error('snippetCheck action is not exported');
		const outcome = (await action({
			request: formRequest({
				id: 'ws-1',
				path: SNIPPET_PATH,
				code: SNIPPET_CODE,
				mode: 'snippet',
			}),
			cookies,
			url: new URL('https://coding.nonagentic.ai/projects/p-1/insights'),
			params: { id: 'p-1' },
		} as never)) as unknown as { snippetCheck: SnippetCheckActionData };

		expect(pageUpstream).toHaveBeenCalledWith(cookies, expect.any(URL), '/api/validation/snippet', {
			json: { id: 'ws-1', path: SNIPPET_PATH, code: SNIPPET_CODE },
		});
		expect(outcome.snippetCheck.error).toBeNull();
		expect(outcome.snippetCheck.result?.verdict).toBe('issues');
		expect(outcome.snippetCheck.evaluate?.input.evaluate.kind).toBe('test');

		renderPage(outcome.snippetCheck);

		expect(screen.getByTestId('snippet-verdict').textContent).toContain('issues');
		const issueRow = document.body.querySelector('[data-rule="unresolved_reference"]');
		expect(issueRow).not.toBeNull();
		expect(issueRow?.textContent).toContain('unresolved_reference');
		expect(issueRow?.textContent).toContain('reserve_bookingg');
		expect(issueRow?.textContent).toContain(`${SNIPPET_PATH}:4`);
		expect(issueRow?.querySelector('[data-testid="snippet-suggestion"]')?.textContent).toContain(
			'reserve_booking',
		);

		const evaluatePre = screen.getByTestId('snippet-evaluate-request');
		const evaluateText = evaluatePre.textContent ?? '';
		const parsed = JSON.parse(evaluateText) as {
			kind: string;
			input: {
				source: { kind: string; id: string };
				evaluate: { kind: string; changes: { op: string; path: string; text: string }[] };
			};
		};
		expect(parsed.kind).toBe('evaluate');
		expect(parsed.input.source).toEqual({ kind: 'workspace', id: 'ws-1' });
		expect(parsed.input.evaluate.kind).toBe('test');
		expect(parsed.input.evaluate.changes).toEqual([{ op: 'write', path: SNIPPET_PATH, text: SNIPPET_CODE }]);
		expect(evaluateText).toContain('"kind": "test"');
		expect(evaluateText).toContain('"changes"');
		expect(evaluateText).toContain(SNIPPET_PATH);

		const copyButton = screen.getByTestId('snippet-copy-evaluate');
		expect(copyButton.textContent).toContain('Copy');
		const writeText = vi.fn(async () => {});
		Object.defineProperty(navigator, 'clipboard', {
			value: { writeText },
			configurable: true,
		});
		await fireEvent.click(copyButton);
		await waitFor(() => expect(writeText).toHaveBeenCalledWith(evaluateText));
	});

	// @verify=CC-U8-05
	it('snippet_check_form_uses_server_action_without_client_token', async () => {
		const LICENCE_TOKEN = 'LICENCE-SECRET-SENTINEL-9c1f2b';
		requireSession.mockImplementation(async () => ({
			user: { sub: 'u1' },
			access_token: LICENCE_TOKEN,
		}));
		pageUpstream.mockImplementation(async () => ({
			ok: true,
			status: 200,
			data: snippetResponse(),
		}));

		// The form posts to the SvelteKit server action; the action calls the validation API
		// server-side with the session cookie and never returns the session token.
		expect(actions.snippetCheck).toBeTypeOf('function');
		const outcome = await runSnippetAction({
			id: 'ws-1',
			path: SNIPPET_PATH,
			code: SNIPPET_CODE,
			mode: 'file',
		});
		expect(requireSession).toHaveBeenCalled();
		expect(pageUpstream).toHaveBeenCalledWith(expect.anything(), expect.any(URL), '/api/validation/snippet', {
			json: {
				id: 'ws-1',
				path: SNIPPET_PATH,
				code: SNIPPET_CODE,
				mode: 'file',
			},
		});
		expect(JSON.stringify(outcome)).not.toContain(LICENCE_TOKEN);

		renderPage(outcome.snippetCheck);
		const form = screen.getByTestId('snippet-check-form');
		expect(form.getAttribute('method')).toBe('POST');
		expect(form.getAttribute('action')).toBe('?/snippetCheck');
		expect(form.querySelector('select[name="id"]')).not.toBeNull();
		expect(form.querySelector('input[name="path"]')).not.toBeNull();
		expect(form.querySelector('textarea[name="code"]')).not.toBeNull();
		expect(form.querySelector('select[name="mode"]')).not.toBeNull();
		const html = document.body.innerHTML;
		expect(html).not.toContain(LICENCE_TOKEN);

		const server = read('src/routes/projects/[id]/insights/+page.server.ts');
		expect(server).toMatch(/export const actions/);
		expect(server).toMatch(/snippetCheck/);
		expect(server).toMatch(/requireSession/);
		expect(server).toContain('/api/validation/snippet');
		expect(server).toMatch(/pageUpstream/);
		expect(server).not.toMatch(/\bfetch\s*\(/);
		expect(server).not.toContain('access_token');
		expect(server).not.toContain(LICENCE_TOKEN);

		// Client-rendered sources never import server modules, private env or token headers.
		const clientSources = [
			'src/routes/projects/[id]/insights/+page.svelte',
			'src/lib/insights/clean-code-section.svelte',
			'src/lib/insights/snippet-check.svelte',
			'src/lib/insights/clean-code.ts',
			'src/lib/insights/snippet-check.ts',
		];
		for (const path of clientSources) {
			const src = read(path);
			expect(src, path).not.toMatch(/\$lib\/server/);
			expect(src, path).not.toMatch(/\$app\/env\/private/);
			expect(src, path).not.toMatch(/\bfetch\s*\(/);
			expect(src, path).not.toMatch(/access_token/i);
			expect(src, path).not.toMatch(/Authorization/i);
			expect(src, path).not.toMatch(/Bearer /);
			expect(src, path).not.toContain(LICENCE_TOKEN);
		}
		// Every browser-side module under src/lib/insights (everything except loader.server.ts)
		// is free of server-only imports and token material.
		for (const name of readdirSync('src/lib/insights')) {
			if (name.endsWith('.server.ts')) continue;
			const src = read(`src/lib/insights/${name}`);
			expect(src, name).not.toMatch(/\$lib\/server/);
			expect(src, name).not.toMatch(/\$app\/env\/private/);
			expect(src, name).not.toMatch(/access_token/i);
			expect(src, name).not.toContain(LICENCE_TOKEN);
		}
	});

	it('rejects a submission without a workspace path or code through the server action', async () => {
		const outcome = await runSnippetAction({ id: 'ws-1', path: '', code: SNIPPET_CODE });
		expect(pageUpstream).not.toHaveBeenCalled();
		const failure = outcome as unknown as { status: number; data: { snippetCheck: SnippetCheckActionData } };
		expect(failure.status).toBe(400);
		expect(failure.data.snippetCheck.error).toContain('required');
		expect(failure.data.snippetCheck.result).toBeNull();
	});
});
