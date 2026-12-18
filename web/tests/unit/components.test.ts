import { cleanup, render, screen } from '@testing-library/svelte';
import { createRawSnippet, tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import Layout from '../../src/routes/+layout.svelte';
import LoginPage from '../../src/routes/login/+page.svelte';
import AccessPage from '../../src/routes/access/+page.svelte';
import JobsPage from '../../src/routes/jobs/+page.svelte';
import JobDetailPage from '../../src/routes/jobs/[id]/+page.svelte';
import Status from '../../src/lib/ui/Status.svelte';
import Chip from '../../src/lib/ui/Chip.svelte';
import JsonView from '../../src/lib/ui/JsonView.svelte';
import Callout from '../../src/lib/ui/Callout.svelte';
import DuplicationReport from '../../src/lib/jobs/DuplicationReport.svelte';
import type { Capabilities } from '../../src/lib/api/types';

vi.mock('$app/state', () => ({
	page: { url: new URL('http://localhost/jobs') },
}));

afterEach(cleanup);

const FULL_CAPS: Capabilities = {
	service: 'coding',
	profiles: [{ name: 'rust' }, { name: 'js' }],
	job_kinds: [
		{ name: 'lint', execution: 'pod' },
		{ name: 'test', execution: 'pod' },
		{ name: 'build', execution: 'pod' },
		{
			name: 'analyze',
			execution: 'pod',
			title: 'Static analysis',
			description: 'Run static-analysis families.',
			source_kinds: ['inline', 'upload', 'workspace', 'git'],
			requires_source: true,
		},
		{
			name: 'scan',
			execution: 'pod',
			title: 'Security & dependency scan',
			description: 'Scan for secrets and vulnerable dependencies.',
			source_kinds: ['inline', 'upload', 'workspace', 'git'],
			requires_source: true,
		},
	],
	unsupported_kinds: ['mutate'],
	analyze_families: [
		{
			name: 'duplication',
			description: 'Deterministic exact, normalized and near duplicate code clusters.',
			result_key: 'duplication',
			supported_ecosystems: ['rust', 'python', 'javascript'],
			thresholds: [
				{ name: 'min_unit_tokens', value: 10, unit: 'tokens', description: 'Minimum normalized tokens.' },
				{
					name: 'near_similarity_bp',
					value: 5000,
					unit: 'basis_points',
					description: 'Minimum Jaccard similarity (50%).',
				},
			],
			caps: [{ name: 'max_files', value: 1000, unit: 'files', description: 'Maximum source files.' }],
		},
		{
			name: 'quality',
			description: 'Existing linter diagnostics.',
			result_key: 'findings',
			supported_ecosystems: ['rust', 'python'],
			thresholds: [],
			caps: [],
		},
	],
	scan_checks: [{ name: 'secret', description: 'Find committed secrets.' }],
	sources: {
		kinds: ['inline', 'upload', 'workspace', 'git'],
		upload: {
			content_type: 'application/gzip',
			max_compressed_bytes: 32 * 1024 * 1024,
			max_expanded_bytes: 128 * 1024 * 1024,
			max_entries: 100_000,
			max_file_bytes: 8 * 1024 * 1024,
		},
		inline: { max_bytes: 48 * 1024 },
		git: { enabled: true, host: 'github.com', allowlist_only: true },
	},
	presets: [
		{
			id: 'find_duplicate_code',
			title: 'Find duplicate code',
			description:
				'Find exact, normalized and near duplicate code blocks across source files in supported languages.',
			kind: 'analyze',
			families: ['duplication'],
			profiles: ['rust', 'python', 'js'],
		},
		{
			id: 'full_static_analysis',
			title: 'Full static analysis',
			description: 'Run every static-analysis family the detected ecosystem supports.',
			kind: 'analyze',
			families: [],
			profiles: ['rust', 'python', 'js'],
		},
		{
			id: 'security_dependency_scan',
			title: 'Security & dependency scan',
			description: 'Scan for committed secrets, vulnerable dependencies and IaC misconfiguration.',
			kind: 'scan',
			families: [],
			profiles: ['rust', 'python', 'js'],
		},
		{
			id: 'run_tests',
			title: 'Run tests',
			description: "Run the repository's test suite.",
			kind: 'test',
			families: [],
			profiles: ['rust', 'js'],
		},
		{
			id: 'lint',
			title: 'Lint',
			description: 'Run lint diagnostics.',
			kind: 'lint',
			families: [],
			profiles: ['rust', 'js'],
		},
	],
};

describe('root layout', () => {
	it('marks the document hydrated on mount, clears the marker on unmount and shows the user', async () => {
		delete document.documentElement.dataset.hydrated;
		const { unmount } = render(Layout, {
			data: {
				signedIn: true,
				user: { name: 'Ada Lovelace', email: 'ada@example.com' },
			},
			children: createRawSnippet(() => ({ render: () => '<span>page content</span>' })),
		});
		await tick();
		expect(document.documentElement.dataset.hydrated).toBe('true');
		expect(screen.getByText('page content')).toBeTruthy();
		const who = screen.getByTestId('signed-in-user');
		expect(who.textContent).toContain('Ada Lovelace');
		expect(who.textContent).toContain('ada@example.com');
		expect(screen.getByRole('button', { name: 'Sign out' })).toBeTruthy();
		expect(document.body.textContent).toContain('Signed in with Keycloak · httponly session');
		expect(document.body.textContent).not.toContain('Licence token in an encrypted');
		unmount();
		await tick();
		expect(document.documentElement.dataset.hydrated).toBeUndefined();
	});

	it('renders only the child page when signed out', () => {
		render(Layout, {
			data: { signedIn: false, user: null },
			children: createRawSnippet(() => ({ render: () => '<span>login content</span>' })),
		});
		expect(screen.getByText('login content')).toBeTruthy();
		expect(document.body.textContent).not.toContain('Sign out');
	});
});

describe('login page', () => {
	it('offers a Keycloak sign-in link and has no licence-token input', () => {
		const { container } = render(LoginPage, {
			data: { next: '/jobs', error: null, loggedOut: false },
		});
		const link = screen.getByRole('link', { name: 'Sign in with Keycloak' });
		expect(link.getAttribute('href')).toBe('/login?next=%2Fjobs');
		expect(container.querySelector('input[name="token"]')).toBeNull();
		expect(container.querySelector('input')).toBeNull();
		expect(container.querySelector('form')).toBeNull();
		expect(container.textContent).not.toContain('Licence token');
		expect(container.textContent).not.toContain('Sign-in failed');
	});

	it('shows actionable callouts for auth errors and the signed-out state', () => {
		const failed = render(LoginPage, {
			data: { next: '/jobs', error: 'auth_failed', loggedOut: false },
		});
		expect(failed.container.textContent).toContain('Sign-in could not be completed. Please try again.');
		failed.unmount();
		const denied = render(LoginPage, {
			data: { next: '/', error: 'keycloak_denied', loggedOut: false },
		});
		expect(denied.container.textContent).toContain('Sign-in was cancelled or denied by Keycloak.');
		denied.unmount();
		const loggedOut = render(LoginPage, {
			data: { next: '/', error: null, loggedOut: true },
		});
		expect(loggedOut.container.textContent).toContain('You have been signed out.');
		loggedOut.unmount();
	});
});

describe('access page', () => {
	it('names the API base, MCP endpoint, Bearer header and copyable client config', () => {
		render(AccessPage, {
			data: {
				appName: 'Coding',
				apiBase: 'https://api.nonagentic.ai/coding',
				mcpEndpoint: 'https://api.nonagentic.ai/coding/mcp',
			},
		});
		expect(screen.getByTestId('api-base').textContent).toBe('https://api.nonagentic.ai/coding');
		expect(screen.getByTestId('mcp-endpoint').textContent).toBe('https://api.nonagentic.ai/coding/mcp');
		expect(screen.getByTestId('auth-header').textContent).toBe('Authorization: Bearer <licence-token>');
		const curl = screen.getByTestId('curl-snippet').textContent ?? '';
		expect(curl).toContain('https://api.nonagentic.ai/coding/mcp');
		expect(curl).toContain('Authorization: Bearer <licence-token>');
		expect(curl).toContain('"method":"initialize"');
		expect(curl).toContain('2026-07-28');
		const config = screen.getByTestId('client-config').textContent ?? '';
		const parsed = JSON.parse(config) as { command: string; env: Record<string, string> };
		expect(parsed.command).toBe('coding-mcp');
		expect(parsed.env.CODING_URL).toBe('https://api.nonagentic.ai/coding');
		expect(parsed.env.CODING_TOKEN).toBe('<licence-token>');
		expect(parsed.env.CODING_TENANT).toBe('<tenant-id>');
		expect(parsed.env.CODING_MCP_JOURNAL).toBeTruthy();
		const copy = (document.body.textContent ?? '').replace(/\s+/g, ' ');
		expect(copy).toContain('never shown by this console');
		expect(copy).toContain('Keycloak');
		expect(copy).toContain('not the MCP/API/CLI credential');
		expect(screen.getAllByRole('button', { name: 'Copy' }).length).toBeGreaterThanOrEqual(2);
	});
});

describe('job status and chips', () => {
	it('maps the coding job lifecycle statuses to dot colours', () => {
		const succeeded = render(Status, { word: 'succeeded' });
		expect(succeeded.container.querySelector('.st-ok')).toBeTruthy();
		succeeded.unmount();
		const failed = render(Status, { word: 'failed' });
		expect(failed.container.querySelector('.st-err')).toBeTruthy();
		failed.unmount();
		const timedOut = render(Status, { word: 'timed_out' });
		expect(timedOut.container.querySelector('.st-err')).toBeTruthy();
		expect(timedOut.container.textContent).toContain('timed out');
		timedOut.unmount();
		const queued = render(Status, { word: 'queued' });
		expect(queued.container.querySelector('.st-muted')).toBeTruthy();
		queued.unmount();
		const running = render(Status, { word: 'running' });
		expect(running.container.querySelector('.st-warn')).toBeTruthy();
	});

	it('renders a chip with its variant', () => {
		const { container } = render(Chip, { text: 'lint', variant: 'tool' });
		const chip = container.querySelector('.chip.tool');
		expect(chip?.textContent).toBe('lint');
	});
});

describe('JsonView and Callout', () => {
	it('renders pretty-printed JSON with a Copy button', () => {
		render(JsonView, { value: { status: 'ok', count: 2, nested: true } });
		const pre = document.querySelector('pre.json');
		expect(pre?.textContent).toContain('"status": "ok"');
		expect(pre?.textContent).toContain('"count": 2');
		expect(pre?.textContent).toContain('true');
		expect(screen.getByRole('button', { name: 'Copy' })).toBeTruthy();
	});

	it('renders an error callout with its title and body', () => {
		render(Callout, {
			kind: 'err',
			title: 'Job error',
			children: createRawSnippet(() => ({ render: () => '<span>boom detail</span>' })),
		});
		expect(document.body.textContent).toContain('Job error');
		expect(document.body.textContent).toContain('boom detail');
	});
});

describe('jobs and job detail pages', () => {
	it('jobs page lists jobs with filters and an Older cursor link', () => {
		render(JobsPage, {
			data: {
				capabilities: { job_kinds: [{ name: 'lint' }], profiles: [{ name: 'rust' }] },
				capabilitiesMessage: null,
				jobs: [
					{
						id: 'job-abc',
						kind: 'lint',
						status: 'running',
						timings: { queued_at: '2026-12-17T10:00:00Z', duration_ms: 1500 },
					},
				],
				next: 'cursor-2',
				after: null,
				trail: [],
				filters: { kind: '', status: '' },
				listError: null,
			},
			form: null,
		});
		expect(document.body.textContent).toContain('lint');
		const older = screen.getByRole('link', { name: /Older/ });
		expect(older.getAttribute('href')).toContain('after=cursor-2');
		expect(older.getAttribute('href')).toContain('trail=');
	});
});

describe('duplication report and analysis results', () => {
	it('renders readable duplication summary, clusters, locations and truncation warning', () => {
		render(DuplicationReport, {
			report: {
				files: 12,
				loc: 1840,
				clusters: 2,
				duplicated_lines: 96,
				truncated: true,
				items: [
					{
						kind: 'exact',
						language: 'Rust',
						tokens: 48,
						lines: 22,
						similarity: 10_000,
						locations: [
							{ path: 'src/billing/charge.rs', start_line: 12, end_line: 33, symbol: 'charge_invoice' },
							{ path: 'src/legacy/charge.rs', start_line: 40, end_line: 61, symbol: 'charge_invoice_v1' },
						],
					},
					{
						kind: 'near',
						language: 'Rust',
						tokens: 64,
						lines: 30,
						similarity: 7500,
						locations: [
							{ path: 'src/api/handler.rs', start_line: 100, end_line: 129, symbol: 'handle' },
							{ path: 'src/api/legacy_handler.rs', start_line: 15, end_line: 44 },
						],
					},
				],
			},
		});
		const text = screen.getByTestId('duplication-report').textContent ?? '';
		expect(text).toContain('12');
		expect(text).toContain('1,840');
		expect(text).toContain('96');
		expect(text).toContain('Duplication report truncated');
		expect(text).toContain('exact');
		expect(text).toContain('near');
		expect(text).toContain('100%');
		expect(text).toContain('75%');
		expect(text).toContain('48');
		expect(text).toContain('64');
		expect(text).toContain('src/billing/charge.rs:12–33');
		expect(text).toContain('charge_invoice');
		expect(text).toContain('src/api/legacy_handler.rs:15–44');
		expect(screen.getAllByTestId('duplication-cluster')).toHaveLength(2);
	});

	it('handles an empty cluster list and missing fields defensively', () => {
		render(DuplicationReport, {
			report: { files: 4, loc: 80, clusters: 0, duplicated_lines: 0, truncated: false, items: [] },
		});
		expect(screen.getByTestId('duplication-empty').textContent).toContain('No duplicate code clusters');
		cleanup();
		render(DuplicationReport, { report: {} });
		expect(document.body.textContent).toContain('No duplicate code clusters');
		cleanup();
		render(DuplicationReport, { report: null });
		expect(document.body.textContent).toContain('No duplication report was returned');
	});

	it('job detail dispatches an analysis result: duplication, unsupported family and expandable events', () => {
		render(JobDetailPage, {
			data: {
				job: {
					id: 'job-9',
					kind: 'analyze',
					status: 'succeeded',
					timings: {
						queued_at: '2026-12-17T10:00:00Z',
						started_at: '2026-12-17T10:00:01Z',
						finished_at: '2026-12-17T10:00:03Z',
						duration_ms: 2000,
					},
					result: {
						status: 'succeeded',
						summary: 'analysis completed',
						analysis: [
							{
								ecosystem: 'rust',
								families: [
									{
										family: 'duplication',
										status: 'ran',
										duration_ms: 42,
										duplication: {
											files: 12,
											loc: 1840,
											clusters: 1,
											duplicated_lines: 96,
											truncated: false,
											items: [
												{
													kind: 'exact',
													language: 'Rust',
													tokens: 48,
													lines: 22,
													similarity: 10_000,
													locations: [
														{
															path: 'src/billing/charge.rs',
															start_line: 12,
															end_line: 33,
															symbol: 'charge_invoice',
														},
													],
												},
											],
										},
									},
									{
										family: 'quality',
										status: 'unsupported',
										reason: 'no quality linter for html trees',
										duration_ms: 1,
									},
								],
							},
						],
						checks: [{ name: 'analysis:duplication', status: 'passed', duration_ms: 42 }],
					},
				},
				events: [
					{ seq: 1, kind: 'queued', at: '2026-12-17T10:00:00Z', payload: { input: { kind: 'analyze' } } },
					{ seq: 2, kind: 'finished', at: '2026-12-17T10:00:03Z', payload: { status: 'succeeded' } },
				],
				next: 2,
				eventsError: null,
				capabilities: FULL_CAPS,
			},
			form: null,
		});
		expect(screen.getByTestId('duplication-report')).toBeTruthy();
		const body = document.body.textContent ?? '';
		expect(body).toContain('src/billing/charge.rs:12–33');
		expect(body).toContain('charge_invoice');
		expect(body).toContain('no quality linter for html trees');
		expect(body).toContain('Supported languages: Rust, Python');
		expect(body).toContain('unsupported');
		expect(body).toContain('job kind analyze');
		expect(body).toContain('status succeeded');
		expect(screen.getByTestId('raw-json').textContent).toContain('"duplicated_lines": 96');
		expect(document.querySelectorAll('.event-payload')).toHaveLength(2);
		expect(screen.getByTestId('job-result')).toBeTruthy();
	});

	it('job detail shows timings, result JSON, error callout, events and disabled cancel', () => {
		render(JobDetailPage, {
			data: {
				job: {
					id: 'job-1',
					kind: 'test',
					status: 'succeeded',
					timings: {
						queued_at: '2026-12-17T10:00:00Z',
						started_at: '2026-12-17T10:00:01Z',
						finished_at: '2026-12-17T10:00:03Z',
						duration_ms: 2000,
					},
					result: { passed: 4, failed: 0 },
					error: { code: 'warn_code', message: 'partial result', retryable: false },
				},
				events: [
					{ seq: 1, kind: 'queued', at: '2026-12-17T10:00:00Z', payload: { source: 'upload' } },
					{ seq: 2, kind: 'finished', at: '2026-12-17T10:00:03Z', payload: { ok: true } },
				],
				next: 2,
				eventsError: null,
			},
			form: null,
		});
		expect(document.body.textContent).toContain('job-1');
		expect(document.body.textContent).toContain('succeeded');
		expect(document.body.textContent).toContain('"passed": 4');
		expect(document.body.textContent).toContain('partial result');
		expect(document.body.textContent).toContain('queued');
		expect(document.body.textContent).toContain('finished');
		const cancel = screen.getByRole('button', { name: 'Cancel job' }) as HTMLButtonElement;
		expect(cancel.disabled).toBe(true);
	});
});

describe('duplication report contract /5 sections', () => {
	const v5Report = {
		engine: { name: 'coding-duplication', version: '5.0.0', contract: 'coding.duplication/5' },
		files: 10,
		loc: 1000,
		clusters: 4,
		clusters_retained: 4,
		clusters_omitted: 0,
		items_returned: 2,
		items_omitted: 2,
		duplicated_lines: 200,
		ratio_bp: 2000,
		exact_normalized_duplicated_lines: 80,
		exact_normalized_ratio_bp: 800,
		files_with_duplicates: 3,
		by_kind: [
			{
				kind: 'exact',
				clusters: 1,
				locations: 2,
				files: 2,
				duplicated_lines: 50,
				removable_lines: 25,
				ratio_bp: 500,
			},
			{
				kind: 'normalized',
				clusters: 1,
				locations: 2,
				files: 2,
				duplicated_lines: 30,
				removable_lines: 15,
				ratio_bp: 300,
			},
			{
				kind: 'near',
				clusters: 2,
				locations: 4,
				files: 3,
				duplicated_lines: 120,
				removable_lines: 80,
				ratio_bp: 1200,
			},
		],
		by_kind_detail: [
			{
				kind: 'exact',
				granularity: 'symbol',
				role: 'production',
				clusters: 1,
				locations: 2,
				files: 2,
				duplicated_lines: 50,
				removable_lines: 25,
				ratio_bp: 500,
			},
		],
		gate: {
			metric: 'duplicated-lines-union/v1',
			basis: 'union over requested kinds',
			kinds: ['exact', 'normalized', 'near'],
			threshold_bp: 1000,
			threshold_origin: 'repo_config',
			value_bp: 2000,
			passed: false,
			exact_normalized_value_bp: 800,
			exact_normalized_passed: true,
			comparable_to_jscpd: false,
			enforced: false,
			verdict: 'indeterminate',
			indeterminate_reason: 'clustering_truncated',
			metrics: [
				{
					id: 'exact-normalized-duplicated-lines/v1',
					kinds: ['exact', 'normalized'],
					value_bp: 800,
					passed: true,
					verdict: 'pass',
					advisory: false,
				},
				{
					id: 'near-duplicated-lines/v1',
					kinds: ['near'],
					value_bp: 1200,
					passed: false,
					verdict: 'fail',
					advisory: true,
				},
			],
		},
		coverage: {
			files_walked: 20,
			files_eligible: 15,
			files_outside_scope: 5,
			files_analyzed: 12,
			files_skipped: {
				excluded_scope: 1,
				excluded_config: 2,
				excluded_default: 0,
				unsupported_language: 1,
				too_large: 0,
				unreadable: 0,
				cap: 0,
			},
			unsupported_extensions: [{ extension: '.html', files: 166 }],
			complete: false,
		},
		sampling: { exhaustive: false, seeds_total: 100, seeds_attempted: 70, seeds_unattempted: 30 },
		truncation_reasons: ['near_candidate_cap', 'shingle_cap'],
		truncation_details: [
			{ reason: 'near_candidate_cap', cap: 5000, retained: 4096, omitted: 904, seeds: 904 },
			{ reason: 'shingle_cap', cap: 10000, retained: 6000, shingles_dropped: 4000 },
		],
		truncated: true,
		complete: false,
		options: { near_metric: 'ordered-shingle/v2', min_similarity_bp_lowered: true },
		artifact: {
			format: 'coding.duplication/5',
			complete: true,
			clusters: 4,
			locations: 8,
			sha256: 'abcdef0123456789abcdef0123456789',
		},
		items: [
			{
				cluster_id: 'c1',
				kind: 'exact',
				language: 'Rust',
				tokens: 48,
				lines: 22,
				similarity: 10_000,
				similarity_metric: 'content_identity',
				granularity: 'symbol',
				locations_total: 3,
				locations_omitted: 1,
				min_pairwise_similarity_bp: 9500,
				same_file: false,
				overlap_lines: 0,
				actionable: true,
				locations: [
					{ path: 'src/a.rs', start_line: 1, end_line: 22, role: 'production' },
					{ path: 'src/b.rs', start_line: 2, end_line: 23, role: 'production' },
				],
			},
			{
				cluster_id: 'c2',
				kind: 'near',
				language: 'Rust',
				tokens: 30,
				lines: 16,
				similarity: 7000,
				similarity_metric: 'ordered_shingle_jaccard',
				granularity: 'block',
				min_pairwise_similarity_bp: 7000,
				same_file: true,
				overlap_lines: 12,
				actionable: false,
				locations: [{ path: 'src/c.rs', start_line: 5, end_line: 20, role: 'test' }],
			},
		],
	};

	it('renders by-kind, exact+normalized ratio, near-inclusive bound, gate, coverage, truncation and flags', () => {
		render(DuplicationReport, { report: v5Report });
		const root = screen.getByTestId('duplication-report');

		// KPI labels: no single "Duplicated lines" KPI; exact+normalized and upper bound are distinct.
		const kpiLabels = [...root.querySelectorAll('.kpi .label')].map((el) => el.textContent?.trim());
		expect(kpiLabels).toContain('Exact + normalized ratio');
		expect(kpiLabels).toContain('All-kinds line union (near-inclusive upper bound)');
		expect(kpiLabels).not.toContain('Duplicated lines');
		const kpis = root.textContent ?? '';
		expect(kpis).toContain('8%');
		expect(kpis).toContain('80 lines');
		expect(kpis).toContain('jscpd-adjacent');
		expect(kpis).toContain('near-inclusive upper bound, not a single KPI');

		// By-kind table and non-additivity note.
		const byKind = screen.getByTestId('duplication-by-kind');
		expect(byKind.textContent).toContain('exact');
		expect(byKind.textContent).toContain('normalized');
		expect(byKind.textContent).toContain('near');
		const rows = [...byKind.querySelectorAll('tbody tr')].map((row) => row.textContent ?? '');
		expect(rows).toHaveLength(3);
		expect(rows[0]).toContain('5%');
		expect(rows[0]).toContain('25');
		expect(rows[2]).toContain('120');
		expect(screen.getByTestId('duplication-by-kind-note').textContent).toContain('NOT additive across kinds');

		// Gate.
		const gateText = screen.getByTestId('duplication-gate').textContent ?? '';
		expect(gateText).toContain('indeterminate');
		expect(gateText).toContain('repo config');
		expect(gateText).toContain('exact, normalized, near');
		expect(gateText).toContain("no — not jscpd's metric");
		expect(gateText).toContain('no — reported only, does not fail the job');
		expect(gateText).toContain('Clustering or coverage was truncated, so the cluster set is incomplete.');
		const metricRows = [...screen.getByTestId('duplication-gate-metrics').querySelectorAll('tbody tr')].map(
			(row) => row.textContent ?? '',
		);
		expect(metricRows).toHaveLength(2);
		expect(metricRows[0]).toContain('exact-normalized-duplicated-lines/v1');
		expect(metricRows[0]).toContain('primary');
		expect(metricRows[1]).toContain('near-duplicated-lines/v1');
		expect(metricRows[1]).toContain('advisory');
		expect(metricRows[1]).toContain('fail');

		// Coverage partition.
		const coverage = screen.getByTestId('duplication-coverage');
		const coverageText = coverage.textContent ?? '';
		expect(coverageText).toContain('file coverage incomplete');
		expect(coverageText).toContain('20');
		expect(coverageText).toContain('15');
		expect(coverageText).toContain('12');
		expect(screen.getByTestId('duplication-coverage-skipped').textContent).toContain('excluded_scope');
		expect(screen.getByTestId('duplication-coverage-skipped').textContent).toContain('excluded_config');
		expect(screen.getByTestId('duplication-unsupported-extensions').textContent).toContain('.html');
		expect(screen.getByTestId('duplication-unsupported-extensions').textContent).toContain('166');

		// Truncation, typed detail and sampling.
		const truncation = screen.getByTestId('duplication-truncation');
		expect(truncation.textContent).toContain('near_candidate_cap');
		expect(truncation.textContent).toContain('shingle_cap');
		const detailRows = [
			...screen.getByTestId('duplication-truncation-details').querySelectorAll('tbody tr'),
		].map((row) => row.textContent ?? '');
		expect(detailRows).toHaveLength(2);
		expect(detailRows[0]).toContain('5,000');
		expect(detailRows[0]).toContain('4,096');
		expect(detailRows[0]).toContain('904');
		expect(detailRows[1]).toContain('shingles dropped');
		expect(detailRows[1]).toContain('4,000');
		const sampling = screen.getByTestId('duplication-sampling').textContent ?? '';
		expect(sampling).toContain('sampling not exhaustive');
		expect(sampling).toContain('70');
		expect(sampling).toContain('100');
		expect(sampling).toContain('30');
		expect(truncation.textContent).toContain('ordered-shingle/v2');
		expect(truncation.textContent).toContain('lowered the near-similarity threshold');
		expect(screen.getByTestId('duplication-artifact').textContent).toContain('coding.duplication/5');

		// Self-overlap summary, by_kind_detail and per-cluster flags.
		const overlap = screen.getByTestId('duplication-self-overlap');
		expect(overlap.textContent).toContain('same-file clusters');
		expect(overlap.textContent).toContain('clusters with overlapping lines');
		expect(overlap.textContent).toContain('actionable clusters');
		const detail = screen.getByTestId('duplication-by-kind-detail');
		expect(detail.textContent).toContain('production');
		expect(detail.textContent).toContain('symbol');
		const clusters = screen.getAllByTestId('duplication-cluster').map((el) => el.textContent ?? '');
		expect(clusters).toHaveLength(2);
		expect(clusters[0]).toContain('actionable');
		expect(clusters[0]).toContain('cross-file');
		expect(clusters[0]).toContain('content_identity');
		expect(clusters[0]).toContain('min pairwise');
		expect(clusters[0]).toContain('95%');
		expect(clusters[0]).toContain('production');
		expect(clusters[0]).toMatch(/1 more location\s+not shown/);
		expect(clusters[1]).toContain('same file');
		expect(clusters[1]).toContain('12 overlap lines');
		expect(clusters[1]).toContain('non-actionable');
		expect(clusters[1]).toContain('test');
	});

	it('renders legacy /4 gate and coverage fallbacks with explicit legacy markers', () => {
		render(DuplicationReport, {
			report: {
				files: 8,
				loc: 400,
				clusters: 1,
				duplicated_lines: 40,
				truncated: false,
				gate: {
					metric: 'duplicated-lines-union/v1',
					kinds: ['exact', 'normalized', 'near'],
					threshold_bp: 100,
					threshold_origin: 'request',
					value_bp: 500,
					passed: false,
					exact_normalized_value_bp: 100,
					exact_normalized_passed: true,
					comparable_to_jscpd: false,
					enforced: false,
				},
				coverage: {
					files_walked: 10,
					files_in_scope: 8,
					files_analyzed: 6,
					files_skipped: { outside_scope: 2, excluded_path: 2 },
					complete: true,
				},
				items: [],
			},
		});
		const gateText = screen.getByTestId('duplication-gate').textContent ?? '';
		expect(gateText).toContain('legacy gate');
		expect(gateText).toContain('all-kinds union metric');
		expect(gateText).toContain('duplicated-lines-union/v1');
		expect(gateText).toContain('exact-normalized-duplicated-lines/v1');
		const coverageText = screen.getByTestId('duplication-coverage').textContent ?? '';
		expect(coverageText).toContain('legacy coverage keys');
		expect(coverageText).toContain('files_in_scope');
		expect(screen.getByTestId('duplication-coverage-skipped').textContent).toContain('excluded (path)');
		expect(screen.queryByTestId('duplication-gate-absent')).toBeNull();
	});

	it('shows an explicit absent-gate message', () => {
		render(DuplicationReport, { report: { files: 1, loc: 10, clusters: 0, duplicated_lines: 0, items: [] } });
		expect(screen.getByTestId('duplication-gate-absent').textContent).toContain(
			'No threshold gate was configured',
		);
	});
});

describe('duplication report contract /6 sections', () => {
	const completeDiscovery = {
		complete: true,
		budget_exhausted: false,
		cursor: null,
		enumeration: {
			complete: true,
			units_total: 12_000,
			units_eligible: 11_500,
			units_represented: 11_400,
			units_unrepresentable: 100,
		},
		representation: {
			complete: true,
			units_with_complete_shingles: 11_400,
			shingles_total: 900_000,
		},
		candidates: { complete: true, candidate_pairs: 6_000 },
		verification: { complete: true, pairs_verified: 6_000, pairs_remaining: 0 },
		clustering: { complete: true, clusters_derived: 12 },
	};

	it('renders exhaustive mode, all discovery stages and delivery truncation separately from discovery', () => {
		render(DuplicationReport, {
			report: {
				engine: { name: 'coding-duplication', version: '6.0.0', contract: 'coding.duplication/6' },
				mode: 'exhaustive',
				files: 20,
				loc: 2000,
				clusters: 12,
				duplicated_lines: 200,
				ratio_bp: 1000,
				discovery: completeDiscovery,
				delivery: {
					clusters_retained: 12,
					clusters_omitted: 5,
					items_returned: 2,
					items_omitted: 10,
					complete: false,
				},
				sampling: {
					exhaustive: true,
					seeds_total: 11_500,
					seeds_attempted: 11_500,
					seeds_unattempted: 0,
				},
				truncation_reasons: ['delivery_item_cap'],
				truncation_details: [
					{ reason: 'delivery_item_cap', scope: 'delivery', cap: 2, retained: 2, omitted: 10 },
				],
				gate: {
					metric: 'duplicated-lines-union/v1',
					kinds: ['exact', 'normalized'],
					threshold_bp: 1000,
					threshold_origin: 'repo_config',
					value_bp: 800,
					verdict: 'pass',
					indeterminate_reason: null,
					comparable_to_jscpd: false,
					enforced: false,
					metrics: [
						{
							id: 'exact-normalized-duplicated-lines/v1',
							kinds: ['exact', 'normalized'],
							value_bp: 800,
							passed: true,
							verdict: 'pass',
							advisory: false,
						},
					],
				},
				coverage: {
					files_walked: 20,
					files_eligible: 20,
					files_outside_scope: 0,
					files_analyzed: 20,
					complete: true,
				},
				artifact: {
					format: 'coding.duplication/6',
					complete: true,
					clusters: 12,
					locations: 30,
					sha256: 'abcdef0123456789abcdef0123456789',
				},
				items: [
					{
						cluster_id: 'c1',
						kind: 'exact',
						language: 'Rust',
						tokens: 48,
						lines: 22,
						similarity: 10_000,
						similarity_metric: 'content_identity',
						locations: [{ path: 'src/a.rs', start_line: 1, end_line: 22, role: 'production' }],
					},
				],
			},
		});

		const root = screen.getByTestId('duplication-report');
		expect(screen.getByTestId('duplication-engine').textContent).toContain('coding.duplication/6');
		expect(screen.getByTestId('duplication-mode').textContent).toContain('exhaustive');

		// Complete discovery: every stage is reported with its counters.
		expect(screen.getByTestId('duplication-discovery-status').textContent).toContain('discovery complete');
		expect(screen.queryByTestId('duplication-discovery-budget')).toBeNull();
		expect(screen.queryByTestId('duplication-discovery-cursor')).toBeNull();
		const stages = screen.getByTestId('duplication-discovery-stages').textContent ?? '';
		for (const stage of ['Enumeration', 'Representation', 'Candidates', 'Verification', 'Clustering']) {
			expect(stages).toContain(stage);
		}
		const enumeration = screen.getByTestId('duplication-discovery-enumeration').textContent ?? '';
		expect(enumeration).toContain('complete');
		expect(enumeration).toContain('12,000');
		expect(enumeration).toContain('11,500');
		expect(enumeration).toContain('11,400');
		expect(enumeration).toContain('unrepresentable');
		expect(enumeration).toContain('100');
		const representation = screen.getByTestId('duplication-discovery-representation').textContent ?? '';
		expect(representation).toContain('units with complete shingles');
		expect(representation).toContain('900,000');
		expect(screen.getByTestId('duplication-discovery-candidates').textContent).toContain('6,000');
		const verification = screen.getByTestId('duplication-discovery-verification').textContent ?? '';
		expect(verification).toContain('pairs remaining');
		expect(verification).toContain('0');
		expect(screen.getByTestId('duplication-discovery-clustering').textContent).toContain('12');
		expect(root.textContent).not.toContain('Duplication discovery incomplete');
		expect(root.textContent).not.toContain('Gate verdict is indeterminate');

		// Delivery retention is shown separately and does not claim discovery is incomplete.
		const delivery = screen.getByTestId('duplication-delivery');
		expect(delivery.textContent).toContain('delivery truncated');
		expect(delivery.textContent).toContain('Clusters retained');
		expect(delivery.textContent).toContain('Clusters omitted');
		expect(delivery.textContent).toContain('Delivery truncated (discovery separate)');
		expect(delivery.textContent).toMatch(/Discovery completeness is\s+unaffected/);
		expect(root.textContent).toContain('Delivery truncated (discovery complete)');
		expect(root.textContent).not.toContain('Duplication report truncated');

		// Truncation details are split: only the delivery table is present here.
		expect(screen.queryByTestId('duplication-truncation-details')).toBeNull();
		expect(screen.queryByTestId('duplication-truncation-discovery')).toBeNull();
		const deliveryTruncation = screen.getByTestId('duplication-truncation-delivery');
		expect(deliveryTruncation.textContent).toContain('Delivery truncation');
		expect(deliveryTruncation.textContent).toContain('delivery_item_cap');
		expect(screen.getByTestId('duplication-truncation-delivery-details').textContent).toContain('10');

		expect(screen.getByTestId('duplication-sampling').textContent).toContain('sampling exhaustive');
		expect(screen.getByTestId('duplication-gate').textContent).toContain('pass');
		expect(screen.getByTestId('duplication-artifact').textContent).toContain('coding.duplication/6');
	});

	it('renders a budget-exhausted partial with cursor, incomplete stages and discovery truncation', () => {
		render(DuplicationReport, {
			report: {
				engine: { name: 'coding-duplication', version: '6.0.0', contract: 'coding.duplication/6' },
				mode: 'exhaustive',
				files: 10,
				loc: 1000,
				clusters: 4,
				duplicated_lines: 100,
				ratio_bp: 1000,
				discovery: {
					complete: false,
					budget_exhausted: true,
					cursor: 'eyJwYWlyIjoyNTAwfQ==',
					enumeration: {
						complete: true,
						units_total: 9_000,
						units_eligible: 8_900,
						units_represented: 8_800,
						units_unrepresentable: 100,
					},
					representation: {
						complete: true,
						units_with_complete_shingles: 8_800,
						shingles_total: 700_000,
					},
					candidates: { complete: true, candidate_pairs: 2_500 },
					verification: { complete: false, pairs_verified: 1_000, pairs_remaining: 1_500 },
					clustering: { complete: false, clusters_derived: 4 },
				},
				delivery: {
					clusters_retained: 4,
					clusters_omitted: 0,
					items_returned: 1,
					items_omitted: 0,
					complete: true,
				},
				sampling: {
					exhaustive: false,
					seeds_total: 8_900,
					seeds_attempted: 8_800,
					seeds_unattempted: 100,
				},
				truncation_reasons: ['budget_exhausted'],
				truncation_details: [
					{ reason: 'budget_exhausted', scope: 'discovery', cap: 1_000, retained: 1_000, omitted: 1_500 },
				],
				gate: {
					metric: 'duplicated-lines-union/v1',
					kinds: ['exact', 'normalized'],
					threshold_bp: 1000,
					threshold_origin: 'repo_config',
					value_bp: 900,
					verdict: 'indeterminate',
					indeterminate_reason: 'budget_exhausted',
					comparable_to_jscpd: false,
					enforced: false,
					metrics: [
						{
							id: 'exact-normalized-duplicated-lines/v1',
							kinds: ['exact', 'normalized'],
							value_bp: 900,
							passed: true,
							verdict: 'pass',
							advisory: false,
						},
					],
				},
				items: [],
			},
		});

		const root = screen.getByTestId('duplication-report');
		expect(screen.getByTestId('duplication-mode').textContent).toContain('exhaustive');
		expect(screen.getByTestId('duplication-discovery-status').textContent).toContain('discovery incomplete');
		expect(screen.getByTestId('duplication-discovery-budget').textContent).toContain('budget exhausted');
		expect(screen.getByTestId('duplication-discovery-cursor').textContent).toContain('eyJwYWlyIjoyNTAwfQ==');
		expect(root.textContent).toContain('Duplication discovery incomplete');
		expect(root.textContent).toContain('Discovery stopped at a budget');
		expect(root.textContent).toContain('re-submit');
		expect(root.textContent).not.toContain('Delivery truncated (discovery complete)');

		// Stage completeness is granular: enumeration/representation/candidates complete, last two not.
		expect(screen.getByTestId('duplication-discovery-enumeration').textContent).toContain('complete');
		expect(screen.getByTestId('duplication-discovery-representation').textContent).toContain('complete');
		expect(screen.getByTestId('duplication-discovery-candidates').textContent).toContain('complete');
		const verification = screen.getByTestId('duplication-discovery-verification').textContent ?? '';
		expect(verification).toContain('incomplete');
		expect(verification).toContain('1,000');
		expect(verification).toContain('1,500');
		const clustering = screen.getByTestId('duplication-discovery-clustering').textContent ?? '';
		expect(clustering).toContain('incomplete');
		expect(clustering).toContain('4');

		// Gate is indeterminate because discovery is incomplete.
		const gate = screen.getByTestId('duplication-gate').textContent ?? '';
		expect(gate).toContain('indeterminate');
		expect(gate).toContain('explicit budget stopped discovery');
		expect(gate).toContain('cannot support a gate verdict');

		// Discovery truncation is separated from delivery; delivery itself is complete.
		expect(screen.queryByTestId('duplication-truncation-details')).toBeNull();
		expect(screen.queryByTestId('duplication-truncation-delivery')).toBeNull();
		const discoveryTruncation = screen.getByTestId('duplication-truncation-discovery');
		expect(discoveryTruncation.textContent).toContain('Discovery truncation');
		expect(discoveryTruncation.textContent).toContain('budget_exhausted');
		expect(screen.getByTestId('duplication-truncation-discovery-details').textContent).toContain('1,500');
		const delivery = screen.getByTestId('duplication-delivery');
		expect(delivery.textContent).toContain('delivery complete');
		expect(delivery.textContent).not.toContain('Output retention omitted');

		expect(screen.getByTestId('duplication-sampling').textContent).toContain('sampling not exhaustive');
	});

	it('renders bounded /6 mode and unknown missing stages defensively', () => {
		render(DuplicationReport, {
			report: {
				engine: { name: 'coding-duplication', version: '6.0.0', contract: 'coding.duplication/6' },
				mode: 'bounded',
				discovery: { complete: true },
				delivery: { complete: true },
				files: 2,
				loc: 20,
				clusters: 0,
				duplicated_lines: 0,
				items: [],
			},
		});
		expect(screen.getByTestId('duplication-mode').textContent).toContain('bounded');
		expect(screen.getByTestId('duplication-discovery-status').textContent).toContain('discovery complete');
		const stages = screen.getByTestId('duplication-discovery-stages').textContent ?? '';
		expect(stages).toContain('unknown');
		expect(stages).toContain('—');
		expect(screen.getByTestId('duplication-delivery-status').textContent).toContain('delivery complete');
	});
});
