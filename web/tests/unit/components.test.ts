import { cleanup, render, screen } from '@testing-library/svelte';
import { createRawSnippet, tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import Layout from '../../src/routes/+layout.svelte';
import LoginPage from '../../src/routes/login/+page.svelte';
import AccessPage from '../../src/routes/access/+page.svelte';
import OverviewPage from '../../src/routes/+page.svelte';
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

function jobsData(capabilities: Capabilities | null = FULL_CAPS, overrides = {}) {
	return {
		capabilities,
		capabilitiesMessage: null,
		jobs: [],
		next: null,
		after: null,
		trail: [],
		filters: { kind: '', status: '' },
		listError: null,
		...overrides,
	};
}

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

describe('overview, jobs and job detail pages', () => {
	it('overview shows health, capabilities counts and latest jobs', () => {
		render(OverviewPage, {
			data: {
				health: { ok: true, status: 'ok', message: null },
				capabilities: {
					service: 'coding',
					profiles: [{ name: 'rust' }],
					job_kinds: [{ name: 'lint', execution: 'pod' }],
				},
				capabilitiesMessage: null,
				jobs: [
					{
						id: 'job-0123456789',
						kind: 'lint',
						status: 'queued',
						timings: { queued_at: '2026-12-17T10:00:00Z' },
					},
				],
				jobsMessage: null,
			},
		});
		expect(document.body.textContent).toContain('ok');
		expect(document.body.textContent).toContain('lint');
		expect(document.querySelector('a[href="/jobs/job-0123456789"]')).toBeTruthy();
	});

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

	it('jobs page keeps a user-selected job kind across option-list mutations', async () => {
		const { container } = render(JobsPage, {
			data: jobsData({
				job_kinds: [{ name: 'lint' }, { name: 'test' }, { name: 'build' }, { name: 'scan' }],
				profiles: [{ name: 'rust' }, { name: 'javascript' }],
				presets: [],
				analyze_families: [],
			}),
			form: null,
		});
		(screen.getByRole('button', { name: 'Other job kind' }) as HTMLButtonElement).click();
		await tick();
		const kind = container.querySelector('#job-kind') as HTMLSelectElement;
		expect(kind).toBeTruthy();
		kind.value = 'lint';
		kind.dispatchEvent(new Event('change', { bubbles: true }));
		await tick();
		const profile = container.querySelector('#job-profile') as HTMLSelectElement;
		expect(profile).toBeTruthy();
		profile.value = 'rust';
		profile.dispatchEvent(new Event('change', { bubbles: true }));
		await tick();
		// A late option mutation makes Svelte 5's select mutation observer resync the
		// selection; with bind:value the chosen option must survive.
		kind.querySelector('option[value="lint"]')?.setAttribute('value', 'lint');
		profile.querySelector('option[value="rust"]')?.setAttribute('value', 'rust');
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(kind.value).toBe('lint');
		expect(profile.value).toBe('rust');
	});

	it('jobs page shows explicit marker-labelled profile choices and sends the selected profile', async () => {
		const capsWithPython: Capabilities = {
			...FULL_CAPS,
			profiles: [
				{ name: 'rust', markers: ['Cargo.toml'] },
				{ name: 'python', markers: ['pyproject.toml'] },
			],
			presets: (FULL_CAPS.presets ?? []).map((preset) =>
				preset.kind === 'test' ? { ...preset, profiles: ['rust', 'python'] } : preset,
			),
		};
		const { container } = render(JobsPage, { data: jobsData(capsWithPython), form: null });
		const runTests = screen.getByRole('radio', { name: /Run tests/ }) as HTMLInputElement;
		runTests.click();
		await tick();
		const select = container.querySelector('#job-profile') as HTMLSelectElement;
		expect(select).toBeTruthy();
		const labels = [...select.options].map((option) => option.textContent ?? '');
		expect(labels).toContain('rust — Cargo.toml');
		expect(labels).toContain('python — pyproject.toml');
		expect(labels.join(' ')).not.toMatch(/detect/i);
		expect(select.value).toBe('rust');
		const summary = screen.getByTestId('scan-summary').textContent ?? '';
		expect(summary).toContain('Toolchain profile: rust — Cargo.toml');
		expect(summary).not.toMatch(/detect from source|detected default/i);
		expect(document.body.textContent).toMatch(/Must match the repository/);

		select.value = 'python';
		select.dispatchEvent(new Event('change', { bubbles: true }));
		await tick();
		const preview = screen.getByTestId('request-preview').textContent ?? '';
		expect(preview).toMatch(/"kind":\s*"test"/);
		expect(preview).toMatch(/"profile":\s*"python"/);
		expect(screen.getByTestId('scan-summary').textContent).toContain(
			'Toolchain profile: python — pyproject.toml',
		);
	});

	it('jobs page defaults to Find duplicate code and shows what will be scanned with fixed thresholds', () => {
		render(JobsPage, { data: jobsData(), form: null });
		const duplicate = screen.getByRole('radio', { name: /Find duplicate code/ }) as HTMLInputElement;
		expect(duplicate.checked).toBe(true);
		const summary = screen.getByTestId('scan-summary').textContent ?? '';
		expect(summary).toContain('Find duplicate code');
		expect(summary).toContain('duplication');
		expect(summary).toContain('Languages:');
		expect(summary).toContain('Rust');
		expect(summary).toContain('JavaScript');
		expect(summary).toContain('Fixed exclusions:');
		expect(summary).toContain('*.min.* bundles');
		expect(summary).toContain('.generated.* files');
		expect(summary).toContain('min_unit_tokens');
		expect(summary).toContain('tokens');
		expect(summary).toContain('near_similarity_bp');
		expect(summary).toContain('basis_points');
		expect(summary).toContain('max_files');
		expect(summary).toContain('32 MiB compressed');
		expect(summary).toContain('48 KiB');
		// Thresholds and caps are read-only facts, never editable controls.
		const fixedLists = document.querySelectorAll('.fixed-list');
		expect(fixedLists.length).toBeGreaterThan(0);
		expect(document.querySelector('.fixed-list input, .fixed-list select')).toBeNull();

		const preview = screen.getByTestId('request-preview').textContent ?? '';
		expect(preview).toMatch(/"kind":\s*"analyze"/);
		expect(preview).toContain('"duplication"');
		expect(preview).toMatch(/"timeout_seconds":\s*900/);
		expect(preview).toContain('"idempotency_key"');
		const key = screen.getByTestId('idempotency-key').textContent ?? '';
		expect(key.length).toBeGreaterThan(10);
		expect(preview).toContain(key);

		const submit = screen.getByRole('button', { name: 'Submit job' }) as HTMLButtonElement;
		expect(submit.disabled).toBe(true);
		expect(submit.getAttribute('aria-describedby')).toBe('submit-reasons');
		expect(screen.getByText('Upload a source archive (.tar.gz) before submitting.')).toBeTruthy();
		expect(screen.getByRole('radio', { name: 'Git repository' })).toBeTruthy();
	});

	it('jobs page disables unsupported presets with a visible reason and hides disabled git', () => {
		render(JobsPage, {
			data: jobsData({
				...FULL_CAPS,
				analyze_families: [{ name: 'quality', description: 'Linters', supported_ecosystems: ['rust'] }],
				sources: {
					...FULL_CAPS.sources,
					git: { enabled: false, host: 'github.com', allowlist_only: true },
				},
			}),
			form: null,
		});
		const duplicate = screen.getByRole('radio', { name: /Find duplicate code/ }) as HTMLInputElement;
		expect(duplicate.disabled).toBe(true);
		expect(document.body.textContent).toMatch(/Analyze family "duplication" is not offered/);
		expect(screen.queryByRole('radio', { name: 'Git repository' })).toBeNull();
		expect(document.body.textContent).toContain('Git sources are not enabled on this server');
	});

	it('jobs page explains missing capabilities and blocks submission', () => {
		render(JobsPage, {
			data: {
				capabilities: null,
				capabilitiesMessage: 'Coding service unavailable',
				jobs: [],
				next: null,
				after: null,
				trail: [],
				filters: { kind: '', status: '' },
				listError: null,
			},
			form: null,
		});
		expect(document.body.textContent).toContain('Capabilities unavailable');
		expect(document.body.textContent).toContain('Coding service unavailable');
		const submit = screen.getByRole('button', { name: 'Submit job' }) as HTMLButtonElement;
		expect(submit.disabled).toBe(true);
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
