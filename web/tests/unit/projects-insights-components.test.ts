import { cleanup, render } from '@testing-library/svelte';
import { afterEach, describe, expect, it } from 'vitest';
import AnalysesSection from '../../src/lib/insights/analyses-section.svelte';
import AnnotationsSection from '../../src/lib/insights/annotations-section.svelte';
import ContractsPanel from '../../src/lib/insights/contracts-panel.svelte';
import ContractsSection from '../../src/lib/insights/contracts-section.svelte';
import SecuritySection from '../../src/lib/insights/security-section.svelte';
import TestingSection from '../../src/lib/insights/testing-section.svelte';
import ValidationSection from '../../src/lib/insights/validation-section.svelte';
import { normalizeContractReport, type ContractReport } from '../../src/lib/insights/contracts';
import type { RepoInsights } from '../../src/lib/insights/model';

afterEach(cleanup);

const actionsHref = '/projects/p-1/actions';

function text(): string {
	return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

function makeRow(): RepoInsights {
	return {
		repo: 'api',
		workspace_id: 'ws-1',
		analyses: {
			apiSurface: { data: null, error: null },
			entrypoints: { data: null, error: null },
			rules: { data: null, error: null },
			dataModels: { data: null, error: null },
			serviceGraph: { data: null, error: null },
			callGraph: { data: null, error: null },
		},
		validation: {
			consistency: { data: null, error: null },
			references: { data: null, error: null },
			stats: { data: null, error: null },
		},
		security: {
			report: { data: null, error: null },
			dependencies: { data: null, error: null },
		},
		contracts: { data: null, error: null },
		testing: {
			discover: { data: null, error: null },
			metrics: { data: null, error: null },
			runs: { data: null, error: null },
			flaky: { data: null, error: null },
			quality: { data: null, error: null },
		},
		annotations: { data: null, error: null },
	};
}

const reportJson = {
	schema: 'coding.contracts/1',
	mode: 'check',
	status: 'failed',
	complete: false,
	summary: {
		files_scanned: 4,
		files_skipped: 1,
		client_files: 1,
		client_calls: 2,
		route_files: 1,
		service_routes: 1,
		schema_models: 1,
		opaque_calls: 0,
		violations: 1,
		warnings: 1,
		parse_errors: 1,
		truncated: false,
	},
	violations: [
		{
			severity: 'FAIL',
			kind: 'route_path',
			root_cause: 'missing_route',
			message: 'GET /api/old is called but not declared',
			method: 'GET',
			normalized_path: '/api/old',
			client: { file: 'web/src/api.ts', line: 12, symbol: 'fetchOld' },
			server: { file: 'src/routes.py', line: 44, route: 'GET /api/new', model: 'Item' },
			closest_route: 'GET /api/new',
			suggestion: 'use /api/new',
			evidence: 'client call line 12',
		},
	],
	warnings: [
		{
			severity: 'WARN',
			kind: 'opaque_path',
			message: 'dynamic path prefix',
			client: { file: 'web/src/dyn.ts', line: 3 },
			suggestion: 'document the prefix',
		},
	],
	parse_errors: [{ file: 'src/client.ts', line: 7, kind: 'typescript', message: 'unexpected token' }],
	notes: ['scan completed'],
};

const reportFixture = (): ContractReport => {
	const report = normalizeContractReport(reportJson);
	if (!report) throw new Error('fixture must normalize');
	return report;
};

describe('ContractsPanel', () => {
	it('renders violations, warnings, parse errors and both client and server locations', () => {
		render(ContractsPanel, { report: reportFixture() });
		const body = text();
		expect(document.body.querySelector('[data-testid="contract-report-status"]')?.textContent).toContain(
			'coding.contracts/1',
		);
		expect(document.body.querySelector('[data-testid="contract-report-status"]')?.textContent).toContain(
			'mode check',
		);
		expect(document.body.querySelector('[data-testid="contract-report-status"]')?.textContent).toContain(
			'failed',
		);
		expect(body).toContain('Contract check failed');
		expect(body).toContain('GET /api/old is called but not declared');
		expect(body).toContain('route_path');
		expect(body).toContain('GET /api/old');
		expect(body).toContain('web/src/api.ts:12 · symbol fetchOld');
		expect(body).toContain('src/routes.py:44 · route GET /api/new · model Item');
		expect(body).toContain('closest route: GET /api/new');
		expect(body).toContain('suggestion: use /api/new');
		expect(body).toContain('dynamic path prefix');
		expect(body).toContain('document the prefix');
		expect(body).toContain('src/client.ts:7');
		expect(body).toContain('typescript');
		expect(body).toContain('unexpected token');
		expect(body).toContain('scan completed');
	});

	it('shows an incomplete report as not a pass', () => {
		const report = normalizeContractReport({
			...reportJson,
			status: 'incomplete',
			complete: false,
			violations: [],
			warnings: [],
			parse_errors: [],
		});
		expect(report).not.toBeNull();
		render(ContractsPanel, { report: report! });
		const body = text();
		expect(body).toContain('Contract scan incomplete — not a pass');
		expect(body).toContain('incomplete');
		expect(body).toContain('No FAIL findings reported.');
		expect(body).toContain('No parse errors reported.');
	});

	it('refuses to show a report as passed when parse errors are present', () => {
		const report = normalizeContractReport({
			...reportJson,
			status: 'passed',
			complete: true,
			violations: [],
			warnings: [],
			parse_errors: [{ file: 'src/a.ts', line: 1, kind: 'typescript', message: 'bad' }],
		});
		expect(report).not.toBeNull();
		render(ContractsPanel, { report: report! });
		const status = document.body.querySelector('[data-testid="contract-report-status"]')?.textContent;
		expect(status).toContain('failed');
		expect(text()).toContain('Contract check failed');
		expect(text()).toContain('src/a.ts:1');
	});
});

describe('AnalysesSection', () => {
	it('shows an empty state when the project has no repositories', () => {
		render(AnalysesSection, { rows: [], actionsHref });
		expect(text()).toContain('No repositories are attached to this project yet');
	});

	it('renders rule outcomes and route inventory and never hides not-computed rules', () => {
		const row = makeRow();
		row.analyses.rules = {
			data: {
				passed: 1,
				failed: 1,
				not_computed: 1,
				offending_total: 2,
				truncated: false,
				rules: [
					{
						index: 0,
						name: 'no_cycles',
						kind: 'no_cycles',
						status: 'fail',
						unit: 'module',
						offending_total: 2,
						cycles: [['a', 'b']],
					},
					{
						index: 1,
						name: 'layers',
						kind: 'layers',
						status: 'not_computed',
						reason: 'invalid_glob',
					},
				],
			},
			error: null,
		};
		row.analyses.apiSurface = {
			data: {
				routes_total: 1,
				truncated: false,
				routes: [
					{
						method: 'GET',
						route: '/api/items',
						framework: 'axum',
						handler: 'list_items',
						file: 'src/routes.rs',
						line: 3,
					},
				],
			},
			error: null,
		};
		render(AnalysesSection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('Architecture rules');
		expect(body).toContain('Some rules were not computed');
		expect(body).toContain('not-computed rules are not passes');
		expect(body).toContain('no_cycles');
		expect(body).toContain('cycles: a → b');
		expect(body).toContain('invalid_glob');
		expect(body).toContain('/api/items');
		expect(body).toContain('src/routes.rs:3');
		expect(body).toContain('Open Actions → Analysis');
	});

	it('shows per-repository failures with the backend reason', () => {
		const row = makeRow();
		row.analyses.rules = { data: null, error: 'invalid_request: bad scope' };
		render(AnalysesSection, { rows: [row], actionsHref });
		expect(text()).toContain('Architecture rules unavailable');
		expect(text()).toContain('api: invalid_request: bad scope');
	});
});

describe('ValidationSection', () => {
	it('shows consistency failures, not-computed checks and reference issues explicitly', () => {
		const row = makeRow();
		row.validation.consistency = {
			data: {
				passed: 1,
				failed: 1,
				not_computed: 1,
				files_checked: 3,
				files_unsupported: 0,
				symbols: 5,
				truncated: false,
				checks: [
					{
						id: 'duplicate_table',
						status: 'fail',
						issues_total: 1,
						issues: [
							{
								check: 'duplicate_table',
								file: 'migrations/1.sql',
								line: 2,
								message: 'duplicate table users',
							},
						],
					},
					{
						id: 'syntax_error',
						status: 'not_computed',
						reason: 'file_cap_reached',
						issues_total: 0,
					},
				],
			},
			error: null,
		};
		row.validation.references = {
			data: {
				files_checked: 2,
				imports_total: 2,
				imports_resolved: 1,
				imports_unresolved: 1,
				imports_external: 0,
				imports: [{ file: 'src/a.ts', import: './gone', resolved: null, local: true }],
				calls_total: 3,
				unresolved_calls_total: 1,
				unresolved_calls: [{ file: 'src/a.ts', line: 9, name: 'missing_fn' }],
				truncated: false,
			},
			error: null,
		};
		row.validation.stats = {
			data: {
				nodes: 2,
				edges: 1,
				top_fan_in: [{ name: 'main', kind: 'symbol', fan_in: 1, fan_out: 0 }],
				pagerank_approximate: true,
				pagerank_converged: false,
				truncated: false,
			},
			error: null,
		};
		render(ValidationSection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('Some checks were not computed');
		expect(body).toContain('not computed · 1');
		expect(body).toContain('duplicate_table');
		expect(body).toContain('migrations/1.sql:2');
		expect(body).toContain('file_cap_reached');
		expect(body).toContain('./gone');
		expect(body).toContain('missing_fn');
		expect(body).toContain('src/a.ts:9');
		expect(body).toContain('PageRank is approximate');
		expect(body).toContain('did not converge');
	});

	it('shows per-repository errors with the backend reason', () => {
		const row = makeRow();
		row.validation.references = { data: null, error: 'workspace_not_found: ws-1' };
		render(ValidationSection, { rows: [row], actionsHref });
		expect(text()).toContain('Reference checks unavailable');
		expect(text()).toContain('api: workspace_not_found: ws-1');
	});
});

describe('SecuritySection', () => {
	it('renders a degraded security report with its reasons and never as clean', () => {
		const row = makeRow();
		row.security.report = {
			data: {
				schema: 'coding.security_report/1',
				status: 'degraded',
				message: 'scan degraded',
				security_grade: 'F',
				finding_grade: 'F',
				overall_risk_score: 20,
				coverage_complete: false,
				scan_degraded: true,
				degraded_reasons: ['file cap reached'],
				checks: [
					{
						name: 'secrets',
						engine: 'in-process',
						status: 'unavailable',
						files_examined: 0,
						findings_count: 0,
						reason: 'scanner binary missing',
					},
				],
				result: {
					status: 'degraded',
					scan_degraded: true,
					coverage_complete: false,
					degraded_reasons: ['file cap reached'],
					total_findings: 0,
					critical_count: 0,
					high_count: 0,
					medium_count: 0,
					low_count: 0,
					info_count: 0,
					files_scanned: 0,
					files_skipped: 0,
					findings: [],
					findings_truncated: false,
					checks: [],
					does_not_prove: ['not a certificate'],
				},
				does_not_prove: ['not a certificate'],
			},
			error: null,
		};
		render(SecuritySection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('Security scan degraded — not a clean result');
		expect(body).toContain('file cap reached');
		expect(body).toContain('must not be read as clean');
		expect(body).toContain('coverage · incomplete');
		expect(body).toContain('scanner binary missing');
		expect(body).toContain('No findings were listed, but the degraded scan is not a clean result.');
	});

	it('shows unavailable dependency lookups as unavailable, never as no vulnerabilities', () => {
		const row = makeRow();
		row.security.dependencies = {
			data: {
				schema: 'coding.dependency_report/1',
				status: 'degraded',
				degraded: true,
				degraded_reasons: ['inventory partial'],
				scanners: [
					{
						name: 'cargo-audit',
						status: 'unavailable',
						available: false,
						reason: 'dependency advisory scanner is not invoked',
					},
				],
				inventory: {
					status: 'degraded',
					degraded: true,
					degraded_reasons: ['some manifest unreadable'],
					package_count: 1,
					truncated: false,
					ecosystems: ['cargo'],
					packages: [
						{ name: 'serde', version: '1.0.0', kind: 'direct', ecosystem: 'cargo', path: 'Cargo.toml' },
					],
				},
				outdated: {
					status: 'degraded',
					degraded: true,
					degraded_reasons: ['outdated-version lookup is unavailable'],
					lookup_available: false,
					message: 'outdated lookup did not run',
					packages: [],
				},
				vulnerable: {
					status: 'degraded',
					degraded: true,
					degraded_reasons: ['vulnerability advisory lookup is unavailable'],
					advisory_lookup_available: false,
					message: 'advisory lookup did not run',
					packages: [],
				},
				does_not_prove: ['not a certificate'],
			},
			error: null,
		};
		render(SecuritySection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('Dependency analysis degraded — not a clean result');
		expect(body).toContain('inventory partial');
		expect(body).toContain('some manifest unreadable');
		expect(body).toContain('Outdated lookup unavailable');
		expect(body).toContain('outdated lookup did not run');
		expect(body).toContain('Vulnerability advisory lookup unavailable');
		expect(body).toContain('advisory lookup did not run');
		expect(body).toContain('No vulnerability verdict was produced');
		expect(body).toContain('dependency advisory scanner is not invoked');
		expect(body).toContain('serde');
		expect(body).not.toContain('reported no vulnerable packages');
		expect(body).not.toContain('reported no outdated packages');
	});

	it('shows per-repository failures with the backend reason', () => {
		const row = makeRow();
		row.security.report = { data: null, error: 'workspace_not_found: nope' };
		render(SecuritySection, { rows: [row], actionsHref });
		expect(text()).toContain('Security report unavailable');
		expect(text()).toContain('api: workspace_not_found: nope');
	});
});

describe('ContractsSection', () => {
	it('shows an empty state with a link to the Actions page when no contract job exists', () => {
		const row = makeRow();
		row.contracts = { data: [], error: null };
		render(ContractsSection, { rows: [row], actionsHref });
		expect(text()).toContain('No contract job results yet');
		const link = document.body.querySelector('a[href="/projects/p-1/actions"]');
		expect(link).not.toBeNull();
	});

	it('renders a job report, a job failure and a missing-report fallback honestly', () => {
		const row = makeRow();
		row.contracts = {
			data: [
				{
					id: 'job-1',
					status: 'succeeded',
					queued_at: '2026-12-17T10:00:00Z',
					finished_at: '2026-12-17T10:01:00Z',
					error: null,
					error_code: null,
					summary: 'contract check: failed',
					reports: [reportFixture()],
				},
				{
					id: 'job-2',
					status: 'failed',
					queued_at: '2026-12-17T09:00:00Z',
					finished_at: '2026-12-17T09:01:00Z',
					error: 'runner crashed',
					error_code: 'runner_failed',
					summary: null,
					reports: [],
				},
				{
					id: 'job-3',
					status: 'succeeded',
					queued_at: '2026-12-17T08:00:00Z',
					finished_at: '2026-12-17T08:01:00Z',
					error: null,
					error_code: null,
					summary: 'no report carried',
					reports: [],
				},
			],
			error: null,
		};
		render(ContractsSection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('contract check: failed');
		expect(body).toContain('GET /api/old is called but not declared');
		expect(body).toContain('web/src/api.ts:12 · symbol fetchOld');
		expect(body).toContain('runner_failed');
		expect(body).toContain('runner crashed');
		expect(body).toContain('No contract report in job result');
		expect(body).toContain('This is not a pass');
		expect(document.body.querySelector('a[href="/jobs/job-1"]')).not.toBeNull();
	});

	it('shows per-repository job-list errors with the backend reason', () => {
		const row = makeRow();
		row.contracts = { data: null, error: 'tenant_mismatch: forbidden' };
		render(ContractsSection, { rows: [row], actionsHref });
		expect(text()).toContain('Contract jobs unavailable');
		expect(text()).toContain('api: tenant_mismatch: forbidden');
	});

	it('states truncation explicitly and never claims an empty repo has no contract jobs when the scan was capped', () => {
		const row = makeRow();
		row.contracts = { data: [], error: null };
		row.contractsInfo = {
			truncated: true,
			pages: 50,
			scanned: 10000,
			max_pages: 50,
			unattached: [],
			unattached_total: 0,
		};
		render(ContractsSection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('Contract job scan truncated');
		expect(body).toContain('oldest-first');
		expect(body).toContain('10000');
		expect(body).toContain('may not be the newest contract jobs');
		expect(body).toContain('No matching contract job in the loaded slice');
		expect(body).not.toContain('No contract job has been run for this repository');
		expect(document.body.querySelector('[data-testid="insights-contracts-truncation"]')).not.toBeNull();
	});

	it('surfaces unattached contract jobs (no workspace_id) instead of dropping them', () => {
		const row = makeRow();
		row.contracts = { data: [], error: null };
		row.contractsInfo = {
			truncated: false,
			pages: 1,
			scanned: 2,
			max_pages: 50,
			unattached: [
				{
					id: 'upload-job-1',
					status: 'succeeded',
					queued_at: '2026-12-17T10:00:00Z',
					finished_at: '2026-12-17T10:01:00Z',
					error: null,
					error_code: null,
					summary: 'uploaded tree contract check',
					reports: [],
				},
			],
			unattached_total: 2,
		};
		render(ContractsSection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('Unattached contract jobs');
		expect(body).toContain('no workspace_id');
		expect(body).toContain('Showing the latest 1 of 2 unattached contract jobs');
		expect(body).toContain('uploaded tree contract check');
		expect(document.body.querySelector('a[href="/jobs/upload-job-1"]')).not.toBeNull();
	});
});

describe('TestingSection', () => {
	it('shows discovery gaps, zero-run history and insufficient quality data as unknown, not passing', () => {
		const row = makeRow();
		row.testing.discover = {
			data: {
				primary_profile: 'python',
				primary_detected: false,
				profiles: [{ profile: 'python' }],
				test_types: [{ kind: 'unit', detected: false, count: 0 }],
				test_files_total: 0,
				truncated: false,
			},
			error: null,
		};
		row.testing.metrics = { data: { runs: 0, pass_rate: null }, error: null };
		row.testing.runs = { data: { runs: [] }, error: null };
		row.testing.flaky = { data: { tests: [], runs_considered: 0 }, error: null };
		row.testing.quality = {
			data: {
				scores: [
					{
						id: 'q-1',
						score: null,
						grade: 'insufficient_data',
						available_weight: 0,
						missing_signals: ['coverage'],
						signals: [
							{
								signal: 'coverage',
								available: false,
								score: null,
								weight: 40,
								reason: 'no coverage job recorded',
							},
						],
						created_at: '2026-12-17T10:00:00Z',
					},
				],
			},
			error: null,
		};
		render(TestingSection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('No primary test toolchain detected');
		expect(body).toContain('No recorded test runs');
		expect(body).toContain('no pass rate is shown until a run exists');
		expect(body).toContain('Quality score has insufficient data');
		expect(body).toContain('This is not a passing quality grade.');
		expect(body).toContain('no coverage job recorded');
		expect(body).toContain('coverage');
		expect(body).not.toContain('pass rate · 100.0%');
	});

	it('shows per-repository failures with the backend reason', () => {
		const row = makeRow();
		row.testing.quality = { data: null, error: 'workspace_not_found: gone' };
		render(TestingSection, { rows: [row], actionsHref });
		expect(text()).toContain('Quality history unavailable');
		expect(text()).toContain('api: workspace_not_found: gone');
	});
});

describe('AnnotationsSection', () => {
	it('renders annotations for a repository', () => {
		const row = makeRow();
		row.annotations = {
			data: {
				annotations: [
					{
						id: 'a-1',
						target_kind: 'workspace_revision',
						revision: 3,
						kind: 'review',
						title: 'Check error handling',
						body: 'The retry path drops the cause.',
						author: 'analyst',
						source: 'api',
						status: 'active',
						created_at: '2026-12-17T10:00:00Z',
					},
				],
				limit: 25,
			},
			error: null,
		};
		render(AnnotationsSection, { rows: [row], actionsHref });
		const body = text();
		expect(body).toContain('Check error handling');
		expect(body).toContain('The retry path drops the cause.');
		expect(body).toContain('analyst');
		expect(body).toContain('workspace revision 3');
		expect(body).toContain('review');
	});

	it('shows an empty state when no annotations exist', () => {
		const row = makeRow();
		row.annotations = { data: { annotations: [], limit: 25 }, error: null };
		render(AnnotationsSection, { rows: [row], actionsHref });
		expect(text()).toContain('No annotations recorded yet');
	});

	it('shows per-repository failures with the backend reason', () => {
		const row = makeRow();
		row.annotations = { data: null, error: 'workspace_not_found: nope' };
		render(AnnotationsSection, { rows: [row], actionsHref });
		expect(text()).toContain('Annotations unavailable');
		expect(text()).toContain('api: workspace_not_found: nope');
	});
});
