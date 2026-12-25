// Server-side loading for the project Insights sections. Every call goes through pageUpstream
// (Keycloak access token, forced refresh, tenant header) with a small concurrency gate so a
// project with several repositories does not issue hundreds of simultaneous upstream reads.

import { apiErrorFrom } from '$lib/api/errors';
import { pageUpstream } from '$lib/server/proxy';
import type { CookieJar } from '$lib/server/session';
import {
	cleanCodeContractErrors,
	parseCleanCodeSummary,
	type CleanCodeInsightsData,
	type CleanCodeJobInfo,
	type CleanCodeRow,
} from './clean-code';
import {
	CONTRACT_JOB_PAGE_LIMIT,
	MAX_CONTRACT_JOB_PAGES,
	countUnattachedContractJobs,
	selectContractJobs,
	selectUnattachedContractJobs,
	type ContractJobView,
} from './contracts';
import {
	isRecord,
	type AnnotationsData,
	type ApiSurfaceData,
	type CallGraphData,
	type ConsistencyData,
	type ContractScanInfo,
	type DataModelsData,
	type DependencyReportData,
	type DiscoverData,
	type EntrypointsData,
	type FlakyData,
	type HistoryListData,
	type InsightResult,
	type ProjectInsightsData,
	type QualityHistoryData,
	type ReferenceData,
	type RepoInsights,
	type RepoRef,
	type RulesData,
	type SecurityReportData,
	type ServiceGraphData,
	type TestingMetricsData,
	type ValidationStatsData,
} from './model';

type Gate = <T>(fn: () => Promise<T>) => Promise<T>;

interface ContractJobsResult {
	jobs: unknown[];
	error: string | null;
	truncated: boolean;
	pages: number;
	scanned: number;
}

type RepoInsightsCore = Omit<RepoInsights, 'contracts' | 'contractsInfo'>;

function createGate(limit: number): Gate {
	let active = 0;
	const waiters: (() => void)[] = [];
	return async <T>(fn: () => Promise<T>): Promise<T> => {
		if (active < limit) active += 1;
		else await new Promise<void>((resolve) => waiters.push(resolve));
		try {
			return await fn();
		} finally {
			const next = waiters.shift();
			if (next) next();
			else active -= 1;
		}
	};
}

async function callInsight<T>(
	gate: Gate,
	cookies: CookieJar,
	url: URL,
	path: string,
	body: unknown,
): Promise<InsightResult<T>> {
	const res = await gate(() =>
		pageUpstream<unknown>(cookies, url, path, {
			json: body,
		}),
	);
	if (!res.ok) return { data: null, error: apiErrorFrom(res.status, res.data).message };
	if (res.data === null || res.data === undefined) {
		return { data: null, error: 'The service returned an empty response.' };
	}
	return { data: res.data as T, error: null };
}

/**
 * Keep only jobs this project can use: those bound to one of its workspaces and unattached
 * contract jobs (no workspace_id), so a large tenant history does not retain unrelated payloads.
 */
function keepContractJob(job: unknown, workspaceIds: ReadonlySet<string>): boolean {
	if (!isRecord(job)) return false;
	const workspaceId = typeof job.workspace_id === 'string' ? job.workspace_id.trim() : '';
	return workspaceId === '' || workspaceIds.has(workspaceId);
}

/**
 * Walk the tenant's contract jobs (oldest-first keyset cursor) to the tail so the latest jobs
 * per workspace are seen. The cursor cannot be reversed and the list has no workspace filter, so
 * the walk is bounded by MAX_CONTRACT_JOB_PAGES; hitting the cap with a `next` cursor still
 * pending is reported as `truncated` rather than silently presenting the loaded slice as latest.
 */
async function loadContractJobs(
	gate: Gate,
	cookies: CookieJar,
	url: URL,
	workspaceIds: ReadonlySet<string>,
): Promise<ContractJobsResult> {
	const jobs: unknown[] = [];
	const seenCursors = new Set<string>();
	let after: string | undefined;
	let pages = 0;
	let scanned = 0;
	for (let page = 0; page < MAX_CONTRACT_JOB_PAGES; page += 1) {
		const body: Record<string, unknown> = { kind: 'contract', limit: CONTRACT_JOB_PAGE_LIMIT };
		if (after) body.after = after;
		const res = await gate(() =>
			pageUpstream<{ jobs?: unknown[]; next?: unknown }>(cookies, url, '/api/jobs/list', {
				json: body,
			}),
		);
		if (!res.ok) {
			return { jobs, error: apiErrorFrom(res.status, res.data).message, truncated: false, pages, scanned };
		}
		const data = res.data;
		if (data === null || data === undefined) {
			return {
				jobs,
				error: 'The service returned an empty response.',
				truncated: false,
				pages,
				scanned,
			};
		}
		pages += 1;
		if (Array.isArray(data.jobs)) {
			scanned += data.jobs.length;
			for (const job of data.jobs) if (keepContractJob(job, workspaceIds)) jobs.push(job);
		}
		const next = typeof data.next === 'string' && data.next.length > 0 ? data.next : null;
		if (!next) return { jobs, error: null, truncated: false, pages, scanned };
		if (seenCursors.has(next)) {
			// The server repeated a cursor: stop instead of spinning and report the gap honestly.
			return { jobs, error: null, truncated: true, pages, scanned };
		}
		seenCursors.add(next);
		after = next;
	}
	return { jobs, error: null, truncated: true, pages, scanned };
}

async function loadRepoInsights(
	gate: Gate,
	cookies: CookieJar,
	url: URL,
	repo: RepoRef,
): Promise<RepoInsightsCore> {
	const workspaceId = repo.workspace_id;
	const scopeBody = { id: workspaceId };
	const workspaceBody = { workspace_id: workspaceId };
	const [
		apiSurface,
		entrypoints,
		rules,
		dataModels,
		serviceGraph,
		callGraph,
		consistency,
		references,
		stats,
		report,
		dependencies,
		discover,
		metrics,
		runs,
		flaky,
		quality,
		annotations,
	] = await Promise.all([
		callInsight<ApiSurfaceData>(gate, cookies, url, '/api/analysis/api-surface', scopeBody),
		callInsight<EntrypointsData>(gate, cookies, url, '/api/analysis/entrypoints', scopeBody),
		callInsight<RulesData>(gate, cookies, url, '/api/validation/architecture-rules', scopeBody),
		callInsight<DataModelsData>(gate, cookies, url, '/api/analysis/data-models', scopeBody),
		callInsight<ServiceGraphData>(gate, cookies, url, '/api/analysis/service-graph', scopeBody),
		callInsight<CallGraphData>(gate, cookies, url, '/api/analysis/call-graph', scopeBody),
		callInsight<ConsistencyData>(gate, cookies, url, '/api/validation/consistency', scopeBody),
		callInsight<ReferenceData>(gate, cookies, url, '/api/validation/references', scopeBody),
		callInsight<ValidationStatsData>(gate, cookies, url, '/api/validation/stats', scopeBody),
		callInsight<SecurityReportData>(gate, cookies, url, '/api/security/report', workspaceBody),
		callInsight<DependencyReportData>(gate, cookies, url, '/api/dependencies/report', workspaceBody),
		callInsight<DiscoverData>(gate, cookies, url, '/api/testing/discover', workspaceBody),
		callInsight<TestingMetricsData>(gate, cookies, url, '/api/testing/metrics', workspaceBody),
		callInsight<HistoryListData>(gate, cookies, url, '/api/testing/history/list', {
			workspace_id: workspaceId,
			limit: 10,
		}),
		callInsight<FlakyData>(gate, cookies, url, '/api/testing/flaky', workspaceBody),
		callInsight<QualityHistoryData>(gate, cookies, url, '/api/quality/history', {
			workspace_id: workspaceId,
			limit: 10,
		}),
		callInsight<AnnotationsData>(gate, cookies, url, '/api/annotations/list', {
			workspace_id: workspaceId,
			limit: 25,
		}),
	]);
	return {
		repo: repo.name,
		workspace_id: workspaceId,
		analyses: { apiSurface, entrypoints, rules, dataModels, serviceGraph, callGraph },
		validation: { consistency, references, stats },
		security: { report, dependencies },
		testing: { discover, metrics, runs, flaky, quality },
		annotations,
	};
}

/** Load every Insights section for the project's repositories. */
export async function loadProjectInsights(
	cookies: CookieJar,
	url: URL,
	repos: RepoRef[],
	concurrency = 8,
): Promise<ProjectInsightsData> {
	if (repos.length === 0) return { rows: [] };
	const gate = createGate(Math.max(1, concurrency));
	const workspaceIds = new Set(repos.map((repo) => repo.workspace_id.trim()));
	const contract = await loadContractJobs(gate, cookies, url, workspaceIds);
	const cores = await Promise.all(repos.map((repo) => loadRepoInsights(gate, cookies, url, repo)));
	const contractsInfo: ContractScanInfo | null = contract.error
		? null
		: {
				truncated: contract.truncated,
				pages: contract.pages,
				scanned: contract.scanned,
				max_pages: MAX_CONTRACT_JOB_PAGES,
				unattached: selectUnattachedContractJobs(contract.jobs, 3),
				unattached_total: countUnattachedContractJobs(contract.jobs),
			};
	return {
		rows: cores.map((core) => {
			let contracts: InsightResult<ContractJobView[]>;
			if (contract.error) {
				contracts = { data: null, error: contract.error };
			} else {
				contracts = {
					data: selectContractJobs(contract.jobs, core.workspace_id),
					error: null,
				};
			}
			return contractsInfo ? { ...core, contracts, contractsInfo } : { ...core, contracts };
		}),
	};
}

// ── Clean-code insights (analyze job results → coding.clean_code/1 summary) ───────────────────

interface AnalyzeJobScan {
	jobs: Record<string, unknown>[];
	error: string | null;
	truncated: boolean;
	pages: number;
	scanned: number;
}

const ANALYZE_JOB_PAGE_LIMIT = 200;

function keepWorkspaceJob(job: unknown, workspaceIds: ReadonlySet<string>): job is Record<string, unknown> {
	if (!isRecord(job)) return false;
	const workspaceId = typeof job.workspace_id === 'string' ? job.workspace_id.trim() : '';
	return workspaceId !== '' && workspaceIds.has(workspaceId);
}

/**
 * Walk the tenant's analyze jobs (oldest-first keyset cursor) to the tail, bounded by the same
 * page cap as the contract scan. Hitting the cap with a cursor pending is reported as `truncated`.
 */
async function loadAnalyzeJobs(
	gate: Gate,
	cookies: CookieJar,
	url: URL,
	workspaceIds: ReadonlySet<string>,
): Promise<AnalyzeJobScan> {
	const jobs: Record<string, unknown>[] = [];
	const seenCursors = new Set<string>();
	let after: string | undefined;
	let pages = 0;
	let scanned = 0;
	for (let page = 0; page < MAX_CONTRACT_JOB_PAGES; page += 1) {
		const body: Record<string, unknown> = { kind: 'analyze', limit: ANALYZE_JOB_PAGE_LIMIT };
		if (after) body.after = after;
		const res = await gate(() =>
			pageUpstream<{ jobs?: unknown[]; next?: unknown }>(cookies, url, '/api/jobs/list', {
				json: body,
			}),
		);
		if (!res.ok) {
			return { jobs, error: apiErrorFrom(res.status, res.data).message, truncated: false, pages, scanned };
		}
		const data = res.data;
		if (data === null || data === undefined) {
			return {
				jobs,
				error: 'The service returned an empty response.',
				truncated: false,
				pages,
				scanned,
			};
		}
		pages += 1;
		if (Array.isArray(data.jobs)) {
			scanned += data.jobs.length;
			for (const job of data.jobs) if (keepWorkspaceJob(job, workspaceIds)) jobs.push(job);
		}
		const next = typeof data.next === 'string' && data.next.length > 0 ? data.next : null;
		if (!next) return { jobs, error: null, truncated: false, pages, scanned };
		if (seenCursors.has(next)) return { jobs, error: null, truncated: true, pages, scanned };
		seenCursors.add(next);
		after = next;
	}
	return { jobs, error: null, truncated: true, pages, scanned };
}

function jobTime(job: Record<string, unknown>): number {
	const timings = isRecord(job.timings) ? job.timings : null;
	for (const key of ['finished_at', 'started_at', 'queued_at']) {
		const value = timings && typeof timings[key] === 'string' ? (timings[key] as string) : '';
		const parsed = Date.parse(value);
		if (Number.isFinite(parsed)) return parsed;
	}
	return Number.NEGATIVE_INFINITY;
}

const MAX_CLEAN_CODE_CANDIDATES = 10;

/** Newest-first analyze candidates for one workspace: timestamp first, then id descending. */
function selectAnalyzeCandidates(
	jobs: Record<string, unknown>[],
	workspaceId: string,
): Record<string, unknown>[] {
	return jobs
		.filter((job) => typeof job.workspace_id === 'string' && job.workspace_id.trim() === workspaceId)
		.sort((left, right) => {
			const leftTime = jobTime(left);
			const rightTime = jobTime(right);
			if (leftTime !== rightTime) return leftTime < rightTime ? 1 : -1;
			const leftId = typeof left.id === 'string' ? left.id : '';
			const rightId = typeof right.id === 'string' ? right.id : '';
			return rightId.localeCompare(leftId);
		});
}

function jobInfoFrom(raw: Record<string, unknown>): CleanCodeJobInfo | null {
	const id = typeof raw.id === 'string' ? raw.id : '';
	if (!id) return null;
	const error = isRecord(raw.error) ? raw.error : null;
	const timings = isRecord(raw.timings) ? raw.timings : null;
	return {
		id,
		status: typeof raw.status === 'string' ? raw.status : 'unknown',
		error: error && typeof error.message === 'string' ? error.message : null,
		error_code: error && typeof error.code === 'string' ? error.code : null,
		queued_at: timings && typeof timings.queued_at === 'string' ? timings.queued_at : null,
		finished_at: timings && typeof timings.finished_at === 'string' ? timings.finished_at : null,
	};
}

/**
 * Load the latest analyze job for one workspace whose completed result carries a valid canonical
 * `coding.clean_code/1` summary (`result.clean_code`). Structure-only or other analyze runs are
 * skipped: the list omits results, so candidate jobs are read newest-first until one carries a
 * summary, bounded to [`MAX_CLEAN_CODE_CANDIDATES`] detail reads.
 */
async function loadCleanCodeRow(
	gate: Gate,
	cookies: CookieJar,
	url: URL,
	repo: RepoRef,
	jobs: Record<string, unknown>[],
): Promise<CleanCodeRow> {
	const candidates = selectAnalyzeCandidates(jobs, repo.workspace_id.trim());
	const latest = candidates[0] ? jobInfoFrom(candidates[0]) : null;
	if (!latest) {
		return {
			repo: repo.name,
			workspace_id: repo.workspace_id,
			job: null,
			error: null,
			summary: null,
		};
	}
	let lastError: string | null = null;
	let checked = 0;
	for (const candidate of candidates.slice(0, MAX_CLEAN_CODE_CANDIDATES)) {
		const listed = jobInfoFrom(candidate);
		if (!listed) continue;
		checked += 1;
		const detailRes = await gate(() =>
			pageUpstream<unknown>(cookies, url, `/api/jobs/${encodeURIComponent(listed.id)}`, {}),
		);
		if (!detailRes.ok || !isRecord(detailRes.data)) {
			lastError = detailRes.ok
				? 'The service returned an empty job response.'
				: apiErrorFrom(detailRes.status, detailRes.data).message;
			continue;
		}
		const detail = detailRes.data;
		const job = jobInfoFrom(detail) ?? listed;
		const result = isRecord(detail.result) ? detail.result : null;
		const raw = result ? result.clean_code : undefined;
		if (raw === undefined || raw === null) continue;
		const errors = cleanCodeContractErrors(raw);
		if (errors.length > 0) {
			return {
				repo: repo.name,
				workspace_id: repo.workspace_id,
				job,
				error: `The analyze job's clean-code summary failed the coding.clean_code/1 contract: ${errors[0]}`,
				summary: null,
			};
		}
		const summary = parseCleanCodeSummary(raw);
		if (summary) {
			return { repo: repo.name, workspace_id: repo.workspace_id, job, error: null, summary };
		}
		return {
			repo: repo.name,
			workspace_id: repo.workspace_id,
			job,
			error: "The analyze job's clean-code summary failed the coding.clean_code/1 contract.",
			summary: null,
		};
	}
	const error =
		lastError ??
		(candidates.length > MAX_CLEAN_CODE_CANDIDATES
			? `No analyze job among the newest ${MAX_CLEAN_CODE_CANDIDATES} carries a coding.clean_code/1 summary.`
			: `No analyze job carries a coding.clean_code/1 summary (checked ${checked} analyze job${checked === 1 ? '' : 's'}).`);
	return {
		repo: repo.name,
		workspace_id: repo.workspace_id,
		job: latest,
		error,
		summary: null,
	};
}

/**
 * Load the consolidated clean-code summary for each repository from the latest analyze job result
 * that carries a canonical `coding.clean_code/1` summary. No state is stored and an absent aspect
 * is rendered not-run by the summary itself.
 */
export async function loadCleanCodeInsights(
	cookies: CookieJar,
	url: URL,
	repos: RepoRef[],
	concurrency = 8,
): Promise<CleanCodeInsightsData> {
	if (repos.length === 0) return { rows: [] };
	const gate = createGate(Math.max(1, concurrency));
	const workspaceIds = new Set(repos.map((repo) => repo.workspace_id.trim()));
	const scan = await loadAnalyzeJobs(gate, cookies, url, workspaceIds);
	if (scan.error) {
		return {
			rows: repos.map((repo) => ({
				repo: repo.name,
				workspace_id: repo.workspace_id,
				job: null,
				error: scan.error,
				summary: null,
			})),
			scan: {
				truncated: scan.truncated,
				pages: scan.pages,
				scanned: scan.scanned,
				max_pages: MAX_CONTRACT_JOB_PAGES,
			},
		};
	}
	const rows = await Promise.all(repos.map((repo) => loadCleanCodeRow(gate, cookies, url, repo, scan.jobs)));
	return {
		rows,
		scan: {
			truncated: scan.truncated,
			pages: scan.pages,
			scanned: scan.scanned,
			max_pages: MAX_CONTRACT_JOB_PAGES,
		},
	};
}
