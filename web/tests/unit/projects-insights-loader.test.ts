// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from 'vitest';

const pageUpstream = vi.fn();
vi.mock('$lib/server/proxy', () => ({
	pageUpstream: (...args: unknown[]) => pageUpstream(...args),
}));

import { MAX_CONTRACT_JOB_PAGES } from '../../src/lib/insights/contracts';
import { loadProjectInsights } from '../../src/lib/insights/loader.server';

type JobRecord = Record<string, unknown>;

function contractJob(id: string, workspaceId: string | undefined, finishedAt: string): JobRecord {
	const job: JobRecord = {
		id,
		kind: 'contract',
		status: 'succeeded',
		timings: { queued_at: finishedAt, finished_at: finishedAt },
		result: { contracts: [] },
	};
	if (workspaceId !== undefined) job.workspace_id = workspaceId;
	return job;
}

function stamp(seconds: number): string {
	return new Date(Date.UTC(2026, 11, 18, 0, 0, 0) + seconds * 1000).toISOString();
}

interface ListCall {
	limit?: number;
	kind?: string;
	after?: string;
}

function listBody(callIndex: number): ListCall {
	// pageUpstream is called for insight routes too; pick the n-th /api/jobs/list call.
	const calls = pageUpstream.mock.calls.filter((entry) => entry[2] === '/api/jobs/list');
	const call = calls[callIndex];
	const init = call?.[3] as { json?: ListCall } | undefined;
	return init?.json ?? {};
}

function mockInsights() {
	pageUpstream.mockImplementation(async (_cookies: unknown, _url: URL, path: string, init?: unknown) => {
		if (path !== '/api/jobs/list') return { ok: true, status: 200, data: {} };
		const body = ((init as { json?: ListCall } | undefined)?.json ?? {}) as ListCall;
		const handler = pageHandler;
		return handler(body);
	});
}

let pageHandler: (body: ListCall) => { ok: boolean; status: number; data: unknown };

beforeEach(() => {
	pageUpstream.mockReset();
});

const repos = [{ name: 'api', workspace_id: 'ws-1' }];

async function run() {
	return loadProjectInsights({} as never, new URL('https://coding.nonagentic.ai'), repos, 4);
}

describe('project Insights contract job loader', () => {
	it('follows the oldest-first cursor past 2000 jobs to reach the newest page', async () => {
		const totalJobs = 2400;
		const pageSize = 200;
		pageHandler = (body) => {
			const start = body.after === undefined ? 0 : Number(body.after.replace('job-', '')) + 1;
			const end = Math.min(start + pageSize, totalJobs);
			const jobs: JobRecord[] = [];
			for (let n = start; n < end; n += 1) {
				const workspace = n === 100 || n === totalJobs - 1 ? 'ws-1' : 'ws-other';
				jobs.push(contractJob(`job-${n}`, workspace, stamp(n)));
			}
			const next = end < totalJobs ? `job-${end - 1}` : undefined;
			const data: Record<string, unknown> = { jobs };
			if (next) data.next = next;
			return { ok: true, status: 200, data };
		};
		mockInsights();
		const result = await run();
		expect(pageUpstream.mock.calls.filter((entry) => entry[2] === '/api/jobs/list')).toHaveLength(12);
		const row = result.rows[0];
		expect(row?.workspace_id).toBe('ws-1');
		const contracts = row?.contracts as { data: { id: string }[] | null; error: string | null };
		expect(contracts.error).toBeNull();
		// The newest ws-1 job (job-2399) is on the last page, beyond the old 10-page cap.
		expect(contracts.data?.map((job) => job.id)).toEqual(['job-2399', 'job-100']);
		const info = row?.contractsInfo as { truncated: boolean; pages: number; scanned: number };
		expect(info.truncated).toBe(false);
		expect(info.pages).toBe(12);
		expect(info.scanned).toBe(totalJobs);
		expect(listBody(0)).toEqual({ kind: 'contract', limit: 200 });
		expect(listBody(1)).toEqual({ kind: 'contract', limit: 200, after: 'job-199' });
	});

	it('marks the scan truncated at the hard page cap and selects latest among loaded only', async () => {
		pageHandler = (body) => {
			const pageIndex = body.after === undefined ? 0 : Number(body.after.replace('cursor-', '')) + 1;
			const jobs: JobRecord[] = [];
			for (let i = 0; i < 200; i += 1) {
				const n = pageIndex * 200 + i;
				// Only the first and last loaded workspace job matter; keep the payload small.
				const workspace = i === 0 || i === 199 ? 'ws-1' : 'ws-other';
				jobs.push(contractJob(`p${pageIndex}-job-${i}`, workspace, stamp(n)));
			}
			return {
				ok: true,
				status: 200,
				data: { jobs, next: `cursor-${pageIndex}` },
			};
		};
		mockInsights();
		const result = await run();
		const listCalls = pageUpstream.mock.calls.filter((entry) => entry[2] === '/api/jobs/list');
		expect(listCalls).toHaveLength(MAX_CONTRACT_JOB_PAGES);
		const row = result.rows[0];
		const contracts = row?.contracts as { data: { id: string }[] | null };
		// Latest among the loaded slice: the final loaded page's job, not a claim about unseen pages.
		expect(contracts.data?.[0]?.id).toBe(`p${MAX_CONTRACT_JOB_PAGES - 1}-job-199`);
		const info = row?.contractsInfo as {
			truncated: boolean;
			pages: number;
			scanned: number;
			max_pages: number;
		};
		expect(info.truncated).toBe(true);
		expect(info.pages).toBe(MAX_CONTRACT_JOB_PAGES);
		expect(info.scanned).toBe(MAX_CONTRACT_JOB_PAGES * 200);
		expect(info.max_pages).toBe(MAX_CONTRACT_JOB_PAGES);
	});

	it('surfaces workspace-less contract jobs as unattached instead of dropping them', async () => {
		pageHandler = () => ({
			ok: true,
			status: 200,
			data: {
				jobs: [
					contractJob('attached', 'ws-1', stamp(10)),
					contractJob('upload-job', undefined, stamp(30)),
					contractJob('git-job', '', stamp(20)),
					{ id: 'scan-job', kind: 'scan', status: 'succeeded', workspace_id: 'ws-1' },
					contractJob('other-project', 'ws-2', stamp(40)),
				],
			},
		});
		mockInsights();
		const result = await run();
		const row = result.rows[0];
		const contracts = row?.contracts as { data: { id: string }[] | null };
		expect(contracts.data?.map((job) => job.id)).toEqual(['attached']);
		const info = row?.contractsInfo as {
			unattached: { id: string }[];
			unattached_total: number;
			truncated: boolean;
		};
		expect(info.truncated).toBe(false);
		expect(info.unattached.map((job) => job.id)).toEqual(['upload-job', 'git-job']);
		expect(info.unattached_total).toBe(2);
	});
});
