// Job-history presentation helpers: the optional project/repo/action context a job may carry,
// filter option lists and links into a project's Actions page (where new runs are created).
//
// The service echoes `job.context` (`JobContext` in src/domain.rs: project_id, project_name,
// repo, action_id, workspace_id — each optional, omitted when absent) on job detail, status and
// list responses. Every reader here is lenient: nested `context` / `metadata` objects and
// top-level snake_case or camelCase fields all work, and the existing top-level `workspace_id`
// is used as a fallback when the context omits it.

import { JOB_STATUSES } from '$lib/helpers';

export interface JobContext {
	projectId: string | null;
	projectName: string | null;
	repo: string | null;
	actionId: string | null;
	action: string | null;
	workspaceId: string | null;
}

type Rec = Record<string, unknown>;

function asRecord(value: unknown): Rec | null {
	return value && typeof value === 'object' && !Array.isArray(value) ? (value as Rec) : null;
}

function nonEmptyString(value: unknown): string | null {
	if (typeof value !== 'string') return null;
	const trimmed = value.trim();
	return trimmed.length > 0 ? trimmed : null;
}

function firstString(records: readonly Rec[], keys: readonly string[]): string | null {
	for (const record of records) {
		for (const key of keys) {
			const value = nonEmptyString(record[key]);
			if (value) return value;
		}
	}
	return null;
}

/**
 * Read the optional project/repo/action context from a job payload. Nested `context` (or
 * `metadata`) wins over flat top-level fields; `workspace_id` is the existing Job field and is
 * used as the workspace context when no richer context is present. Returns null when nothing is
 * present.
 */
export function extractJobContext(job: unknown): JobContext | null {
	const record = asRecord(job);
	if (!record) return null;
	const nested = asRecord(record.context) ?? asRecord(record.metadata);
	const sources: Rec[] = nested ? [nested, record] : [record];
	const context: JobContext = {
		projectId: firstString(sources, ['project_id', 'projectId']),
		projectName: firstString(sources, ['project_name', 'projectName']),
		repo: firstString(sources, ['repo', 'repository', 'source_repo']),
		actionId: firstString(sources, ['action_id', 'actionId']),
		action: firstString(sources, ['action', 'action_name']),
		workspaceId: firstString(sources, ['workspace_id', 'workspaceId']),
	};
	const hasAny = Object.values(context).some((value) => value !== null);
	return hasAny ? context : null;
}

/** One-line human summary of a job's context for tables; empty string when there is none. */
export function jobContextSummary(context: JobContext | null | undefined): string {
	if (!context) return '';
	const parts: string[] = [];
	const project = context.projectName ?? context.projectId;
	if (project) parts.push(`project ${project}`);
	if (context.repo) parts.push(`repo ${context.repo}`);
	const action = context.actionId ?? context.action;
	if (action) parts.push(`action ${action}`);
	if (context.workspaceId) parts.push(`workspace ${context.workspaceId}`);
	return parts.join(' · ');
}

/** The project Actions page — the console's one place to start a new run. */
export function projectActionsHref(projectId: string): string {
	return `/projects/${encodeURIComponent(projectId.trim())}/actions`;
}

export interface JobHistoryFilters {
	kind: string;
	status: string;
	project_id: string;
	action_id: string;
}

/** Parse the /jobs URL query into the filters POST /api/jobs/list accepts. */
export function parseJobHistoryFilters(params: URLSearchParams): JobHistoryFilters {
	const pick = (name: string) => params.get(name)?.trim() ?? '';
	return {
		kind: pick('kind'),
		status: pick('status'),
		project_id: pick('project_id'),
		action_id: pick('action_id'),
	};
}

/** The POST /api/jobs/list request body for the current filters and cursor. */
export function jobListRequestBody(
	filters: JobHistoryFilters,
	after = '',
	limit = 50,
): Record<string, unknown> {
	const body: Record<string, unknown> = { limit };
	if (after) body.after = after;
	if (filters.kind) body.kind = filters.kind;
	if (filters.status) body.status = filters.status;
	if (filters.project_id) body.project_id = filters.project_id;
	if (filters.action_id) body.action_id = filters.action_id;
	return body;
}

/** Kind filter choices: capabilities kinds first, then any kinds seen on jobs and the current filter. */
export function jobKindChoices(kinds: readonly string[], jobs: readonly unknown[], current = ''): string[] {
	const out: string[] = [];
	const seen = new Set<string>();
	const add = (raw: unknown) => {
		const value = nonEmptyString(raw);
		if (!value || seen.has(value)) return;
		seen.add(value);
		out.push(value);
	};
	for (const kind of kinds) add(kind);
	for (const job of jobs) add(asRecord(job)?.kind);
	add(current);
	return out;
}

/** Status filter choices: the documented job statuses plus any status seen on jobs or currently set. */
export function jobStatusChoices(jobs: readonly unknown[], current = ''): string[] {
	const out = new Set<string>(JOB_STATUSES);
	for (const job of jobs) {
		const status = nonEmptyString(asRecord(job)?.status);
		if (status) out.add(status);
	}
	const cur = nonEmptyString(current);
	if (cur) out.add(cur);
	return [...out];
}
