// Action execution: build the typed request via POST /api/actions/build, gate destructive
// actions behind an explicit confirmation, submit the built request through the same-origin
// BFF client, and assemble the confirmation details shown before sending.

import { apiPost, apiRequest } from '$lib/api/client';
import type { ActionEntry } from './catalog';

export interface BuiltRequest {
	method: string;
	path: string;
	body: unknown;
}

export function isBuiltRequest(value: unknown): value is BuiltRequest {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const record = value as Record<string, unknown>;
	return (
		typeof record.method === 'string' &&
		record.method.trim().length > 0 &&
		typeof record.path === 'string' &&
		record.path.trim().length > 0
	);
}

/** Ask the server to validate the action fields and produce the typed HTTP request. */
export async function buildActionRequest(
	actionId: string,
	fields: Record<string, unknown>,
): Promise<BuiltRequest> {
	const built = await apiPost<unknown>('/api/actions/build', { action_id: actionId, fields });
	if (!isBuiltRequest(built)) {
		throw new Error('The actions builder returned an unexpected response.');
	}
	return { method: built.method.toUpperCase(), path: built.path, body: built.body };
}

/** Submit the built request against the returned path with the returned body. */
export async function sendBuiltRequest(built: BuiltRequest): Promise<unknown> {
	const method = built.method.toUpperCase();
	if (method === 'POST') return apiPost<unknown>(built.path, built.body);
	if (method === 'GET') return apiRequest<unknown>(built.path, { method });
	return apiRequest<unknown>(built.path, {
		method,
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(built.body),
	});
}

/**
 * Catalogued actions whose endpoint cannot be submitted from the typed form because the request
 * needs data the `ActionRequest` contract does not carry (for example signed HTTP headers).
 */
const SUBMIT_BLOCKERS: Record<string, string> = {
	'webhooks.github.receive':
		'This endpoint requires the X-GitHub-Event, X-GitHub-Delivery and X-Hub-Signature-256 HMAC headers over the raw body. The typed form sends only a JSON body with no custom headers, so it cannot submit a valid delivery. Deliver webhooks from GitHub to the signing secret instead.',
};

/** Why a catalogued action cannot be submitted directly from this form, or null when it can. */
export function actionSubmitBlocker(action: Pick<ActionEntry, 'id'>): string | null {
	return SUBMIT_BLOCKERS[action.id] ?? null;
}

export type JobTargetResponse =
	| { kind: 'job'; id: string }
	| { kind: 'jobs'; ids: string[] }
	| { kind: 'bundle'; schema: string; bundle: string }
	| { kind: 'result' }
	| { kind: 'unknown' };

function nonEmptyString(value: unknown): string | null {
	return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

/**
 * Classify the response of a `target: 'job'` action. Most actions return a job with top-level
 * `id`, but the catalog also contains job-target endpoints that wrap the job (`{job: {id}}`),
 * create a batch (`{jobs: [{id}, ...]}`), return an `EvidenceBundle` without a job id, or
 * report a degraded submission (`{state, ...}` with no job).
 */
export function classifyJobTargetResponse(response: unknown): JobTargetResponse {
	if (!isRecord(response)) return { kind: 'unknown' };
	const id = nonEmptyString(response.id);
	if (id) return { kind: 'job', id };
	if (isRecord(response.job)) {
		const nestedId = nonEmptyString(response.job.id);
		if (nestedId) return { kind: 'job', id: nestedId };
	}
	if (Array.isArray(response.jobs)) {
		const jobs = response.jobs;
		if (jobs.length === 0) return { kind: 'jobs', ids: [] };
		const ids: string[] = [];
		for (const job of jobs) {
			const jobId = isRecord(job) ? nonEmptyString(job.id) : null;
			if (!jobId) return { kind: 'unknown' };
			ids.push(jobId);
		}
		return { kind: 'jobs', ids };
	}
	const schema = nonEmptyString(response.schema) ?? '';
	const bundle = nonEmptyString(response.bundle) ?? '';
	if (bundle || schema.startsWith('coding.evidence/')) {
		return { kind: 'bundle', schema, bundle };
	}
	if (typeof response.state === 'string') return { kind: 'result' };
	return { kind: 'unknown' };
}

export type ConfirmationGate = (built: BuiltRequest, action: ActionEntry) => boolean | Promise<boolean>;

export type RunActionResult =
	| { status: 'needs_confirmation'; built: BuiltRequest }
	| { status: 'cancelled'; built: BuiltRequest }
	| { status: 'done'; built: BuiltRequest; result: unknown };

/**
 * Run the build -> (destructive confirmation) -> send pipeline. A destructive action without a
 * confirmation gate stops after building and returns `needs_confirmation`; a gate returning
 * false returns `cancelled`. Nothing is sent until the confirmation allows it.
 */
export async function runAction(
	action: ActionEntry,
	fields: Record<string, unknown>,
	gate?: ConfirmationGate,
): Promise<RunActionResult> {
	const built = await buildActionRequest(action.id, fields);
	if (action.destructive) {
		if (!gate) return { status: 'needs_confirmation', built };
		const allowed = await gate(built, action);
		if (!allowed) return { status: 'cancelled', built };
	}
	const result = await sendBuiltRequest(built);
	return { status: 'done', built, result };
}

export interface ConfirmationRow {
	label: string;
	value: string;
}

export interface ConfirmationDetails {
	actionId: string;
	actionTitle: string;
	method: string;
	path: string;
	endpoint: string;
	targets: ConfirmationRow[];
}

const KEY_LABELS: Record<string, string> = {
	repo: 'Repository',
	workspace_id: 'Workspace',
	path: 'Path',
	prefix: 'Path prefix',
	paths: 'Paths',
	body: 'Body text',
	title: 'Title',
	branch_prefix: 'Branch prefix',
	branch: 'Branch',
	ref: 'Ref',
	base: 'Base ref',
	from: 'From',
	to: 'To',
	commit_message: 'Commit message',
	description: 'Description',
	image: 'Image',
	argv: 'Command',
	root: 'Root',
	operation: 'Operation',
	id: 'Target id',
	name: 'Name',
	profile: 'Profile',
	include: 'Include',
	exclude: 'Exclude',
	languages: 'Languages',
	analyses: 'Analyses',
	packages: 'Packages',
};

const MAX_VALUE_LENGTH = 2000;

function isRecord(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === 'object' && !Array.isArray(value);
}

function formatScalar(value: unknown): string {
	const text = typeof value === 'string' ? value : String(value);
	return text.length > MAX_VALUE_LENGTH ? `${text.slice(0, MAX_VALUE_LENGTH)}…` : text;
}

function addRow(rows: ConfirmationRow[], seen: Map<string, number>, label: string, value: string): void {
	const cleaned = value.trim();
	if (!cleaned) return;
	const key = `${label}\u0000${cleaned}`;
	const existing = seen.get(key);
	if (existing !== undefined) {
		const row = rows[existing];
		if (row) row.value = cleaned;
		return;
	}
	seen.set(key, rows.length);
	rows.push({ label, value: cleaned });
}

function sourceRows(record: Record<string, unknown>): ConfirmationRow[] | null {
	if (typeof record.kind !== 'string') return null;
	if (record.kind === 'workspace' && typeof record.id === 'string') {
		return [{ label: 'Workspace', value: record.id }];
	}
	if (record.kind === 'upload' && typeof record.id === 'string') {
		return [{ label: 'Uploaded source', value: record.id }];
	}
	if (record.kind === 'git' && typeof record.url === 'string') {
		const rows: ConfirmationRow[] = [{ label: 'Git source', value: record.url }];
		if (typeof record.ref === 'string' && record.ref) rows.push({ label: 'Ref', value: record.ref });
		return rows;
	}
	if (record.kind === 'inline' && Array.isArray(record.files)) {
		const paths = record.files
			.map((file) => (isRecord(file) && typeof file.path === 'string' ? file.path : ''))
			.filter((path) => path.length > 0);
		return [
			{
				label: 'Inline files',
				value: paths.length > 0 ? paths.join(', ') : `${record.files.length} file(s)`,
			},
		];
	}
	return null;
}

function collectRows(value: unknown, rows: ConfirmationRow[], seen: Map<string, number>, depth = 0): void {
	if (depth > 8 || value === null || value === undefined) return;
	if (Array.isArray(value)) {
		for (const item of value) collectRows(item, rows, seen, depth + 1);
		return;
	}
	if (!isRecord(value)) return;
	const asSource = sourceRows(value);
	if (asSource) {
		for (const row of asSource) addRow(rows, seen, row.label, row.value);
		return;
	}
	if (typeof value.op === 'string') {
		const parts = [value.op];
		if (typeof value.path === 'string') parts.push(value.path);
		if (typeof value.from === 'string' && typeof value.to === 'string') {
			parts.push(`${value.from} → ${value.to}`);
		}
		addRow(rows, seen, 'Edit operation', parts.join(' '));
		return;
	}
	for (const [key, child] of Object.entries(value)) {
		if (key === 'kind') continue;
		const label = KEY_LABELS[key];
		if (typeof child === 'string' || typeof child === 'number' || typeof child === 'boolean') {
			if (label) addRow(rows, seen, label, formatScalar(child));
			continue;
		}
		if (Array.isArray(child)) {
			if (label && child.every((item) => typeof item !== 'object' || item === null)) {
				const joined = child.map((item) => formatScalar(item)).join(', ');
				addRow(rows, seen, label, joined);
			} else {
				collectRows(child, rows, seen, depth + 1);
			}
			continue;
		}
		if (isRecord(child)) collectRows(child, rows, seen, depth + 1);
	}
}

/** The exact action, endpoint and target values from the built body shown before sending. */
export function describeConfirmation(action: ActionEntry, built: BuiltRequest): ConfirmationDetails {
	const method = built.method.toUpperCase();
	const targets: ConfirmationRow[] = [];
	collectRows(built.body, targets, new Map());
	if (action.target.toLowerCase() === 'workspace') {
		for (const row of targets) {
			if (row.label === 'Target id') row.label = 'Workspace';
		}
	}
	if (targets.length === 0) {
		targets.push({ label: 'Request body', value: formatScalar(JSON.stringify(built.body ?? null)) });
	}
	return {
		actionId: action.id,
		actionTitle: action.title,
		method,
		path: built.path,
		endpoint: `${method} ${built.path}`,
		targets,
	};
}
