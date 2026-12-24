// Snippet-check view model: request shaping, defensive normalization of the
// `coding.snippet_check/1` response and the copyable `evaluate` request that runs tests through
// the existing evaluate job path. No secrets or server-only imports live here.

import { asNullableNumber, asNullableString, asString, fileLine, isRecord, records, textList } from './model';

export const SNIPPET_CHECK_SCHEMA = 'coding.snippet_check/1';

export type SnippetCheckMode = 'snippet' | 'file';

export interface SnippetCheckInput {
	id: string;
	path: string;
	code: string;
	mode: SnippetCheckMode;
}

export interface SnippetCheckIssue {
	kind: string;
	node_kind: string;
	rule: string;
	severity: string;
	line: number | null;
	column: number | null;
	end_line: number | null;
	end_column: number | null;
	message: string;
	path: string | null;
	name: string | null;
	reference_kind: string | null;
	module: string | null;
	suggestion: string | null;
	suggestions: string[];
	symbol: string | null;
	reason: string | null;
	confidence: string | null;
	location: string;
}

export interface SnippetCheckStatus {
	id: string;
	status: string;
	reason: string | null;
}

export interface SnippetExecutionStatus {
	status: string;
	reason: string | null;
	executed: boolean;
}

export interface SnippetTestExecutionHint {
	job_kind: string | null;
	route: string | null;
	changes: string | null;
	kind: string | null;
	note: string | null;
}

export interface SnippetCheckResult {
	schema: string;
	language: string | null;
	file: string | null;
	parsed: boolean;
	valid: boolean;
	status: string;
	verdict: string;
	checks: SnippetCheckStatus[];
	issues: SnippetCheckIssue[];
	issues_truncated: boolean;
	truncated: boolean;
	execution: SnippetExecutionStatus | null;
	test_execution: SnippetTestExecutionHint | null;
	digest: string | null;
}

/** The POST /api/jobs body that runs tests for a proposed snippet through the evaluate kind. */
export interface EvaluateRequest {
	kind: 'evaluate';
	input: {
		source: { kind: 'workspace'; id: string };
		evaluate: {
			kind: 'test';
			changes: { op: 'write'; path: string; text: string }[];
		};
	};
}

export interface SnippetCheckActionData {
	input: SnippetCheckInput;
	result: SnippetCheckResult | null;
	error: string | null;
	status: number | null;
	evaluate: EvaluateRequest | null;
}

function normalizeIssue(raw: Record<string, unknown>): SnippetCheckIssue {
	const path = asNullableString(raw.path);
	const line = asNullableNumber(raw.line);
	const suggestion = asNullableString(raw.suggestion);
	const suggestions = textList(raw.suggestions);
	if (suggestion && !suggestions.includes(suggestion)) suggestions.unshift(suggestion);
	return {
		kind: asString(raw.kind, 'issue'),
		node_kind: asString(raw.node_kind),
		rule: asString(raw.rule, asString(raw.node_kind, asString(raw.kind, 'issue'))),
		severity: asString(raw.severity, 'warning'),
		line,
		column: asNullableNumber(raw.column),
		end_line: asNullableNumber(raw.end_line),
		end_column: asNullableNumber(raw.end_column),
		message: asString(raw.message),
		path,
		name: asNullableString(raw.name),
		reference_kind: asNullableString(raw.reference_kind),
		module: asNullableString(raw.module),
		suggestion,
		suggestions,
		symbol: asNullableString(raw.symbol),
		reason: asNullableString(raw.reason),
		confidence: asNullableString(raw.confidence),
		location: path ? fileLine(path, line) : line !== null ? `line ${line}` : '—',
	};
}

function deriveVerdict(
	record: Record<string, unknown>,
	issues: SnippetCheckIssue[],
	checks: SnippetCheckStatus[],
): string {
	const explicit = asNullableString(record.verdict);
	if (explicit) return explicit;
	const status = asString(record.status, '').toLowerCase();
	if (['unsupported_language', 'empty', 'input_too_large'].includes(status)) return 'not_computed';
	if (issues.length > 0) return 'issues';
	if (record.valid === true) {
		return checks.length === 0 || checks.every((check) => check.status === 'computed')
			? 'valid'
			: 'unverified';
	}
	if (checks.length > 0 && checks.every((check) => check.status === 'not_computed')) {
		return 'not_computed';
	}
	return 'unverified';
}

/** Defensive normalization of a `coding.snippet_check/1` response. */
export function normalizeSnippetCheck(raw: unknown): SnippetCheckResult {
	const record = isRecord(raw) ? raw : {};
	const issues = records(record.issues).map(normalizeIssue);
	const checks: SnippetCheckStatus[] = records(record.checks).map((check) => ({
		id: asString(check.id, asString(check.name, 'check')),
		status: asString(check.status, 'unknown'),
		reason: asNullableString(check.reason),
	}));
	const executionRecord = isRecord(record.execution) ? record.execution : null;
	const hintRecord = isRecord(record.test_execution) ? record.test_execution : null;
	return {
		schema: asString(record.schema, SNIPPET_CHECK_SCHEMA),
		language: asNullableString(record.language),
		file: asNullableString(record.file),
		parsed: record.parsed === true,
		valid: record.valid === true,
		status: asString(record.status, 'unknown'),
		verdict: deriveVerdict(record, issues, checks),
		checks,
		issues,
		issues_truncated: record.issues_truncated === true,
		truncated: record.truncated === true,
		execution: executionRecord
			? {
					status: asString(executionRecord.status, 'not_computed'),
					reason: asNullableString(executionRecord.reason),
					executed: executionRecord.executed === true,
				}
			: null,
		test_execution: hintRecord
			? {
					job_kind: asNullableString(hintRecord.job_kind),
					route: asNullableString(hintRecord.route),
					changes: asNullableString(hintRecord.changes),
					kind: asNullableString(hintRecord.kind),
					note: asNullableString(hintRecord.note),
				}
			: null,
		digest: asNullableString(record.digest),
	};
}

/** The `/api/validation/snippet` request body; `mode` is sent only for `file`. */
export function buildSnippetCheckBody(input: SnippetCheckInput): Record<string, unknown> {
	const body: Record<string, unknown> = {
		id: input.id,
		path: input.path,
		code: input.code,
	};
	if (input.mode === 'file') body.mode = 'file';
	return body;
}

/**
 * A copyable `evaluate` job request (`POST /api/jobs`) that applies the snippet as the proposed
 * replacement file and runs the test plan in an ephemeral Pod copy. Snippet validation itself
 * never executes code.
 */
export function buildEvaluateRequest(input: {
	workspaceId: string;
	path: string;
	code: string;
}): EvaluateRequest {
	return {
		kind: 'evaluate',
		input: {
			source: { kind: 'workspace', id: input.workspaceId },
			evaluate: {
				kind: 'test',
				changes: [{ op: 'write', path: input.path, text: input.code }],
			},
		},
	};
}

export function snippetVerdictTone(verdict: string | null | undefined): 'ok' | 'warn' | 'err' | 'muted' {
	const value = (verdict ?? '').trim().toLowerCase();
	if (value === 'valid') return 'ok';
	if (value === 'issues') return 'err';
	if (value === 'unverified') return 'warn';
	return 'muted';
}
