// Pure model for the project Files workbench.
//
// Every request/response shape mirrors the real backend contracts in src/routes/workspaces.rs
// and src/workspace.rs (EditOp, TreeResponse, ReadResponse, Outline, DiffSummary, revisions,
// checkpoint, restore). Request structs there carry `deny_unknown_fields`, so builders here
// omit unset optional fields instead of sending nulls.
//
// Also holds the dependency-free pure logic covered by unit tests: tree flattening/filtering,
// line-range selection text and strict unified-diff/patch generation, EditOp construction,
// upload encoding and revision payloads.

import { ApiError } from '$lib/api/errors';
import type { ProjectRepo, WorkspaceMeta } from '$lib/api/types';

// ── Backend contract types ──────────────────────────────────────────────────

export interface TreeEntry {
	path: string;
	bytes: number;
	sha256: string;
	binary: boolean;
	executable: boolean;
	symlink: boolean;
	/** Git-style mode: `100644`, `100755` or `120000`. */
	mode: string;
}

export interface TreeRequest {
	id: string;
	prefix?: string;
	include?: string[];
	exclude?: string[];
	after?: string;
	limit?: number;
}

export interface TreeResponse {
	entries: TreeEntry[];
	truncated: boolean;
	next?: string;
}

export interface ReadRequest {
	id: string;
	path?: string;
	paths?: string[];
	start_line?: number;
	end_line?: number;
	revision?: number;
}

export interface ReadFile {
	path: string;
	sha256: string;
	size: number;
	binary: boolean;
	executable: boolean;
	symlink: boolean;
	encoding?: string;
	text?: string;
	data?: string;
	line_count?: number;
	start_line?: number;
	end_line?: number;
	truncated: boolean;
}

export interface ReadResponse {
	files: ReadFile[];
}

export interface BlobRequest {
	id: string;
	path: string;
	offset?: number;
	length?: number;
	revision?: number;
}

export interface BlobResponse {
	path: string;
	sha256: string;
	size: number;
	offset: number;
	length: number;
	encoding: string;
	data: string;
	truncated: boolean;
	next_offset?: number;
}

export interface SearchRequest {
	id: string;
	pattern: string;
	regex?: boolean;
	case_sensitive?: boolean;
	path_prefix?: string;
	include?: string[];
	exclude?: string[];
	context_lines?: number;
	max_results?: number;
}

export interface SearchHit {
	path: string;
	line: number;
	column: number;
	text: string;
	context?: string[];
}

export interface SearchResponse {
	hits: SearchHit[];
	files_searched: number;
	bytes_searched: number;
	truncated: boolean;
	/** Set when the result does not cover every file: why, and how to continue. */
	incomplete_reason?: 'max_results' | 'time_budget' | 'database_timeout' | 'busy' | 'line_too_long';
	lines_skipped?: number;
	files_remaining?: number;
	next_cursor?: string;
	hint?: string;
}

export interface SymbolsRequest {
	id: string;
	path?: string;
	paths?: string[];
	path_prefix?: string;
	include?: string[];
	exclude?: string[];
}

export interface OutlineSymbol {
	name: string;
	kind: string;
	path: string;
	start_line: number;
	end_line: number;
	parent?: string;
	signature: string;
}

export interface FileImports {
	path: string;
	imports: string[];
}

export interface UnsupportedFile {
	path: string;
	language: string;
}

export interface Outline {
	symbols: OutlineSymbol[];
	imports: FileImports[];
	unsupported?: UnsupportedFile[];
	files_parsed: number;
	files_skipped: number;
	truncated: boolean;
}

export type EditOp =
	| {
			op: 'write';
			path: string;
			text?: string;
			base64?: string;
			encoding?: 'base64' | 'gzip+base64';
			executable?: boolean;
	  }
	| { op: 'edit'; path: string; old_text: string; new_text: string; replace_all: boolean }
	| { op: 'patch'; path: string; diff: string }
	| { op: 'mkdir'; path: string }
	| { op: 'delete'; path: string }
	| { op: 'move'; from: string; to: string }
	| { op: 'copy'; from: string; to: string };

export interface OpOutcome {
	op: string;
	path: string;
	from?: string;
	sha256?: string;
	bytes?: number;
}

export interface ApplyRequest {
	id: string;
	expected_revision?: number;
	ops: EditOp[];
}

export interface ApplyResponse {
	id: string;
	revision: number;
	results: OpOutcome[];
}

export interface DiffRequest {
	id: string;
	paths?: string[];
}

export interface DiffSummary {
	files_changed: number;
	insertions: number;
	deletions: number;
	added: string[];
	modified: string[];
	removed: string[];
	diff: string;
	truncated: boolean;
}

/**
 * `POST /api/git/diff` request (src/git/state.rs `GitDiffRequest`). This is the route that
 * compares two recorded workspace revisions: `mode: "revisions"` with `from_revision` and
 * `to_revision`. (`POST /api/workspaces/diff` only takes `id` and `paths` and always compares the
 * current tree with the creation snapshot, revision 0.)
 */
export interface RevisionDiffRequest {
	workspace_id: string;
	branch?: string;
	mode?: 'working' | 'base' | 'revisions';
	from_revision?: number;
	to_revision?: number;
	paths?: string[];
}

export interface RevisionDiffResponse {
	workspace_id: string;
	branch: string;
	mode: string;
	from_revision: number | null;
	to_revision: number | null;
	head_commit?: Record<string, unknown> | null;
	base_repo?: string | null;
	base_ref?: string | null;
	base_commit?: string | null;
	summary: DiffSummary;
}

export interface WorkspaceRevision {
	revision: number;
	label?: string;
	cause: string;
	files: number;
	bytes: number;
	created_at: string;
}

export interface RevisionsRequest {
	id: string;
	limit?: number;
	after?: number;
}

export interface WorkspaceRevisionsPage {
	revisions: WorkspaceRevision[];
	next?: number;
}

export interface CheckpointWorkspaceRequest {
	id: string;
	revision?: number;
	label: string;
}

export interface CheckpointWorkspaceResponse {
	id: string;
	revision: number;
	label: string;
	cause: string;
	created_at: string;
}

export interface RestoreWorkspaceRequest {
	id: string;
	paths?: string[];
	expected_revision?: number;
	revision?: number;
}

export interface RestoreWorkspaceResponse {
	id: string;
	revision: number;
	restored: number;
	deleted: number;
	changed: boolean;
}

export type { WorkspaceMeta };

/** Single-file cap mirrored from src/limits.rs (`MAX_FILE_BYTES`). */
export const MAX_WORKSPACE_FILE_BYTES = 32 * 1024 * 1024;
/** Per-read text cap mirrored from `MAX_READ_FILE_BYTES` in src/workspace.rs. */
export const MAX_READ_FILE_BYTES = 512 * 1024;

// ── Query/URL helpers ───────────────────────────────────────────────────────

/** Choose the workspace from `?workspace=` when it belongs to the project, else the first repo. */
export function selectInitialWorkspace(
	repos: readonly ProjectRepo[],
	requested: string | null | undefined,
): string | null {
	if (requested && repos.some((repo) => repo.workspace_id === requested)) return requested;
	return repos[0]?.workspace_id ?? null;
}

/** Deep-link URL for the files tab; `path` is only included when a workspace is selected. */
export function filesUrl(projectId: string, workspaceId: string | null, path: string | null): string {
	const base = `/projects/${encodeURIComponent(projectId)}/files`;
	const query: string[] = [];
	if (workspaceId) query.push(`workspace=${encodeURIComponent(workspaceId)}`);
	if (workspaceId && path) query.push(`path=${encodeURIComponent(path)}`);
	return query.length > 0 ? `${base}?${query.join('&')}` : base;
}

// ── Request builders ────────────────────────────────────────────────────────

export function buildTreeRequest(
	id: string,
	opts: { prefix?: string; include?: string[]; exclude?: string[]; after?: string; limit?: number } = {},
): TreeRequest {
	const req: TreeRequest = { id };
	if (opts.prefix) req.prefix = opts.prefix;
	if (opts.include && opts.include.length > 0) req.include = [...opts.include];
	if (opts.exclude && opts.exclude.length > 0) req.exclude = [...opts.exclude];
	if (opts.after) req.after = opts.after;
	if (opts.limit !== undefined) req.limit = opts.limit;
	return req;
}

export function buildReadRequest(id: string, path: string, revision?: number): ReadRequest {
	const request: ReadRequest = { id, path };
	if (revision !== undefined) request.revision = revision;
	return request;
}

export function buildSearchRequest(
	id: string,
	pattern: string,
	opts: {
		regex?: boolean;
		caseSensitive?: boolean;
		pathPrefix?: string;
		include?: string[];
		exclude?: string[];
		contextLines?: number;
		maxResults?: number;
	} = {},
): SearchRequest {
	const req: SearchRequest = { id, pattern };
	if (opts.regex) req.regex = true;
	if (opts.caseSensitive !== undefined) req.case_sensitive = opts.caseSensitive;
	if (opts.pathPrefix) req.path_prefix = opts.pathPrefix;
	if (opts.include && opts.include.length > 0) req.include = [...opts.include];
	if (opts.exclude && opts.exclude.length > 0) req.exclude = [...opts.exclude];
	if (opts.contextLines !== undefined) req.context_lines = opts.contextLines;
	if (opts.maxResults !== undefined) req.max_results = opts.maxResults;
	return req;
}

export function buildSymbolsRequest(id: string, path?: string): SymbolsRequest {
	const req: SymbolsRequest = { id };
	if (path) req.path = path;
	return req;
}

export function buildApplyRequest(
	id: string,
	expectedRevision: number | null | undefined,
	ops: EditOp[],
): ApplyRequest {
	const req: ApplyRequest = { id, ops: [...ops] };
	if (expectedRevision !== null && expectedRevision !== undefined) {
		req.expected_revision = expectedRevision;
	}
	return req;
}

export function buildDiffRequest(id: string, paths: readonly string[] = []): DiffRequest {
	const req: DiffRequest = { id };
	if (paths.length > 0) req.paths = [...paths];
	return req;
}

export function buildRevisionsRequest(
	id: string,
	opts: { limit?: number; after?: number } = {},
): RevisionsRequest {
	const req: RevisionsRequest = { id };
	if (opts.limit !== undefined) req.limit = opts.limit;
	if (opts.after !== undefined) req.after = opts.after;
	return req;
}

export interface RequestBuild<T> {
	ok: boolean;
	errors: string[];
	request: T | null;
}

/** Validate a checkpoint label exactly as the backend does (trimmed, 1..=200 bytes, no control chars). */
export function validateCheckpointLabel(raw: string): string | null {
	const label = raw.trim();
	if (label.length === 0) return 'Checkpoint label is required.';
	if (utf8Length(label) > 200) return 'Checkpoint label must be at most 200 characters.';
	if (/[\u0000-\u001f\u007f]/.test(label)) {
		return 'Checkpoint label must not contain control characters.';
	}
	return null;
}

export function buildCheckpointRequest(
	id: string,
	rawLabel: string,
	revision?: number,
): RequestBuild<CheckpointWorkspaceRequest> {
	const error = validateCheckpointLabel(rawLabel);
	const errors: string[] = [];
	if (!id) errors.push('A workspace is required to save a checkpoint.');
	if (error) errors.push(error);
	if (revision !== undefined && (!Number.isInteger(revision) || revision < 0)) {
		errors.push('Checkpoint revision must be a non-negative integer.');
	}
	if (errors.length > 0) return { ok: false, errors, request: null };
	const request: CheckpointWorkspaceRequest = { id, label: rawLabel.trim() };
	if (revision !== undefined) request.revision = revision;
	return { ok: true, errors: [], request };
}

export function buildRestoreRequest(
	id: string,
	opts: { revision?: number; expectedRevision?: number; paths?: readonly string[] } = {},
): RequestBuild<RestoreWorkspaceRequest> {
	const errors: string[] = [];
	if (!id) errors.push('A workspace is required to restore.');
	if (opts.revision !== undefined && (!Number.isInteger(opts.revision) || opts.revision < 0)) {
		errors.push('Restore revision must be a non-negative integer (0 is the base snapshot).');
	}
	if (
		opts.expectedRevision !== undefined &&
		(!Number.isInteger(opts.expectedRevision) || opts.expectedRevision < 0)
	) {
		errors.push('Expected revision must be a non-negative integer.');
	}
	const paths: string[] = [];
	for (const path of opts.paths ?? []) {
		const error = validateWorkspacePath(path);
		if (error) errors.push(error);
		else paths.push(path);
	}
	if (errors.length > 0) return { ok: false, errors, request: null };
	const request: RestoreWorkspaceRequest = { id };
	if (paths.length > 0) request.paths = paths;
	if (opts.expectedRevision !== undefined) request.expected_revision = opts.expectedRevision;
	if (opts.revision !== undefined) request.revision = opts.revision;
	return { ok: true, errors: [], request };
}

/** Parse a whole non-negative number (revision, offset, length); blank or malformed -> null. */
export function parseNonNegativeInt(raw: string | number | null | undefined): number | null {
	if (raw === null || raw === undefined) return null;
	if (typeof raw === 'number') {
		return Number.isSafeInteger(raw) && raw >= 0 ? raw : null;
	}
	const trimmed = raw.trim();
	if (!/^\d+$/.test(trimmed)) return null;
	const value = Number(trimmed);
	return Number.isSafeInteger(value) ? value : null;
}

/** Split a comma/newline-separated exact-path filter into trimmed, non-empty paths. */
export function splitPathList(raw: string): string[] {
	return raw
		.split(/[\n,]+/)
		.map((entry) => entry.trim())
		.filter((entry) => entry.length > 0);
}

export interface RevisionPair {
	from: number;
	to: number;
}

/** Page size and hard page cap when loading a workspace's revision history (oldest-first API). */
export const REVISION_PAGE_LIMIT = 200;
export const MAX_REVISION_LIST_PAGES = 10;
/** Page size for the Files history revision table. */
export const HISTORY_REVISION_PAGE_LIMIT = 50;

/**
 * First `after` cursor for the tail window ending at `currentRevision`. The service lists
 * revisions ascending (strictly greater than `after`), so anchoring near the current revision
 * fetches the latest page directly instead of the oldest one. When `currentRevision` equals
 * `limit`, the cursor is `0` (strictly greater than 0) so the current revision is included.
 */
export function latestRevisionsAfter(
	currentRevision: number | null,
	limit = REVISION_PAGE_LIMIT,
): number | undefined {
	if (
		currentRevision === null ||
		!Number.isSafeInteger(currentRevision) ||
		currentRevision < 0 ||
		!Number.isSafeInteger(limit) ||
		limit <= 0
	) {
		return undefined;
	}
	if (currentRevision < limit) return undefined;
	return currentRevision - limit;
}

/**
 * `after` cursor for the page of revisions immediately older than `oldestRevision` (ascending
 * API, strictly greater than `after`). Returns `undefined` when the base page should be
 * requested (all revisions older than `oldestRevision` fit in one `limit`-sized page from 0).
 *
 * With contiguous revisions this fetches the `limit` revisions ending at `oldestRevision - 1`:
 * e.g. `oldestRevision = 401`, `limit = 50` -> `after = 350` -> revisions 351..400. When
 * `oldestRevision = 51` the cursor is 0 so revision 0 stays for the next page instead of being
 * skipped.
 */
export function olderRevisionsAfter(oldestRevision: number, limit: number): number | undefined {
	if (!Number.isSafeInteger(oldestRevision) || oldestRevision <= 0) return undefined;
	if (!Number.isSafeInteger(limit) || limit <= 0) return undefined;
	if (oldestRevision <= limit) return undefined;
	return oldestRevision - limit - 1;
}

/**
 * Default comparison pair: the revision before `currentRevision` (or 0) against current. When the
 * loaded revision list was truncated before the newest revisions, the listed predecessor can be
 * far below `to` (for example 199 when the workspace is at 450); the real previous revision is
 * `to - 1` (recorded revisions are contiguous), so compare that instead of skipping the gap.
 */
export function defaultRevisionPair(
	revisions: readonly WorkspaceRevision[],
	currentRevision: number | null,
	opts: { truncated?: boolean } = {},
): RevisionPair {
	const sorted = revisions.map((entry) => entry.revision).sort((a, b) => a - b);
	const to =
		currentRevision !== null && currentRevision >= 0 ? currentRevision : (sorted[sorted.length - 1] ?? 0);
	const lower = sorted.filter((revision) => revision < to);
	let from = lower.length > 0 ? (lower[lower.length - 1] ?? 0) : 0;
	if (opts.truncated && to > 0 && from < to - 1) from = to - 1;
	return { from, to };
}

/**
 * Build the `POST /api/git/diff` request for revision-vs-revision comparison. The exact request
 * struct (`GitDiffRequest`) has `deny_unknown_fields`, uses `workspace_id` (not `id`) and selects
 * revision mode with `mode: "revisions"`, `from_revision` and `to_revision`.
 */
export function buildRevisionDiffRequest(
	id: string,
	fromRaw: string | number | null | undefined,
	toRaw: string | number | null | undefined,
	paths: readonly string[] = [],
): RequestBuild<RevisionDiffRequest> {
	const errors: string[] = [];
	if (!id) errors.push('A workspace is required to compare revisions.');
	const from = parseNonNegativeInt(fromRaw);
	const to = parseNonNegativeInt(toRaw);
	if (from === null) errors.push('Enter a non-negative whole revision for the from side.');
	if (to === null) errors.push('Enter a non-negative whole revision for the to side.');
	const cleanPaths: string[] = [];
	for (const raw of paths) {
		const path = raw.trim();
		if (!path) continue;
		const pathError = validateWorkspacePath(path);
		if (pathError) errors.push(`Path filter ${path}: ${pathError}`);
		else if (!cleanPaths.includes(path)) cleanPaths.push(path);
	}
	if (errors.length > 0 || from === null || to === null) {
		return { ok: false, errors, request: null };
	}
	const request: RevisionDiffRequest = {
		workspace_id: id,
		mode: 'revisions',
		from_revision: from,
		to_revision: to,
	};
	if (cleanPaths.length > 0) request.paths = cleanPaths;
	return { ok: true, errors: [], request };
}

/**
 * Build a `POST /api/workspaces/blob` request (src/routes/workspaces.rs `BlobRequest`):
 * `id`, `path`, optional `offset` (default 0), `length` (default 512 KiB, max 32 MiB) and
 * `revision` (read the recorded revision's bytes; omitted reads the current tree).
 */
export function buildBlobRequest(
	id: string,
	path: string,
	opts: {
		offset?: string | number | null;
		length?: string | number | null;
		revision?: string | number | null;
	} = {},
): RequestBuild<BlobRequest> {
	const errors: string[] = [];
	if (!id) errors.push('A workspace is required to read a blob.');
	const pathError = validateWorkspacePath(path);
	if (pathError) errors.push(pathError);
	const request: BlobRequest = { id, path };
	if (opts.revision !== undefined && opts.revision !== null && opts.revision !== '') {
		const revision = parseNonNegativeInt(opts.revision);
		if (revision === null) errors.push('Revision must be a non-negative whole number.');
		else request.revision = revision;
	}
	if (opts.offset !== undefined && opts.offset !== null && opts.offset !== '') {
		const offset = parseNonNegativeInt(opts.offset);
		if (offset === null) errors.push('Offset must be a non-negative whole number of bytes.');
		else request.offset = offset;
	}
	if (opts.length !== undefined && opts.length !== null && opts.length !== '') {
		const length = parseNonNegativeInt(opts.length);
		if (length === null || length === 0) {
			errors.push(
				`Chunk length must be a whole number between 1 and ${MAX_WORKSPACE_FILE_BYTES.toLocaleString('en-GB')} bytes.`,
			);
		} else if (length > MAX_WORKSPACE_FILE_BYTES) {
			errors.push(
				`Chunk length must be at most the ${MAX_WORKSPACE_FILE_BYTES.toLocaleString('en-GB')}-byte single-file cap.`,
			);
		} else {
			request.length = length;
		}
	}
	if (errors.length > 0) return { ok: false, errors, request: null };
	return { ok: true, errors: [], request };
}

// ── Path validation & whole-file EditOp construction ────────────────────────

const encoder = new TextEncoder();

function utf8Length(text: string): number {
	return encoder.encode(text).length;
}

/** Mirror of `validate_path` in src/workspace.rs: relative POSIX path, 1..=512 bytes. */
export function validateWorkspacePath(path: string): string | null {
	if (typeof path !== 'string' || path.length === 0) return 'Path is required.';
	if (utf8Length(path) > 512) return 'Path must be at most 512 bytes.';
	if (path.includes('\0')) return 'Path must not contain NUL characters.';
	if (path.startsWith('/') || path.includes('\\') || path.endsWith('/')) {
		return 'Path must be a relative path with forward slashes, not starting or ending with "/" and without backslashes.';
	}
	for (const part of path.split('/')) {
		if (part.length === 0 || part === '.' || part === '..') {
			return 'Path segments must not be empty, "." or "..".';
		}
	}
	return null;
}

export interface OpBuild {
	ok: boolean;
	errors: string[];
	op: EditOp | null;
}

function failedOp(errors: string[]): OpBuild {
	return { ok: false, errors, op: null };
}

export function buildWriteTextOp(path: string, text: string, executable?: boolean): OpBuild {
	const error = validateWorkspacePath(path);
	if (error) return failedOp([error]);
	const op: EditOp = { op: 'write', path, text };
	// Only send `executable` when marking a file executable: the backend preserves the prior bit
	// when the field is omitted and clears it when `false` is sent explicitly.
	if (executable) op.executable = true;
	return { ok: true, errors: [], op };
}

export function buildWriteBase64Op(path: string, base64: string, executable?: boolean): OpBuild {
	const error = validateWorkspacePath(path);
	if (error) return failedOp([error]);
	const op: EditOp = { op: 'write', path, base64 };
	if (executable !== undefined) op.executable = executable;
	return { ok: true, errors: [], op };
}

/** Write op for a `gzip+base64` payload (the encoding job `result.files[]` uses). */
export function buildWriteGzipBase64Op(path: string, base64: string, executable?: boolean): OpBuild {
	const error = validateWorkspacePath(path);
	if (error) return failedOp([error]);
	const op: EditOp = { op: 'write', path, base64, encoding: 'gzip+base64' };
	if (executable) op.executable = true;
	return { ok: true, errors: [], op };
}

/** Ensure a directory prefix exists. Workspace directories are implicit in file paths. */
export function buildMkdirOp(path: string): OpBuild {
	const error = validateWorkspacePath(path);
	if (error) return failedOp([error]);
	return { ok: true, errors: [], op: { op: 'mkdir', path } };
}

/**
 * The nearest existing file that blocks creating a directory at `path` (a file cannot also be a
 * directory prefix). Returns its path, or null when no ancestor is a file.
 */
export function findBlockingFileAncestor(entries: readonly TreeEntry[], path: string): string | null {
	const parts = path.split('/');
	let prefix = '';
	for (let i = 0; i < parts.length - 1; i += 1) {
		const part = parts[i] ?? '';
		prefix = prefix ? `${prefix}/${part}` : part;
		if (entries.some((entry) => entry.path === prefix)) return prefix;
	}
	return null;
}

export function buildDeleteOp(path: string): OpBuild {
	const error = validateWorkspacePath(path);
	if (error) return failedOp([error]);
	return { ok: true, errors: [], op: { op: 'delete', path } };
}

export function buildCopyOp(from: string, to: string): OpBuild {
	const errors: string[] = [];
	const fromError = validateWorkspacePath(from);
	if (fromError) errors.push(`Source: ${fromError}`);
	const toError = validateWorkspacePath(to);
	if (toError) errors.push(`Destination: ${toError}`);
	if (errors.length === 0 && from === to) errors.push('Source and destination are the same path.');
	if (errors.length > 0) return failedOp(errors);
	return { ok: true, errors: [], op: { op: 'copy', from, to } };
}

export function buildMoveOp(from: string, to: string): OpBuild {
	const errors: string[] = [];
	const fromError = validateWorkspacePath(from);
	if (fromError) errors.push(`Source: ${fromError}`);
	const toError = validateWorkspacePath(to);
	if (toError) errors.push(`Destination: ${toError}`);
	if (errors.length === 0 && from === to) errors.push('Source and destination are the same path.');
	if (errors.length > 0) return failedOp(errors);
	return { ok: true, errors: [], op: { op: 'move', from, to } };
}

// ── Upload encoding (mirrors is_binary in src/workspace.rs) ─────────────────

export function bytesToBase64(bytes: Uint8Array): string {
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
	let out = '';
	for (let i = 0; i < bytes.length; i += 3) {
		const a = bytes[i] ?? 0;
		const b = bytes[i + 1] ?? 0;
		const c = bytes[i + 2] ?? 0;
		const triple = (a << 16) | (b << 8) | c;
		out += alphabet[(triple >> 18) & 63];
		out += alphabet[(triple >> 12) & 63];
		out += i + 1 < bytes.length ? alphabet[(triple >> 6) & 63] : '=';
		out += i + 2 < bytes.length ? alphabet[triple & 63] : '=';
	}
	return out;
}

/** A NUL in the first 8 KiB, or bytes that are not valid UTF-8. */
export function isProbablyBinary(bytes: Uint8Array): boolean {
	const head = bytes.subarray(0, Math.min(bytes.length, 8192));
	for (const byte of head) if (byte === 0) return true;
	try {
		new TextDecoder('utf-8', { fatal: true }).decode(bytes);
		return false;
	} catch {
		return true;
	}
}

export type UploadEncoding = 'auto' | 'base64' | 'gzip+base64';

export interface UploadOpBuild extends OpBuild {
	binary?: boolean;
	bytes?: number;
	encoding?: 'utf-8' | 'base64' | 'gzip+base64';
}

export interface UploadEncodeOptions {
	/** `auto` (UTF-8 text when valid, else raw base64) or `base64` (always raw base64 bytes). */
	encoding?: 'auto' | 'base64';
	/** Mark the written file executable (omitted when false so an existing bit is preserved). */
	executable?: boolean;
}

/** Encode an uploaded file as a write op: UTF-8 text when valid, else base64 bytes. */
export function encodeUploadOp(
	path: string,
	bytes: Uint8Array,
	opts: UploadEncodeOptions = {},
): UploadOpBuild {
	const pathError = validateWorkspacePath(path);
	if (pathError) return failedOp([pathError]);
	if (bytes.length > MAX_WORKSPACE_FILE_BYTES) {
		return failedOp([
			`File is ${bytes.length.toLocaleString('en-GB')} bytes, over the ${MAX_WORKSPACE_FILE_BYTES.toLocaleString('en-GB')}-byte single-file cap.`,
		]);
	}
	const binary = isProbablyBinary(bytes);
	if (binary || opts.encoding === 'base64') {
		const op: EditOp = { op: 'write', path, base64: bytesToBase64(bytes) };
		if (opts.executable) op.executable = true;
		return {
			ok: true,
			errors: [],
			op,
			binary,
			bytes: bytes.length,
			encoding: 'base64',
		};
	}
	const op: EditOp = { op: 'write', path, text: new TextDecoder().decode(bytes) };
	if (opts.executable) op.executable = true;
	return {
		ok: true,
		errors: [],
		op,
		binary: false,
		bytes: bytes.length,
		encoding: 'utf-8',
	};
}

/** Concatenate byte chunks (used for multi-chunk blob previews and gzip output). */
export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
	let total = 0;
	for (const part of parts) total += part.length;
	const out = new Uint8Array(total);
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

/** Gzip-compress bytes with the browser/Node `CompressionStream('gzip')` API. */
export async function gzipCompress(bytes: Uint8Array): Promise<Uint8Array> {
	const Ctor = (globalThis as { CompressionStream?: typeof CompressionStream }).CompressionStream;
	if (typeof Ctor !== 'function') {
		throw new Error(
			'This runtime does not expose CompressionStream; choose base64 or automatic encoding instead.',
		);
	}
	const stream = new Ctor('gzip');
	const writer = stream.writable.getWriter();
	const writeDone = writer.write(new Uint8Array(bytes)).then(() => writer.close());
	const reader = stream.readable.getReader();
	const chunks: Uint8Array[] = [];
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		if (value) chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
	}
	await writeDone;
	return concatBytes(chunks);
}

/**
 * Encode an uploaded file as a `gzip+base64` write op (the encoding job `result.files[]` uses).
 * The original byte size is checked against the single-file cap (the backend also bounds the
 * decompressed size).
 */
export async function encodeUploadGzipOp(
	path: string,
	bytes: Uint8Array,
	opts: { executable?: boolean } = {},
): Promise<UploadOpBuild> {
	const pathError = validateWorkspacePath(path);
	if (pathError) return failedOp([pathError]);
	if (bytes.length > MAX_WORKSPACE_FILE_BYTES) {
		return failedOp([
			`File is ${bytes.length.toLocaleString('en-GB')} bytes, over the ${MAX_WORKSPACE_FILE_BYTES.toLocaleString('en-GB')}-byte single-file cap.`,
		]);
	}
	try {
		const compressed = await gzipCompress(bytes);
		const built = buildWriteGzipBase64Op(path, bytesToBase64(compressed), opts.executable);
		if (!built.ok || !built.op) return failedOp(built.errors);
		return {
			ok: true,
			errors: [],
			op: built.op,
			binary: isProbablyBinary(bytes),
			bytes: bytes.length,
			encoding: 'gzip+base64',
		};
	} catch (error) {
		const message = error instanceof Error ? error.message.trim() : '';
		return failedOp([message || 'Could not gzip-compress the file.']);
	}
}

// ── Blob decoding and preview (mirrors src/workspace.rs base64_decode / is_binary) ──

const B64_VALUE: Record<string, number> = {};
{
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
	for (let i = 0; i < alphabet.length; i += 1) B64_VALUE[alphabet[i] ?? ''] = i;
}

/** Decode standard padded base64; null when the text is not valid base64. */
export function base64ToBytes(encoded: string): Uint8Array | null {
	if (encoded.length === 0) return new Uint8Array(0);
	if (encoded.length % 4 !== 0) return null;
	const out: number[] = [];
	for (let i = 0; i < encoded.length; i += 4) {
		const last = encoded[i + 3];
		const third = encoded[i + 2];
		let pad = 0;
		if (last === '=') pad = third === '=' ? 2 : 1;
		else if (third === '=') return null;
		if (pad > 0 && i + 4 !== encoded.length) return null;
		let triple = 0;
		for (let k = 0; k < 4; k += 1) {
			const ch = encoded[i + k] ?? '';
			if (ch === '=') {
				if (k < 4 - pad) return null;
				triple <<= 6;
				continue;
			}
			const value = B64_VALUE[ch];
			if (value === undefined) return null;
			triple = (triple << 6) | value;
		}
		out.push((triple >> 16) & 0xff);
		if (pad < 2) out.push((triple >> 8) & 0xff);
		if (pad < 1) out.push(triple & 0xff);
	}
	return Uint8Array.from(out);
}

export interface BlobPreview {
	kind: 'empty' | 'text' | 'binary';
	text: string;
	hex: string;
	bytes: number;
	previewTruncated: boolean;
}

/** Human-readable preview of decoded blob bytes: UTF-8 text when valid, else a hex head. */
export function describeBlobBytes(
	bytes: Uint8Array,
	opts: { maxTextChars?: number; maxHexBytes?: number } = {},
): BlobPreview {
	const maxTextChars = opts.maxTextChars ?? 8000;
	const maxHexBytes = opts.maxHexBytes ?? 128;
	if (bytes.length === 0) {
		return { kind: 'empty', text: '', hex: '', bytes: 0, previewTruncated: false };
	}
	if (isProbablyBinary(bytes)) {
		const head = bytes.subarray(0, Math.min(bytes.length, maxHexBytes));
		const hex = [...head].map((byte) => byte.toString(16).padStart(2, '0')).join(' ');
		return {
			kind: 'binary',
			text: '',
			hex: bytes.length > maxHexBytes ? `${hex} …` : hex,
			bytes: bytes.length,
			previewTruncated: bytes.length > maxHexBytes,
		};
	}
	const decoded = new TextDecoder().decode(bytes);
	const chars = [...decoded];
	const previewTruncated = chars.length > maxTextChars;
	const text = previewTruncated
		? `${chars.slice(0, maxTextChars).join('')}\n… (preview truncated; ${bytes.length.toLocaleString('en-GB')} bytes loaded)`
		: decoded;
	return { kind: 'text', text, hex: '', bytes: bytes.length, previewTruncated };
}

/**
 * Classify a path against a diff summary produced by diffing revision `from` (base) to a later
 * revision `to` (head): `added` means absent at `from`, `removed` means absent at `to`.
 */
export function diffPathStatus(
	summary: Pick<DiffSummary, 'added' | 'modified' | 'removed'>,
	path: string,
): 'added' | 'modified' | 'removed' | 'unchanged' {
	if (summary.added.includes(path)) return 'added';
	if (summary.modified.includes(path)) return 'modified';
	if (summary.removed.includes(path)) return 'removed';
	return 'unchanged';
}

// ── Tree flattening / filtering ─────────────────────────────────────────────

export interface TreeRow {
	kind: 'dir' | 'file';
	path: string;
	name: string;
	depth: number;
	entry?: TreeEntry;
	childCount?: number;
}

/** Case-insensitive path-substring filter; blank query returns all entries unchanged. */
export function filterTreeEntries(entries: readonly TreeEntry[], query: string): TreeEntry[] {
	const needle = query.trim().toLowerCase();
	if (!needle) return [...entries];
	return entries.filter((entry) => entry.path.toLowerCase().includes(needle));
}

interface DirNode {
	path: string;
	name: string;
	dirs: Map<string, DirNode>;
	files: Map<string, TreeEntry>;
	fileCount: number;
}

function newDir(path: string, name: string): DirNode {
	return { path, name, dirs: new Map(), files: new Map(), fileCount: 0 };
}

/**
 * Flatten the workspace tree into visible rows. With a path filter the matching files are
 * shown as a flat list; otherwise directories precede files at each level and only directories
 * in `expanded` reveal their children. Sorted for stable rendering.
 */
export function treeRows(
	entries: readonly TreeEntry[],
	expanded: ReadonlySet<string>,
	pathFilter = '',
): TreeRow[] {
	const needle = pathFilter.trim();
	if (needle) {
		return filterTreeEntries(entries, needle)
			.sort((a, b) => a.path.localeCompare(b.path))
			.map((entry) => ({
				kind: 'file' as const,
				path: entry.path,
				name: entry.path,
				depth: 0,
				entry,
			}));
	}
	const root = newDir('', '');
	for (const entry of entries) {
		const parts = entry.path.split('/');
		if (parts.length === 0) continue;
		let node = root;
		let prefix = '';
		for (let i = 0; i < parts.length - 1; i += 1) {
			const part = parts[i] ?? '';
			prefix = prefix ? `${prefix}/${part}` : part;
			let child = node.dirs.get(part);
			if (!child) {
				child = newDir(prefix, part);
				node.dirs.set(part, child);
			}
			child.fileCount += 1;
			node = child;
		}
		const fileName = parts[parts.length - 1] ?? '';
		if (!node.files.has(entry.path)) node.files.set(entry.path, entry);
	}
	const rows: TreeRow[] = [];
	function walk(node: DirNode, depth: number): void {
		const dirs = [...node.dirs.values()].sort((a, b) => a.name.localeCompare(b.name));
		const files = [...node.files.values()].sort((a, b) => a.path.localeCompare(b.path));
		for (const dir of dirs) {
			rows.push({
				kind: 'dir',
				path: dir.path,
				name: dir.name,
				depth,
				childCount: dir.fileCount,
			});
			if (expanded.has(dir.path)) walk(dir, depth + 1);
		}
		for (const file of files) {
			rows.push({
				kind: 'file',
				path: file.path,
				name: file.path.slice(file.path.lastIndexOf('/') + 1),
				depth,
				entry: file,
			});
		}
	}
	walk(root, 0);
	return rows;
}

/** Whether `path` is a file, an implicit directory prefix, or absent from the tree. */
export function pathKind(entries: readonly TreeEntry[], path: string): 'file' | 'dir' | 'missing' {
	if (entries.some((entry) => entry.path === path)) return 'file';
	const prefix = `${path}/`;
	if (entries.some((entry) => entry.path.startsWith(prefix))) return 'dir';
	return 'missing';
}

/** Count the files beneath a directory prefix (0 when none). */
export function descendantCount(entries: readonly TreeEntry[], path: string): number {
	const prefix = `${path}/`;
	let count = 0;
	for (const entry of entries) if (entry.path.startsWith(prefix)) count += 1;
	return count;
}

// ── Line model & strict unified diff / patch generation ─────────────────────

export interface TextFileLines {
	lines: string[];
	trailingNewline: boolean;
}

/** Split like the backend's `split_lines`: `\n` separated, final empty split popped. */
export function splitTextLines(text: string): TextFileLines {
	if (text === '') return { lines: [], trailingNewline: false };
	const lines = text.split('\n');
	let trailingNewline = false;
	if (text.endsWith('\n')) {
		trailingNewline = true;
		lines.pop();
	}
	return { lines, trailingNewline };
}

export function joinTextLines(lines: readonly string[], trailingNewline: boolean): string {
	if (lines.length === 0) return '';
	return lines.join('\n') + (trailingNewline ? '\n' : '');
}

export function validateLineRange(lineCount: number, startLine: number, endLine: number): string | null {
	if (lineCount === 0) return 'The file is empty; there are no lines to select.';
	if (!Number.isInteger(startLine) || !Number.isInteger(endLine)) {
		return 'Line numbers must be whole numbers.';
	}
	if (startLine < 1 || endLine < 1) return 'Line numbers start at 1.';
	if (startLine > lineCount || endLine > lineCount) {
		return `The file has ${lineCount} line${lineCount === 1 ? '' : 's'}; the range must stay within 1–${lineCount}.`;
	}
	if (startLine > endLine) return 'The start line must not be after the end line.';
	return null;
}

/** Byte offsets of a 1-based inclusive line range in `text`. */
export function locateLineSegment(
	text: string,
	startLine: number,
	endLine: number,
): { start: number; end: number; segment: string } | null {
	const { lines, trailingNewline } = splitTextLines(text);
	if (validateLineRange(lines.length, startLine, endLine) !== null) return null;
	let cursor = 0;
	let segStart = 0;
	let segEnd = 0;
	for (let i = 0; i < lines.length; i += 1) {
		const line = lines[i] ?? '';
		const lineStart = cursor;
		const lineEnd = cursor + line.length;
		const hasNewline = i < lines.length - 1 || trailingNewline;
		if (i + 1 === startLine) segStart = lineStart;
		if (i + 1 === endLine) {
			segEnd = hasNewline ? lineEnd + 1 : lineEnd;
			break;
		}
		cursor = hasNewline ? lineEnd + 1 : lineEnd;
	}
	return { start: segStart, end: segEnd, segment: text.slice(segStart, segEnd) };
}

/** Exact selected segment, including its trailing newline when the file has one there. */
export function lineRangeSegment(text: string, startLine: number, endLine: number): string {
	return locateLineSegment(text, startLine, endLine)?.segment ?? '';
}

/**
 * Replacement text for a selected segment. The selected segment's trailing newline (if any) is
 * preserved for non-empty replacements so replacing one line does not join it to the next.
 */
export function replacementSegment(replacementText: string, oldSegment: string): string {
	const { lines } = splitTextLines(replacementText);
	if (lines.length === 0) return '';
	const joined = lines.join('\n');
	return oldSegment.endsWith('\n') ? `${joined}\n` : joined;
}

/** Replace lines `startLine..=endLine` (1-based inclusive) with `replacementText`. */
export function replaceLineRange(
	text: string,
	startLine: number,
	endLine: number,
	replacementText: string,
): string {
	const location = locateLineSegment(text, startLine, endLine);
	if (!location) return text;
	const replacement = replacementSegment(replacementText, location.segment);
	return text.slice(0, location.start) + replacement + text.slice(location.end);
}

/** Non-overlapping occurrence count, matching Rust `str::matches`. */
export function countOccurrences(text: string, needle: string): number {
	if (!needle) return 0;
	let count = 0;
	let index = 0;
	for (;;) {
		const found = text.indexOf(needle, index);
		if (found === -1) break;
		count += 1;
		index = found + needle.length;
	}
	return count;
}

export interface DiffOp {
	tag: 'equal' | 'delete' | 'insert';
	text: string;
}

const LCS_CELL_LIMIT = 1_000_000;

function lcsDiff(a: readonly string[], b: readonly string[]): DiffOp[] {
	const n = a.length;
	const m = b.length;
	if (n === 0) return b.map((text) => ({ tag: 'insert', text }));
	if (m === 0) return a.map((text) => ({ tag: 'delete', text }));
	if (n * m > LCS_CELL_LIMIT) {
		return [
			...a.map((text): DiffOp => ({ tag: 'delete', text })),
			...b.map((text): DiffOp => ({ tag: 'insert', text })),
		];
	}
	const width = m + 1;
	const dp = new Uint32Array((n + 1) * width);
	for (let i = n - 1; i >= 0; i -= 1) {
		for (let j = m - 1; j >= 0; j -= 1) {
			if (a[i] === b[j]) {
				dp[i * width + j] = (dp[(i + 1) * width + j + 1] ?? 0) + 1;
			} else {
				dp[i * width + j] = Math.max(dp[(i + 1) * width + j] ?? 0, dp[i * width + j + 1] ?? 0);
			}
		}
	}
	const ops: DiffOp[] = [];
	let i = 0;
	let j = 0;
	while (i < n && j < m) {
		if (a[i] === b[j]) {
			ops.push({ tag: 'equal', text: a[i] ?? '' });
			i += 1;
			j += 1;
		} else if ((dp[(i + 1) * width + j] ?? 0) >= (dp[i * width + j + 1] ?? 0)) {
			ops.push({ tag: 'delete', text: a[i] ?? '' });
			i += 1;
		} else {
			ops.push({ tag: 'insert', text: b[j] ?? '' });
			j += 1;
		}
	}
	while (i < n) {
		ops.push({ tag: 'delete', text: a[i] ?? '' });
		i += 1;
	}
	while (j < m) {
		ops.push({ tag: 'insert', text: b[j] ?? '' });
		j += 1;
	}
	return ops;
}

/** Line diff of two line arrays: trims common prefix/suffix, then LCS on the middle. */
export function diffLineArrays(a: readonly string[], b: readonly string[]): DiffOp[] {
	const n = a.length;
	const m = b.length;
	let prefix = 0;
	while (prefix < n && prefix < m && a[prefix] === b[prefix]) prefix += 1;
	let suffix = 0;
	while (suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] === b[m - 1 - suffix]) {
		suffix += 1;
	}
	const ops: DiffOp[] = [];
	for (let i = 0; i < prefix; i += 1) ops.push({ tag: 'equal', text: a[i] ?? '' });
	const midA = a.slice(prefix, n - suffix);
	const midB = b.slice(prefix, m - suffix);
	ops.push(...lcsDiff(midA, midB));
	for (let i = n - suffix; i < n; i += 1) ops.push({ tag: 'equal', text: a[i] ?? '' });
	return ops;
}

export interface UnifiedDiffResult {
	diff: string;
	changed: boolean;
	hunks: number;
	insertions: number;
	deletions: number;
}

const NO_NEWLINE_MARKER = '\\ No newline at end of file';

/**
 * Build a strict unified diff (no fuzz) that the backend's `apply_unified_patch` accepts.
 * Headers are `--- a/<path>` / `+++ b/<path>`; hunk ranges and `\ No newline at end of file`
 * markers follow the backend's parser (markers are placed after the line they describe).
 */
export function unifiedDiffFromTexts(
	path: string,
	beforeText: string,
	afterText: string,
	context = 3,
): UnifiedDiffResult {
	const before = splitTextLines(beforeText);
	const after = splitTextLines(afterText);
	const ops = diffLineArrays(before.lines, after.lines);
	let insertions = 0;
	let deletions = 0;
	const changeIndices: number[] = [];
	let newlineOnly = before.trailingNewline !== after.trailingNewline;
	for (let i = 0; i < ops.length; i += 1) {
		const op = ops[i];
		if (!op) continue;
		if (op.tag === 'insert') {
			insertions += 1;
			changeIndices.push(i);
			newlineOnly = false;
		} else if (op.tag === 'delete') {
			deletions += 1;
			changeIndices.push(i);
			newlineOnly = false;
		}
	}
	if (changeIndices.length === 0) {
		if (!newlineOnly || ops.length === 0) {
			return { diff: '', changed: false, hunks: 0, insertions: 0, deletions: 0 };
		}
		// Only the trailing newline differs: include the final line as context so a marker can
		// carry the new-side newline state to the backend.
		changeIndices.push(ops.length - 1);
	}
	const radius = Number.isFinite(context) && context >= 0 ? Math.floor(context) : 3;
	// Prefix counts give old/new line positions before each op index.
	const oldBefore = new Uint32Array(ops.length + 1);
	const newBefore = new Uint32Array(ops.length + 1);
	const oldAt: number[] = new Array<number>(ops.length).fill(-1);
	const newAt: number[] = new Array<number>(ops.length).fill(-1);
	let oldCount = 0;
	let newCount = 0;
	for (let i = 0; i < ops.length; i += 1) {
		oldBefore[i] = oldCount;
		newBefore[i] = newCount;
		const op = ops[i];
		if (op && op.tag !== 'insert') {
			oldAt[i] = oldCount;
			oldCount += 1;
		}
		if (op && op.tag !== 'delete') {
			newAt[i] = newCount;
			newCount += 1;
		}
	}
	oldBefore[ops.length] = oldCount;
	newBefore[ops.length] = newCount;

	const clusters: [number, number][] = [];
	for (const index of changeIndices) {
		const last = clusters[clusters.length - 1];
		if (!last) clusters.push([index, index]);
		else if (index - last[1] - 1 <= 2 * radius) last[1] = index;
		else clusters.push([index, index]);
	}

	const out: string[] = [`--- a/${path}`, `+++ b/${path}`];
	const lastOldIndex = before.lines.length - 1;
	const lastNewIndex = after.lines.length - 1;
	for (const [firstChange, lastChange] of clusters) {
		const start = Math.max(0, firstChange - radius);
		const end = Math.min(ops.length - 1, lastChange + radius);
		const hunkOldCount = (oldBefore[end + 1] ?? 0) - (oldBefore[start] ?? 0);
		const hunkNewCount = (newBefore[end + 1] ?? 0) - (newBefore[start] ?? 0);
		const oldStart = (oldBefore[start] ?? 0) + (hunkOldCount > 0 ? 1 : 0);
		const newStart = (newBefore[start] ?? 0) + (hunkNewCount > 0 ? 1 : 0);
		out.push(`@@ -${oldStart},${hunkOldCount} +${newStart},${hunkNewCount} @@`);
		for (let k = start; k <= end; k += 1) {
			const op = ops[k];
			if (!op) continue;
			const prefix = op.tag === 'equal' ? ' ' : op.tag === 'delete' ? '-' : '+';
			out.push(prefix + op.text);
			// The backend's patch applier only reads a marker after a new-side line ('+' or ' ')
			// as "new file lacks a trailing newline"; a marker after an equal line must therefore
			// follow the new-side state, not the old side's.
			const oldLast =
				op.tag === 'delete' && oldAt[k] === lastOldIndex && lastOldIndex >= 0 && !before.trailingNewline;
			const newLast =
				op.tag !== 'delete' && newAt[k] === lastNewIndex && lastNewIndex >= 0 && !after.trailingNewline;
			if (oldLast || newLast) out.push(NO_NEWLINE_MARKER);
		}
	}
	return { diff: `${out.join('\n')}\n`, changed: true, hunks: clusters.length, insertions, deletions };
}

// ── Line/symbol selection → EditOp ──────────────────────────────────────────

export type SelectionEditMode = 'auto' | 'edit' | 'patch';

export interface SelectionEditInput {
	path: string;
	originalText: string;
	startLine: number;
	endLine: number;
	replacementText: string;
	mode?: SelectionEditMode;
}

export interface SelectionEditBuild {
	ok: boolean;
	errors: string[];
	modeUsed: 'edit' | 'patch' | null;
	op: EditOp | null;
	newText: string;
	diff: string;
	oldSegment: string;
	newSegment: string;
}

/**
 * Build the Edit anchor or strict Patch op for a selected line range (or symbol lines).
 * `auto` uses the Edit anchor when the selected text matches exactly once, else a Patch.
 */
export function buildSelectionEdit(input: SelectionEditInput): SelectionEditBuild {
	const errors: string[] = [];
	const pathError = validateWorkspacePath(input.path);
	if (pathError) errors.push(pathError);
	const { lines } = splitTextLines(input.originalText);
	const rangeError = validateLineRange(lines.length, input.startLine, input.endLine);
	if (rangeError) errors.push(rangeError);
	const fail = (message?: string): SelectionEditBuild => ({
		ok: false,
		errors: errors.length > 0 ? errors : [message ?? 'Cannot build the edit.'],
		modeUsed: null,
		op: null,
		newText: input.originalText,
		diff: '',
		oldSegment: '',
		newSegment: '',
	});
	if (errors.length > 0) return fail();
	const location = locateLineSegment(input.originalText, input.startLine, input.endLine);
	if (!location) return fail('The selected line range is outside the file.');
	const oldSegment = location.segment;
	if (!oldSegment) {
		return fail('The selected lines are empty; use a Patch or write op instead.');
	}
	const newSegment = replacementSegment(input.replacementText, oldSegment);
	const newText =
		input.originalText.slice(0, location.start) + newSegment + input.originalText.slice(location.end);
	if (newText === input.originalText) {
		return fail('No change: the replacement matches the selected lines.');
	}
	const mode = input.mode ?? 'auto';
	const occurrences = countOccurrences(input.originalText, oldSegment);
	let modeUsed: 'edit' | 'patch';
	if (mode === 'edit') {
		if (occurrences === 0) {
			return fail('The selected text was not found in the file; reload the file.');
		}
		if (occurrences > 1) {
			return fail(
				`The selected text matches ${occurrences} times; an Edit anchor must match exactly once. Use Patch instead.`,
			);
		}
		modeUsed = 'edit';
	} else if (mode === 'patch') {
		modeUsed = 'patch';
	} else {
		modeUsed = occurrences === 1 ? 'edit' : 'patch';
	}
	const preview = unifiedDiffFromTexts(input.path, input.originalText, newText);
	if (!preview.changed) return fail('No change: the replacement matches the selected lines.');
	const op: EditOp =
		modeUsed === 'edit'
			? {
					op: 'edit',
					path: input.path,
					old_text: oldSegment,
					new_text: newSegment,
					replace_all: false,
				}
			: { op: 'patch', path: input.path, diff: preview.diff };
	return {
		ok: true,
		errors: [],
		modeUsed,
		op,
		newText,
		diff: preview.diff,
		oldSegment,
		newSegment,
	};
}

// ── Apply error description (revision conflicts first) ──────────────────────

export interface ApplyErrorInfo {
	message: string;
	conflict: boolean;
	currentRevision: number | null;
}

export function describeApplyError(error: unknown, expectedRevision: number | null): ApplyErrorInfo {
	if (error instanceof ApiError) {
		const rawCurrent = error.details['current_revision'];
		const current = typeof rawCurrent === 'number' && Number.isFinite(rawCurrent) ? rawCurrent : null;
		if (error.code === 'revision_conflict') {
			const at = current !== null ? `r${current}` : 'a different revision';
			const expected = expectedRevision !== null ? `r${expectedRevision}` : 'an earlier revision';
			return {
				message: `Revision conflict: the workspace is now at ${at}, but this change expected ${expected}. Nothing was applied. Reload the workspace and file, then re-apply your change.`,
				conflict: true,
				currentRevision: current,
			};
		}
		if (error.code === 'edit_conflict') {
			return {
				message: `Edit conflict: ${error.message}. The file text no longer matches the selected anchor; reload the file and try again.`,
				conflict: false,
				currentRevision: current,
			};
		}
		if (error.code === 'patch_invalid') {
			return {
				message: `Patch rejected: ${error.message}. The file may have changed; reload it and rebuild the patch.`,
				conflict: false,
				currentRevision: current,
			};
		}
		if (error.code === 'path_invalid') {
			return {
				message: `Path rejected: ${error.message}. Paths must be relative POSIX paths (no leading "/", backslashes, ".." segments or trailing "/").`,
				conflict: false,
				currentRevision: current,
			};
		}
		if (error.code === 'path_protected') {
			return {
				message: `Path is read-only: ${error.message}. Imported read-only roots refuse mutations; choose a destination outside the read-only root.`,
				conflict: false,
				currentRevision: current,
			};
		}
		if (error.code === 'workspace_too_large') {
			return {
				message: `Too large: ${error.message}. Nothing was applied; reduce the file size or delete files before retrying.`,
				conflict: false,
				currentRevision: current,
			};
		}
		if (error.code === 'workspace_invalid') {
			return {
				message: `Request rejected: ${error.message}. Nothing was applied.`,
				conflict: false,
				currentRevision: current,
			};
		}
		if (error.code === 'file_not_found') {
			return {
				message: `File not found: ${error.message}. Reload the workspace tree to refresh the file list.`,
				conflict: false,
				currentRevision: current,
			};
		}
		if (error.code === 'workspace_not_found') {
			return {
				message: `Workspace not found: ${error.message}. It may have been deleted; refresh the project.`,
				conflict: false,
				currentRevision: current,
			};
		}
		return {
			message: error.message.trim() || `Request failed (${error.status}).`,
			conflict: false,
			currentRevision: current,
		};
	}
	return {
		message: describeUnknownError(error, 'Could not apply the change to the workspace.'),
		conflict: false,
		currentRevision: null,
	};
}

function describeUnknownError(error: unknown, fallback: string): string {
	if (error && typeof error === 'object' && 'message' in error) {
		const message = (error as { message?: unknown }).message;
		if (typeof message === 'string' && message.trim()) return message.trim();
	}
	return fallback;
}

/** Explain a `POST /api/workspaces/blob` failure (missing path/revision, invalid offset/length). */
export function describeBlobError(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.code === 'file_not_found') {
			return `File not found at the requested revision: ${error.message}. Check the path and revision.`;
		}
		if (error.code === 'revision_not_found') {
			return `Revision not found: ${error.message}. Choose a recorded revision (revision 0 is the creation snapshot).`;
		}
		if (error.code === 'path_invalid') {
			return `Path rejected: ${error.message}. Paths must be relative POSIX paths without leading "/", backslashes or ".." segments.`;
		}
		if (error.code === 'workspace_invalid') {
			return `Blob request rejected: ${error.message}. Offsets must be non-negative; chunk length must be 1 byte to 32 MiB.`;
		}
		if (error.code === 'workspace_not_found') {
			return `Workspace not found: ${error.message}.`;
		}
		return error.message.trim() || `Could not read the blob (${error.status}).`;
	}
	return describeUnknownError(error, 'Could not read the blob bytes.');
}

/** Explain a `POST /api/git/diff` revision-comparison failure. */
export function describeRevisionDiffError(error: unknown): string {
	if (error instanceof ApiError) {
		if (error.code === 'revision_not_found') {
			return `Revision not found: ${error.message}. Choose a revision listed in the history (revision 0 is the creation snapshot).`;
		}
		if (error.code === 'branch_not_found') {
			return `No workspace branch is recorded yet: ${error.message}.`;
		}
		if (error.code === 'git_invalid') {
			return `Comparison rejected: ${error.message}.`;
		}
		if (error.code === 'path_invalid') {
			return `Path filter rejected: ${error.message}. Paths must be relative POSIX paths.`;
		}
		if (error.code === 'workspace_not_found') {
			return `Workspace not found: ${error.message}.`;
		}
		return error.message.trim() || `Could not compare revisions (${error.status}).`;
	}
	return describeUnknownError(error, 'Could not compare the two revisions.');
}
