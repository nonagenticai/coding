// Typed action form model: build initial field state from the catalog descriptors and the
// project's repositories, convert UI state into the `POST /api/actions/build` field payload,
// and validate required values, limits, sources, edit operations and named sources client-side.

import type { ProjectRepo } from '$lib/api/types';
import { validateSourcePath } from '$lib/jobs/source-pack';
import {
	isKnownFieldKind,
	isSupportedListItemKind,
	type ActionEntry,
	type FieldDescriptor,
	type FieldLimits,
} from './catalog';

export const PROFILE_VALUES = ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'] as const;

export const EDIT_OP_NAMES = ['write', 'edit', 'patch', 'mkdir', 'delete', 'move', 'copy'] as const;

export const TEST_CASE_STATUSES = ['passed', 'failed', 'skipped'] as const;

const MAX_TEST_CASE_NAME_BYTES = 500;
const MAX_TEST_CASE_DURATION_MS = 604_800_000;

export type SourceMode = 'none' | 'workspace' | 'upload' | 'git' | 'inline';

/** Concrete source kinds a field can send (never the omitted `none` state). */
export const SOURCE_MODES = ['workspace', 'upload', 'git', 'inline'] as const;

export type ConcreteSourceMode = (typeof SOURCE_MODES)[number];

export interface InlineFileDraft {
	path: string;
	text: string;
}

export interface SourceFormState {
	mode: SourceMode;
	workspaceId: string;
	uploadId: string;
	gitUrl: string;
	gitRef: string;
	inlineFiles: InlineFileDraft[];
}

export type FieldState = string | boolean | string[] | SourceFormState;
export type ActionFormState = Record<string, FieldState>;

export interface ActionFieldsResult {
	valid: boolean;
	fields: Record<string, unknown>;
	errors: Record<string, string>;
	reasons: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === 'object' && !Array.isArray(value);
}

export function isSourceFormState(value: unknown): value is SourceFormState {
	if (!isRecord(value)) return false;
	const mode = value.mode;
	return (
		typeof mode === 'string' &&
		(mode === 'none' || mode === 'workspace' || mode === 'upload' || mode === 'git' || mode === 'inline') &&
		typeof value.workspaceId === 'string' &&
		typeof value.uploadId === 'string' &&
		typeof value.gitUrl === 'string' &&
		typeof value.gitRef === 'string' &&
		Array.isArray(value.inlineFiles)
	);
}

export function emptySourceState(mode: SourceMode = 'workspace'): SourceFormState {
	return { mode, workspaceId: '', uploadId: '', gitUrl: '', gitRef: 'main', inlineFiles: [] };
}

/** The GitHub `owner/name` a project repository was cloned from, when it is known. */
export function githubRepoNameFromProjectRepo(repo: ProjectRepo): string | null {
	if (repo.base_kind !== 'git' || typeof repo.base_repo !== 'string') return null;
	const raw = repo.base_repo.trim();
	if (!raw) return null;
	const urlMatch = raw.match(/github\.com[/:]([^/\s]+\/[^/\s#?]+?)(?:\.git)?(?:\/|$)/i);
	if (urlMatch?.[1]) return urlMatch[1].replace(/\.git$/i, '');
	const cleaned = raw.replace(/\.git$/i, '');
	if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned)) return cleaned;
	return null;
}

/** Distinct known GitHub repositories among the project's repos, in project order. */
export function projectGitRepos(repos: readonly ProjectRepo[]): string[] {
	const out: string[] = [];
	const seen = new Set<string>();
	for (const repo of repos) {
		const name = githubRepoNameFromProjectRepo(repo);
		if (name && !seen.has(name)) {
			seen.add(name);
			out.push(name);
		}
	}
	return out;
}

/** Human label for a workspace choice from the project's repositories. */
export function workspaceChoiceLabel(repo: ProjectRepo): string {
	return `${repo.name} (${repo.workspace_id})`;
}

function sourceStateFromDefault(value: unknown): SourceFormState | null {
	if (!isRecord(value) || typeof value.kind !== 'string') return null;
	const state = emptySourceState('workspace');
	switch (value.kind) {
		case 'workspace':
			if (typeof value.id !== 'string') return null;
			state.mode = 'workspace';
			state.workspaceId = value.id;
			return state;
		case 'upload':
			if (typeof value.id !== 'string') return null;
			state.mode = 'upload';
			state.uploadId = value.id;
			return state;
		case 'git':
			if (typeof value.url !== 'string') return null;
			state.mode = 'git';
			state.gitUrl = value.url;
			state.gitRef = typeof value.ref === 'string' && value.ref ? value.ref : 'main';
			return state;
		case 'inline': {
			if (!Array.isArray(value.files)) return null;
			state.mode = 'inline';
			state.inlineFiles = value.files.filter(isRecord).map((file) => ({
				path: typeof file.path === 'string' ? file.path : '',
				text: typeof file.text === 'string' ? file.text : '',
			}));
			return state;
		}
		default:
			return null;
	}
}

/**
 * Concrete source modes an action's source field accepts.
 *
 * The catalog descriptor has no allowed-kinds metadata yet, so the two actions whose builders
 * reject some source kinds carry a minimal frontend rule here: `workspace.create` accepts only
 * an upload or a GitHub git source, and can omit the source for an empty workspace. Every other
 * job/route source field accepts all four kinds. Keep this aligned with the Rust builders in
 * `src/action_catalog/` until the descriptor publishes allowed kinds.
 */
export function allowedSourceModes(actionId: string | undefined, field: FieldDescriptor): SourceMode[] {
	const id = actionId?.trim().toLowerCase();
	if (id === 'workspace.create' && field.name === 'source') return ['upload', 'git'];
	// Direct widget renders without an action id still get the descriptor-level rule.
	if (
		!id &&
		field.name === 'source' &&
		/where the new workspace'?s tree comes from/i.test(field.description)
	) {
		return ['upload', 'git'];
	}
	return [...SOURCE_MODES];
}

/** Source mode choices offered by the form widget: allowed kinds plus `none` when optional. */
export function sourceModeChoices(actionId: string | undefined, field: FieldDescriptor): SourceMode[] {
	const allowed = allowedSourceModes(actionId, field);
	return field.required ? allowed : ['none', ...allowed];
}

function sourceModeLabel(mode: SourceMode): string {
	switch (mode) {
		case 'none':
			return 'no source';
		case 'workspace':
			return 'workspace';
		case 'upload':
			return 'upload';
		case 'git':
			return 'git';
		case 'inline':
			return 'inline';
	}
}

export function initialSourceState(
	field: FieldDescriptor,
	repos: readonly ProjectRepo[],
	actionId?: string,
): SourceFormState {
	const fromDefault = sourceStateFromDefault(field.default);
	if (fromDefault) return fromDefault;
	// Optional sources (image_scan's image-or-source, workspace.create's empty workspace) start
	// omitted unless the descriptor declares a default: sending an unwanted workspace source makes
	// the service reject the request (image_scan "never both", workspace.create unsupported kind).
	if (!field.required) return emptySourceState('none');
	const allowed = allowedSourceModes(actionId, field);
	const firstRepo = repos[0];
	if (firstRepo && allowed.includes('workspace')) {
		const state = emptySourceState('workspace');
		state.workspaceId = firstRepo.workspace_id;
		return state;
	}
	if (allowed.includes('workspace')) return emptySourceState('workspace');
	return emptySourceState(allowed[0] ?? 'none');
}

function defaultText(value: unknown): string {
	if (typeof value === 'string') return value;
	if (typeof value === 'number' || typeof value === 'boolean') return String(value);
	return '';
}

function stringArrayDefault(value: unknown): string[] {
	if (!Array.isArray(value)) return [];
	return value
		.filter((item) => item !== undefined && item !== null)
		.map((item) => (typeof item === 'string' ? item : String(item)));
}

/** Initial form state for one action: descriptor defaults first, then project repository hints. */
export function initialFormState(entry: ActionEntry, repos: readonly ProjectRepo[]): ActionFormState {
	const state: ActionFormState = {};
	const gitRepos = projectGitRepos(repos);
	for (const field of entry.fields) {
		switch (field.kind) {
			case 'source':
				state[field.name] = initialSourceState(field, repos, entry.id);
				break;
			case 'repo':
				state[field.name] =
					typeof field.default === 'string' && field.default.trim()
						? field.default.trim()
						: (gitRepos[0] ?? '');
				break;
			case 'boolean':
				state[field.name] = typeof field.default === 'boolean' ? field.default : false;
				break;
			case 'integer':
				state[field.name] =
					typeof field.default === 'number' && Number.isFinite(field.default)
						? String(field.default)
						: defaultText(field.default);
				break;
			case 'list':
				state[field.name] = stringArrayDefault(field.default);
				break;
			case 'edits':
			case 'named_sources':
			case 'test_cases':
				state[field.name] = field.default !== undefined ? JSON.stringify(field.default, null, 2) : '';
				break;
			case 'enum':
				state[field.name] = typeof field.default === 'string' ? field.default : '';
				break;
			default:
				state[field.name] = defaultText(field.default);
				break;
		}
	}
	return state;
}

const encoder = new TextEncoder();

export function utf8Length(text: string): number {
	return encoder.encode(text).length;
}

function validEnum(field: FieldDescriptor, value: string): boolean {
	const values = field.enum_values ?? [];
	return values.length === 0 || values.includes(value);
}

function enumError(field: FieldDescriptor, label: string, value: string): string | null {
	const values = field.enum_values ?? [];
	if (values.length === 0) return `${label} has no allowed values.`;
	if (values.includes(value)) return null;
	return `${label} must be one of: ${values.join(', ')}.`;
}

function maxLengthError(label: string, limits: FieldLimits | undefined, value: string): string | null {
	const max = limits?.max_length;
	if (max === undefined) return null;
	const bytes = utf8Length(value);
	if (bytes <= max) return null;
	return `${label} must be at most ${max} bytes (got ${bytes}).`;
}

function patternError(label: string, limits: FieldLimits | undefined, value: string): string | null {
	const pattern = limits?.pattern;
	if (!pattern) return null;
	try {
		const re = new RegExp(pattern);
		if (re.test(value)) return null;
		return `${label} must match the pattern ${pattern}.`;
	} catch {
		return null;
	}
}

/** Same shape rule the jobs composer uses for `owner/repo`. */
export function repoShapeError(value: string): string | null {
	const repo = value.trim();
	if (!repo) return 'Repository is required.';
	const parts = repo.split('/');
	const validShape =
		parts.length === 2 &&
		parts.every(
			(part) =>
				part.length > 0 &&
				part.length <= 200 &&
				part !== '.' &&
				part !== '..' &&
				!part.startsWith('-') &&
				/^[A-Za-z0-9_.-]+$/.test(part),
		);
	if (!validShape) {
		return 'Repository must be in owner/name form using letters, digits, dots, underscores or hyphens (for example nonagenticai/coding).';
	}
	return null;
}

export function gitRefError(value: string): string | null {
	const ref = value.trim();
	if (!ref) return 'Git ref is required.';
	if (ref.length > 200) return 'Git ref must be 1..200 characters.';
	if (ref.startsWith('-') || ref.startsWith('/')) return 'Git ref must not start with "-" or "/".';
	if (ref.includes('..')) return 'Git ref must not contain "..".';
	if (!/^[A-Za-z0-9._/-]+$/.test(ref)) {
		return 'Git ref may only contain letters, digits, ".", "_", "/" and "-".';
	}
	return null;
}

export function relativePathError(value: string): string | null {
	if (!value || value.includes('\0') || value.includes('\\') || value.startsWith('/')) {
		return 'Path must be a relative path without leading slashes, backslashes or NUL characters.';
	}
	for (const part of value.split('/')) {
		if (part === '' || part === '.' || part === '..') {
			return 'Path must not contain empty, "." or ".." components.';
		}
	}
	return null;
}

function workspaceIdError(value: string): string | null {
	if (!value) return 'Workspace id is required.';
	if (!/^[A-Za-z0-9._:-]+$/.test(value)) {
		return 'Workspace id must not contain spaces or special characters.';
	}
	return null;
}

/** Convert one source widget state into a Source JSON object plus a field-level error. */
export function sourceStateToValue(state: SourceFormState): { value: unknown | null; error: string | null } {
	if (state.mode === 'none') return { value: null, error: null };
	if (state.mode === 'workspace') {
		const id = state.workspaceId.trim();
		const error = workspaceIdError(id);
		if (error) return { value: null, error };
		return { value: { kind: 'workspace', id }, error: null };
	}
	if (state.mode === 'upload') {
		const id = state.uploadId.trim();
		if (!id) return { value: null, error: 'Upload id is required.' };
		if (!/^[A-Za-z0-9._:-]+$/.test(id)) {
			return { value: null, error: 'Upload id must not contain spaces or special characters.' };
		}
		return { value: { kind: 'upload', id }, error: null };
	}
	if (state.mode === 'git') {
		let url = state.gitUrl.trim();
		if (!url) return { value: null, error: 'Repository URL is required.' };
		if (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(url)) {
			const shape = repoShapeError(url);
			if (shape) return { value: null, error: `${shape} Enter an https URL or owner/repo.` };
			url = `https://github.com/${url}`;
		} else if (!/^https?:\/\/\S+$/i.test(url)) {
			return { value: null, error: 'Repository URL must be an http(s) URL or owner/repo.' };
		}
		const ref = state.gitRef.trim() || 'main';
		const refError = gitRefError(ref);
		if (refError) return { value: null, error: refError };
		return { value: { kind: 'git', url, ref }, error: null };
	}
	// inline
	const rows = state.inlineFiles.filter((row) => row.path.trim() !== '' || row.text !== '');
	if (rows.length === 0) return { value: null, error: 'Add at least one inline file (path and text).' };
	const files: InlineFileDraft[] = [];
	const seen = new Set<string>();
	for (let index = 0; index < rows.length; index += 1) {
		const row = rows[index];
		if (!row) continue;
		const path = row.path.trim();
		if (!path) {
			return { value: null, error: `Inline file ${index + 1} needs a path.` };
		}
		const pathProblem = validateSourcePath(path);
		if (pathProblem) return { value: null, error: `Inline file ${index + 1}: ${pathProblem}` };
		if (seen.has(path)) {
			return { value: null, error: `Inline files repeat path "${path}".` };
		}
		seen.add(path);
		files.push({ path, text: row.text });
	}
	return { value: { kind: 'inline', files }, error: null };
}

const EDIT_OP_SPEC: Record<
	string,
	{ required: string[]; optional: string[]; strings?: string[]; booleans?: string[] }
> = {
	write: { required: ['path'], optional: ['text', 'base64', 'encoding', 'executable'] },
	edit: {
		required: ['path', 'old_text', 'new_text'],
		optional: ['replace_all'],
	},
	patch: { required: ['path', 'diff'], optional: [] },
	mkdir: { required: ['path'], optional: [] },
	delete: { required: ['path'], optional: [] },
	move: { required: ['from', 'to'], optional: [] },
	copy: { required: ['from', 'to'], optional: [] },
};

/** Validate a parsed `edits` JSON value against the workspace EditOp shapes. */
export function validateEditOps(raw: unknown): string[] {
	if (!Array.isArray(raw)) return ['must be a list of edit operations'];
	const errors: string[] = [];
	raw.forEach((item, index) => {
		const prefix = `item ${index + 1}`;
		if (!isRecord(item)) {
			errors.push(`${prefix}: must be an object`);
			return;
		}
		const op = item.op;
		if (typeof op !== 'string' || !op) {
			errors.push(`${prefix}: missing op`);
			return;
		}
		const spec = EDIT_OP_SPEC[op];
		if (!spec) {
			errors.push(`${prefix}: unknown op "${op}"`);
			return;
		}
		const allowed = new Set(['op', ...spec.required, ...spec.optional]);
		for (const key of Object.keys(item)) {
			if (!allowed.has(key)) errors.push(`${prefix}: unknown field "${key}"`);
		}
		for (const key of spec.required) {
			const value = item[key];
			if (typeof value !== 'string') {
				errors.push(`${prefix}: ${key} must be a string`);
				continue;
			}
			const allowEmpty = key === 'new_text';
			if (!allowEmpty && value.trim() === '') {
				errors.push(`${prefix}: ${key} must not be empty`);
			}
		}
		if (op === 'write') {
			const hasText = typeof item.text === 'string';
			const hasBase64 = typeof item.base64 === 'string';
			if (hasText && hasBase64) {
				errors.push(`${prefix}: write needs exactly one of text or base64`);
			} else if (!hasText && !hasBase64) {
				errors.push(`${prefix}: write needs text or base64`);
			}
			if (item.text !== undefined && typeof item.text !== 'string') {
				errors.push(`${prefix}: text must be a string`);
			}
			if (item.base64 !== undefined && typeof item.base64 !== 'string') {
				errors.push(`${prefix}: base64 must be a string`);
			}
			if (
				item.encoding !== undefined &&
				(typeof item.encoding !== 'string' || (item.encoding !== 'base64' && item.encoding !== 'gzip+base64'))
			) {
				errors.push(`${prefix}: encoding must be "base64" or "gzip+base64"`);
			}
			if (item.executable !== undefined && typeof item.executable !== 'boolean') {
				errors.push(`${prefix}: executable must be a boolean`);
			}
		}
		if (op === 'edit' && item.replace_all !== undefined && typeof item.replace_all !== 'boolean') {
			errors.push(`${prefix}: replace_all must be a boolean`);
		}
	});
	return errors;
}

/** Validate a Source object (used inside named_sources entries). */
export function validateSourceObject(raw: unknown): string[] {
	if (!isRecord(raw)) return ['source must be an object'];
	const kind = raw.kind;
	if (typeof kind !== 'string') return ['source.kind is required'];
	if (kind === 'workspace' || kind === 'upload') {
		if (typeof raw.id !== 'string' || raw.id.trim() === '') {
			return [`${kind} source needs a non-empty id`];
		}
		return [];
	}
	if (kind === 'git') {
		const errors: string[] = [];
		if (typeof raw.url !== 'string' || raw.url.trim() === '') errors.push('git source needs a url');
		if (raw.ref !== undefined && (typeof raw.ref !== 'string' || raw.ref.trim() === '')) {
			errors.push('git source ref must be a non-empty string');
		}
		return errors;
	}
	if (kind === 'inline') {
		if (!Array.isArray(raw.files)) return ['inline source needs a files list'];
		const errors: string[] = [];
		raw.files.forEach((file, index) => {
			if (!isRecord(file)) {
				errors.push(`inline file ${index + 1} must be an object`);
				return;
			}
			if (typeof file.path !== 'string' || file.path.trim() === '') {
				errors.push(`inline file ${index + 1} needs a path`);
			}
			if (typeof file.text !== 'string') {
				errors.push(`inline file ${index + 1} needs text`);
			}
		});
		return errors;
	}
	return [`unknown source kind "${kind}"`];
}

/** Validate a parsed `named_sources` JSON value (NamedSource[]). */
export function validateNamedSources(raw: unknown): string[] {
	if (!Array.isArray(raw)) return ['must be a list of named sources'];
	const errors: string[] = [];
	raw.forEach((item, index) => {
		const prefix = `item ${index + 1}`;
		if (!isRecord(item)) {
			errors.push(`${prefix}: must be an object`);
			return;
		}
		if (typeof item.name !== 'string' || item.name.trim() === '') {
			errors.push(`${prefix}: name is required`);
		}
		if (typeof item.profile !== 'string' || !(PROFILE_VALUES as readonly string[]).includes(item.profile)) {
			errors.push(`${prefix}: profile must be one of ${PROFILE_VALUES.join(', ')}`);
		}
		for (const problem of validateSourceObject(item.source)) {
			errors.push(`${prefix}: ${problem}`);
		}
		if (item.root !== undefined && typeof item.root !== 'string') {
			errors.push(`${prefix}: root must be a string`);
		}
	});
	return errors;
}

/** Validate a parsed `test_cases` JSON value against the RecordCase shapes. */
export function validateTestCases(raw: unknown): string[] {
	if (!Array.isArray(raw)) return ['must be a list of test cases'];
	const errors: string[] = [];
	const names = new Set<string>();
	raw.forEach((item, index) => {
		const prefix = `item ${index + 1}`;
		if (!isRecord(item)) {
			errors.push(`${prefix}: must be an object`);
			return;
		}
		for (const key of Object.keys(item)) {
			if (!['name', 'status', 'duration_ms', 'message'].includes(key)) {
				errors.push(`${prefix}: unknown field "${key}"`);
			}
		}
		if (typeof item.name !== 'string') {
			errors.push(`${prefix}: name must be a string`);
		} else {
			const name = item.name.trim();
			if (name === '') {
				errors.push(`${prefix}: name must not be empty`);
			} else if (utf8Length(name) > MAX_TEST_CASE_NAME_BYTES) {
				errors.push(`${prefix}: name must be at most ${MAX_TEST_CASE_NAME_BYTES} bytes`);
			} else if (names.has(name)) {
				errors.push(`${prefix}: duplicates case name "${name}"`);
			} else {
				names.add(name);
			}
		}
		if (typeof item.status !== 'string' || !(TEST_CASE_STATUSES as readonly string[]).includes(item.status)) {
			errors.push(`${prefix}: status must be one of ${TEST_CASE_STATUSES.join(', ')}`);
		}
		if (item.duration_ms !== undefined) {
			if (typeof item.duration_ms !== 'number' || !Number.isSafeInteger(item.duration_ms)) {
				errors.push(`${prefix}: duration_ms must be a whole number`);
			} else if (item.duration_ms < 0 || item.duration_ms > MAX_TEST_CASE_DURATION_MS) {
				errors.push(`${prefix}: duration_ms must be 0..=${MAX_TEST_CASE_DURATION_MS}`);
			}
		}
		if (item.message !== undefined && typeof item.message !== 'string') {
			errors.push(`${prefix}: message must be a string`);
		}
	});
	return errors;
}

function parseJsonList(text: string): { value?: unknown[]; error?: string } {
	try {
		const parsed: unknown = JSON.parse(text);
		if (!Array.isArray(parsed)) return { error: 'must be a list' };
		return { value: parsed };
	} catch {
		return { error: 'must be valid JSON' };
	}
}

interface BuiltField {
	include: boolean;
	value?: unknown;
	error?: string;
}

function buildStringLike(field: FieldDescriptor, label: string, raw: FieldState | undefined): BuiltField {
	const preserveWhitespace = field.kind === 'text' || field.kind === 'snippet';
	const text = typeof raw === 'string' ? raw : '';
	const value = preserveWhitespace ? text : text.trim();
	if (value.trim() === '') {
		if (field.required) return { include: false, error: `${label} is required.` };
		return { include: false };
	}
	if (field.kind === 'enum') {
		const enumMsg = enumError(field, label, value);
		if (enumMsg) return { include: false, error: enumMsg };
	}
	if (field.kind === 'repo') {
		const repoMsg = repoShapeError(value);
		if (repoMsg) return { include: false, error: repoMsg };
	}
	if (field.kind === 'ref') {
		const refMsg = gitRefError(value);
		if (refMsg) return { include: false, error: refMsg };
	}
	if (field.kind === 'path' || field.kind === 'file') {
		const pathMsg = relativePathError(value);
		if (pathMsg) return { include: false, error: `${label}: ${pathMsg}` };
	}
	const lengthMsg = maxLengthError(label, field.limits, value);
	if (lengthMsg) return { include: false, error: lengthMsg };
	const patternMsg = patternError(label, field.limits, value);
	if (patternMsg) return { include: false, error: patternMsg };
	return { include: true, value };
}

function buildInteger(field: FieldDescriptor, label: string, raw: FieldState | undefined): BuiltField {
	const text = typeof raw === 'number' ? String(raw) : typeof raw === 'string' ? raw.trim() : '';
	if (text === '') {
		return field.required ? { include: false, error: `${label} is required.` } : { include: false };
	}
	if (!/^[+-]?\d+$/.test(text)) {
		return { include: false, error: `${label} must be a whole number.` };
	}
	const number = Number(text);
	if (!Number.isSafeInteger(number)) {
		return { include: false, error: `${label} must be a whole number.` };
	}
	const limits = field.limits;
	if (limits?.min !== undefined && number < limits.min) {
		return { include: false, error: `${label} must be at least ${limits.min}.` };
	}
	if (limits?.max !== undefined && number > limits.max) {
		return { include: false, error: `${label} must be at most ${limits.max}.` };
	}
	return { include: true, value: number };
}

function buildBoolean(field: FieldDescriptor, raw: FieldState | undefined): BuiltField {
	const value = raw === true;
	const include = field.required || field.default !== undefined || value;
	return include ? { include: true, value } : { include: false };
}

function buildList(field: FieldDescriptor, label: string, raw: FieldState | undefined): BuiltField {
	const rows = Array.isArray(raw)
		? raw.map((item) => (typeof item === 'string' ? item : String(item ?? '')))
		: [];
	if (rows.length === 0) {
		return field.required ? { include: false, error: `${label} is required.` } : { include: false };
	}
	const minItems = field.limits?.min_items;
	if (minItems !== undefined && rows.length < minItems) {
		return { include: false, error: `${label} must have at least ${minItems} items.` };
	}
	const maxItems = field.limits?.max_items;
	if (maxItems !== undefined && rows.length > maxItems) {
		return { include: false, error: `${label} must have at most ${maxItems} items.` };
	}
	const itemKind = field.item_kind ?? 'string';
	if (!isSupportedListItemKind(itemKind)) {
		return { include: false, error: `${label}: unsupported list item type "${itemKind}".` };
	}
	const built: unknown[] = [];
	for (let index = 0; index < rows.length; index += 1) {
		const text = (rows[index] ?? '').trim();
		const where = `${label} item ${index + 1}`;
		if (text === '') return { include: false, error: `${where} must not be empty.` };
		if (itemKind === 'integer') {
			if (!/^[+-]?\d+$/.test(text)) {
				return { include: false, error: `${label} items must be integers.` };
			}
			const number = Number(text);
			if (!Number.isSafeInteger(number)) {
				return { include: false, error: `${label} items must be integers.` };
			}
			if (field.limits?.min !== undefined && number < field.limits.min) {
				return { include: false, error: `${where} must be at least ${field.limits.min}.` };
			}
			if (field.limits?.max !== undefined && number > field.limits.max) {
				return { include: false, error: `${where} must be at most ${field.limits.max}.` };
			}
			built.push(number);
			continue;
		}
		if (itemKind === 'enum' && !validEnum(field, text)) {
			return {
				include: false,
				error: `${where} must be one of: ${(field.enum_values ?? []).join(', ')}.`,
			};
		}
		const lengthMsg = maxLengthError(where, field.limits, text);
		if (lengthMsg) return { include: false, error: lengthMsg };
		built.push(text);
	}
	return { include: true, value: built };
}

function buildSourceField(
	field: FieldDescriptor,
	label: string,
	raw: FieldState | undefined,
	actionId?: string,
): BuiltField {
	const allowed = allowedSourceModes(actionId, field);
	const fallbackMode: SourceMode = field.required
		? allowed.includes('workspace')
			? 'workspace'
			: (allowed[0] ?? 'none')
		: 'none';
	const state = isSourceFormState(raw) ? raw : emptySourceState(fallbackMode);
	if (state.mode === 'none') {
		return field.required ? { include: false, error: `${label} is required.` } : { include: false };
	}
	if (!allowed.includes(state.mode)) {
		return {
			include: false,
			error: `${label}: ${sourceModeLabel(state.mode)} source is not accepted by this action; use ${allowed.join(', ')}.`,
		};
	}
	const built = sourceStateToValue(state);
	if (built.error) {
		return {
			include: false,
			error: built.error.startsWith(label) ? built.error : `${label}: ${built.error}`,
		};
	}
	return { include: true, value: built.value };
}

function buildJsonListField(
	field: FieldDescriptor,
	label: string,
	raw: FieldState | undefined,
	kind: 'edits' | 'named_sources' | 'test_cases',
): BuiltField {
	const text = typeof raw === 'string' ? raw.trim() : '';
	if (text === '') {
		return field.required ? { include: false, error: `${label} is required.` } : { include: false };
	}
	const parsed = parseJsonList(text);
	if (parsed.error || !parsed.value) {
		return { include: false, error: `${label}: ${parsed.error ?? 'must be valid JSON'}.` };
	}
	if (field.required && parsed.value.length === 0) {
		return { include: false, error: `${label} is required.` };
	}
	const minItems = field.limits?.min_items;
	if (minItems !== undefined && parsed.value.length < minItems) {
		return { include: false, error: `${label} must have at least ${minItems} items.` };
	}
	const maxItems = field.limits?.max_items;
	if (maxItems !== undefined && parsed.value.length > maxItems) {
		return { include: false, error: `${label} must have at most ${maxItems} items.` };
	}
	const problems =
		kind === 'edits'
			? validateEditOps(parsed.value)
			: kind === 'named_sources'
				? validateNamedSources(parsed.value)
				: validateTestCases(parsed.value);
	if (problems.length > 0) {
		return { include: false, error: `${label}: ${problems.join('; ')}.` };
	}
	return { include: true, value: parsed.value };
}

function buildOneField(field: FieldDescriptor, raw: FieldState | undefined, actionId?: string): BuiltField {
	const label = field.title || field.name;
	if (!isKnownFieldKind(field.kind)) {
		return { include: false, error: `${label}: unsupported field type "${field.kind}".` };
	}
	switch (field.kind) {
		case 'integer':
			return buildInteger(field, label, raw);
		case 'boolean':
			return buildBoolean(field, raw);
		case 'list':
			return buildList(field, label, raw);
		case 'source':
			return buildSourceField(field, label, raw, actionId);
		case 'edits':
			return buildJsonListField(field, label, raw, 'edits');
		case 'named_sources':
			return buildJsonListField(field, label, raw, 'named_sources');
		case 'test_cases':
			return buildJsonListField(field, label, raw, 'test_cases');
		default:
			return buildStringLike(field, label, raw);
	}
}

/**
 * Convert form state into the typed `fields` payload for POST /api/actions/build and validate
 * required fields, limits, sources, edits and named sources client-side.
 */
export function buildActionFields(entry: ActionEntry, state: ActionFormState): ActionFieldsResult {
	const fields: Record<string, unknown> = {};
	const errors: Record<string, string> = {};
	for (const field of entry.fields) {
		const built = buildOneField(field, state[field.name], entry.id);
		if (built.error) errors[field.name] = built.error;
		if (built.include) fields[field.name] = built.value;
	}
	const reasons = Object.values(errors);
	return { valid: reasons.length === 0, fields, errors, reasons };
}

/** The workspace id selected as the source for an action, for workspace-scoped path hints. */
export function selectedWorkspaceId(
	entry: Pick<ActionEntry, 'fields'>,
	state: ActionFormState,
): string | null {
	for (const field of entry.fields) {
		if (field.kind !== 'source') continue;
		const raw = state[field.name];
		if (isSourceFormState(raw) && raw.mode === 'workspace') {
			const id = raw.workspaceId.trim();
			if (id) return id;
		}
	}
	return null;
}
