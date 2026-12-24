import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseActionCatalog, type ActionEntry, type FieldDescriptor } from '../../src/lib/actions/catalog';
import { RAW_CATALOG_FIXTURE } from '../../src/lib/actions/catalog-fixture';
import {
	buildActionFields,
	gitRefError,
	initialFormState,
	relativePathError,
	repoShapeError,
	utf8Length,
	validateEditOps,
	validateNamedSources,
	validateTestCases,
	type ActionFormState,
	type FieldState,
	type SourceFormState,
} from '../../src/lib/actions/form';
import {
	actionSubmitBlocker,
	attachJobContext,
	buildJobContext,
	classifyJobTargetResponse,
	isJobSubmission,
	runAction,
	type BuiltRequest,
} from '../../src/lib/actions/run';

const parsed = parseActionCatalog(RAW_CATALOG_FIXTURE);
if (!parsed) throw new Error('catalog fixture did not parse');
const actions: ActionEntry[] = parsed.actions;

afterEach(() => vi.unstubAllGlobals());

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === 'object' && !Array.isArray(value);
}

const UPLOAD_SOURCE: SourceFormState = {
	mode: 'upload',
	uploadId: 'up-1',
	workspaceId: '',
	gitUrl: '',
	gitRef: 'main',
	inlineFiles: [],
};

const JSON_TEXT_BY_NAME: Record<string, string> = {
	inputs: '{}',
	schema: '{}',
	behaviour: '{"cases":[{"name":"c1"}],"sides":{"target":{"kind":"cli","start":["true"]}}}',
	rules: '[]',
	snippets: '[]',
	payload: '{}',
	content: '{}',
	anchors: '[]',
	diagrams: '[{"kind":"class"}]',
	changes: '[{"path":"a.txt","content":"hi"}]',
};

const STRING_BY_NAME: Record<string, string> = {
	diagrams: '[{"kind":"class"}]',
	anchors: '[]',
};

function sampleFieldState(field: FieldDescriptor): FieldState {
	switch (field.kind) {
		case 'boolean':
			return typeof field.default === 'boolean' ? field.default : field.required === true;
		case 'integer':
			return typeof field.default === 'number' ? String(field.default) : String(field.limits?.min ?? 1);
		case 'enum':
			return typeof field.default === 'string' && field.default
				? field.default
				: (field.enum_values?.[0] ?? '');
		case 'list': {
			const itemKind = field.item_kind ?? 'string';
			if (itemKind === 'enum') return [field.enum_values?.[0] ?? 'value'];
			if (itemKind === 'integer') return [String(field.limits?.min ?? 1)];
			if (itemKind === 'path' || itemKind === 'file') return ['src/lib.rs'];
			return ['example'];
		}
		case 'edits':
			return JSON.stringify([{ op: 'write', path: 'src/example.rs', text: 'hello' }]);
		case 'named_sources':
			return JSON.stringify([{ name: 'target', profile: 'rust', source: { kind: 'upload', id: 'up-1' } }]);
		case 'test_cases':
			return JSON.stringify([
				{ name: 'suite::passes', status: 'passed', duration_ms: 12 },
				{ name: 'suite::fails', status: 'failed', message: 'boom' },
			]);
		case 'source':
			return { ...UPLOAD_SOURCE };
		case 'repo':
			return typeof field.default === 'string' && field.default ? field.default : 'owner/repo';
		case 'ref':
			return typeof field.default === 'string' && field.default ? field.default : 'main';
		case 'path':
			return field.name === 'path_prefix' || field.name === 'prefix' || field.name === 'after'
				? 'src'
				: 'src/lib.rs';
		case 'file':
			return 'src/lib.rs';
		case 'symbol':
			return 'example';
		case 'snippet':
			return 'fn main() {}';
		case 'string':
			return STRING_BY_NAME[field.name] ?? 'example';
		case 'text':
			return JSON_TEXT_BY_NAME[field.name] ?? 'example';
		default:
			return '';
	}
}

function requiredSampleState(entry: ActionEntry): ActionFormState {
	const state = initialFormState(entry, []);
	for (const field of entry.fields) {
		if (!field.required) continue;
		state[field.name] = sampleFieldState(field);
	}
	if (entry.id === 'job.image_scan') state.image = 'ghcr.io/example/image:1';
	return state;
}

function sampleFormState(entry: ActionEntry, fillOptional: boolean): ActionFormState {
	const state = requiredSampleState(entry);
	if (!fillOptional) return state;
	for (const field of entry.fields) {
		if (!field.required) state[field.name] = sampleFieldState(field);
	}
	return state;
}

function validateSource(value: unknown): string[] {
	if (!isRecord(value)) return ['source must be an object'];
	const kind = value.kind;
	if (kind === 'workspace' || kind === 'upload') {
		const id = value.id;
		if (typeof id !== 'string' || !/^[A-Za-z0-9._:-]+$/.test(id.trim())) {
			return [`${kind} source needs a valid id`];
		}
		return [];
	}
	if (kind === 'git') {
		const errors: string[] = [];
		if (typeof value.url !== 'string' || !value.url.trim()) errors.push('git source needs a url');
		if (typeof value.ref === 'string') {
			const refError = gitRefError(value.ref);
			if (refError) errors.push(refError);
		}
		return errors;
	}
	if (kind === 'inline') {
		if (!Array.isArray(value.files)) return ['inline source needs files'];
		const errors: string[] = [];
		for (const file of value.files) {
			if (!isRecord(file) || typeof file.path !== 'string' || typeof file.text !== 'string') {
				errors.push('inline file must carry path and text');
				continue;
			}
			const pathError = relativePathError(file.path);
			if (pathError) errors.push(pathError);
		}
		return errors;
	}
	return [`unknown source kind ${String(kind)}`];
}

/** A local mirror of the Rust catalog validator (src/action_catalog/build.rs). */
function payloadErrors(entry: ActionEntry, fields: Record<string, unknown>): string[] {
	const errors: string[] = [];
	const byName = new Map(entry.fields.map((field) => [field.name, field]));
	for (const key of Object.keys(fields)) {
		if (!byName.has(key)) errors.push(`unknown field ${key}`);
	}
	for (const field of entry.fields) {
		const value = fields[field.name];
		const where = field.name;
		if (value === undefined) {
			if (field.required) errors.push(`${where}: is required`);
			continue;
		}
		switch (field.kind) {
			case 'string':
			case 'text':
			case 'path':
			case 'ref':
			case 'repo':
			case 'file':
			case 'symbol':
			case 'snippet': {
				if (typeof value !== 'string') {
					errors.push(`${where}: must be a string`);
					break;
				}
				if (field.limits?.max_length !== undefined && utf8Length(value) > field.limits.max_length) {
					errors.push(`${where}: too long`);
				}
				if (field.limits?.pattern) {
					try {
						if (!new RegExp(field.limits.pattern).test(value)) errors.push(`${where}: pattern`);
					} catch {
						errors.push(`${where}: invalid pattern`);
					}
				}
				if (field.kind === 'repo' && repoShapeError(value)) errors.push(`${where}: repo shape`);
				if (field.kind === 'ref' && gitRefError(value)) errors.push(`${where}: ref shape`);
				if ((field.kind === 'path' || field.kind === 'file') && relativePathError(value)) {
					errors.push(`${where}: path shape`);
				}
				break;
			}
			case 'enum':
				if (typeof value !== 'string' || !(field.enum_values ?? []).includes(value)) {
					errors.push(`${where}: must be one of enum values`);
				}
				break;
			case 'integer':
				if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
					errors.push(`${where}: must be an integer`);
					break;
				}
				if (field.limits?.min !== undefined && value < field.limits.min) {
					errors.push(`${where}: below min`);
				}
				if (field.limits?.max !== undefined && value > field.limits.max) {
					errors.push(`${where}: above max`);
				}
				break;
			case 'boolean':
				if (typeof value !== 'boolean') errors.push(`${where}: must be a boolean`);
				break;
			case 'list': {
				if (!Array.isArray(value)) {
					errors.push(`${where}: must be a list`);
					break;
				}
				if (field.limits?.min_items !== undefined && value.length < field.limits.min_items) {
					errors.push(`${where}: too few items`);
				}
				if (field.limits?.max_items !== undefined && value.length > field.limits.max_items) {
					errors.push(`${where}: too many items`);
				}
				const itemKind = field.item_kind ?? 'string';
				for (const item of value) {
					if (itemKind === 'integer') {
						if (typeof item !== 'number' || !Number.isSafeInteger(item)) {
							errors.push(`${where}: items must be integers`);
						} else if (
							(field.limits?.min !== undefined && item < field.limits.min) ||
							(field.limits?.max !== undefined && item > field.limits.max)
						) {
							errors.push(`${where}: item out of range`);
						}
					} else if (typeof item !== 'string') {
						errors.push(`${where}: items must be strings`);
					} else if (itemKind === 'enum' && !(field.enum_values ?? []).includes(item)) {
						errors.push(`${where}: item not in enum`);
					} else if (field.limits?.max_length !== undefined && utf8Length(item) > field.limits.max_length) {
						errors.push(`${where}: item too long`);
					}
				}
				break;
			}
			case 'source':
				errors.push(...validateSource(value).map((message) => `${where}: ${message}`));
				break;
			case 'edits': {
				if (!Array.isArray(value)) {
					errors.push(`${where}: must be a list`);
					break;
				}
				if (field.limits?.min_items !== undefined && value.length < field.limits.min_items) {
					errors.push(`${where}: too few items`);
				}
				if (field.limits?.max_items !== undefined && value.length > field.limits.max_items) {
					errors.push(`${where}: too many items`);
				}
				errors.push(...validateEditOps(value).map((message) => `${where}: ${message}`));
				break;
			}
			case 'named_sources': {
				if (!Array.isArray(value)) {
					errors.push(`${where}: must be a list`);
					break;
				}
				if (field.limits?.min_items !== undefined && value.length < field.limits.min_items) {
					errors.push(`${where}: too few items`);
				}
				if (field.limits?.max_items !== undefined && value.length > field.limits.max_items) {
					errors.push(`${where}: too many items`);
				}
				errors.push(...validateNamedSources(value).map((message) => `${where}: ${message}`));
				break;
			}
			case 'test_cases': {
				if (!Array.isArray(value)) {
					errors.push(`${where}: must be a list`);
					break;
				}
				if (field.limits?.min_items !== undefined && value.length < field.limits.min_items) {
					errors.push(`${where}: too few items`);
				}
				if (field.limits?.max_items !== undefined && value.length > field.limits.max_items) {
					errors.push(`${where}: too many items`);
				}
				errors.push(...validateTestCases(value).map((message) => `${where}: ${message}`));
				break;
			}
			default:
				errors.push(`${where}: unsupported kind ${String(field.kind)}`);
		}
	}
	return errors;
}

describe('every catalog entry builds a valid typed field payload', () => {
	it('accepts the required fields plus defaults and conforms to every descriptor', () => {
		expect(actions).toHaveLength(307);
		for (const entry of actions) {
			const state = requiredSampleState(entry);
			const built = buildActionFields(entry, state);
			expect(built.valid, `${entry.id}: ${built.reasons.join('; ')}`).toBe(true);
			expect(payloadErrors(entry, built.fields), entry.id).toEqual([]);
			for (const field of entry.fields) {
				if (field.required) {
					expect(built.fields, `${entry.id}.${field.name} required but absent`).toHaveProperty(field.name);
				}
			}
		}
	});

	it('accepts a valid value for every optional field on top of the required baseline', () => {
		for (const entry of actions) {
			const base = requiredSampleState(entry);
			for (const field of entry.fields) {
				if (field.required) continue;
				const state: ActionFormState = { ...base, [field.name]: sampleFieldState(field) };
				const built = buildActionFields(entry, state);
				expect(built.valid, `${entry.id}.${field.name}: ${built.reasons.join('; ')}`).toBe(true);
				expect(payloadErrors(entry, built.fields), `${entry.id}.${field.name}`).toEqual([]);
			}
		}
	});

	it('reports missing required fields and includes required booleans as false/true', () => {
		for (const entry of actions) {
			const built = buildActionFields(entry, {});
			for (const field of entry.fields) {
				if (!field.required) continue;
				if (field.kind === 'boolean') {
					expect(built.fields[field.name], `${entry.id}.${field.name}`).toBe(false);
				} else {
					expect(built.errors[field.name], `${entry.id}.${field.name}`).toContain('required');
				}
			}
			const hasRequiredNonBoolean = entry.fields.some((field) => field.required && field.kind !== 'boolean');
			expect(built.valid, entry.id).toBe(!hasRequiredNonBoolean);
		}
	});

	it('enforces every documented field limit', () => {
		for (const entry of actions) {
			for (const field of entry.fields) {
				const limits = field.limits;
				if (!limits) continue;
				const micro: ActionEntry = {
					id: `${entry.id}.${field.name}`,
					group: entry.group,
					title: entry.title,
					description: entry.description,
					target: entry.target,
					requires_repo: false,
					requires_source: false,
					destructive: false,
					endpoint: entry.endpoint,
					fields: [field],
				};
				const validState: ActionFormState = { [field.name]: sampleFieldState(field) };
				expect(buildActionFields(micro, validState).valid, micro.id).toBe(true);

				if (limits.max_length !== undefined) {
					const tooLong = 'é'.repeat(Math.floor(limits.max_length / 2) + 1);
					let violating: FieldState = tooLong;
					if (field.kind === 'list') violating = [tooLong];
					const built = buildActionFields(micro, { [field.name]: violating });
					expect(built.errors[field.name], `${micro.id} max_length`).toBeDefined();
				}

				if (limits.max_items !== undefined) {
					let violating: FieldState;
					if (field.kind === 'edits') {
						violating = JSON.stringify(
							Array.from({ length: limits.max_items + 1 }, (_, index) => ({
								op: 'delete',
								path: `src/f${index}.rs`,
							})),
						);
					} else if (field.kind === 'named_sources') {
						violating = JSON.stringify(
							Array.from({ length: limits.max_items + 1 }, (_, index) => ({
								name: `s${index}`,
								profile: 'rust',
								source: { kind: 'upload', id: `up-${index}` },
							})),
						);
					} else if (field.kind === 'test_cases') {
						violating = JSON.stringify(
							Array.from({ length: limits.max_items + 1 }, (_, index) => ({
								name: `case_${index}`,
								status: 'passed',
							})),
						);
					} else {
						const itemKind = field.item_kind ?? 'string';
						const item =
							itemKind === 'enum'
								? (field.enum_values?.[0] ?? 'value')
								: itemKind === 'integer'
									? String(limits.min ?? 1)
									: itemKind === 'path' || itemKind === 'file'
										? 'src/lib.rs'
										: 'example';
						violating = Array.from({ length: limits.max_items + 1 }, () => item);
					}
					const built = buildActionFields(micro, { [field.name]: violating });
					expect(built.errors[field.name], `${micro.id} max_items`).toBeDefined();
				}

				if (field.required && limits.min_items !== undefined && limits.min_items > 0) {
					const violating: FieldState = field.kind === 'test_cases' ? '[]' : [];
					const built = buildActionFields(micro, { [field.name]: violating });
					expect(built.errors[field.name], `${micro.id} min_items`).toBeDefined();
				}

				if (field.kind === 'integer' && limits.min !== undefined) {
					const built = buildActionFields(micro, { [field.name]: String(limits.min - 1) });
					expect(built.errors[field.name], `${micro.id} min`).toBeDefined();
					if (limits.max !== undefined && limits.max < Number.MAX_SAFE_INTEGER) {
						const high = buildActionFields(micro, { [field.name]: String(limits.max + 1) });
						expect(high.errors[field.name], `${micro.id} max`).toBeDefined();
					}
				}

				if (field.kind === 'enum') {
					const built = buildActionFields(micro, { [field.name]: 'not-a-real-option' });
					expect(built.errors[field.name], `${micro.id} enum`).toBeDefined();
				}

				if (field.kind === 'list' && field.item_kind === 'enum') {
					const built = buildActionFields(micro, { [field.name]: ['not-a-real-option'] });
					expect(built.errors[field.name], `${micro.id} item enum`).toBeDefined();
				}

				if (field.kind === 'list' && field.item_kind === 'integer' && limits.min !== undefined) {
					const built = buildActionFields(micro, {
						[field.name]: [String(limits.min - 1)],
					});
					expect(built.errors[field.name], `${micro.id} item min`).toBeDefined();
				}
			}
		}
	});

	it('rejects unknown field kinds and unsupported list item kinds instead of falling back', () => {
		const unknownField: ActionEntry = {
			id: 'test.unknown_kind',
			group: 'execution',
			title: 'Unknown',
			description: '',
			target: 'job',
			requires_repo: false,
			requires_source: false,
			destructive: false,
			endpoint: { method: 'POST', path: '/api/jobs' },
			fields: [
				{
					name: 'mystery',
					title: 'Mystery',
					description: '',
					kind: 'mystery_widget',
					required: true,
				},
			],
		};
		const built = buildActionFields(unknownField, { mystery: 'value' });
		expect(built.valid).toBe(false);
		expect(built.errors.mystery).toContain('unsupported field type');

		const badItem: ActionEntry = {
			...unknownField,
			id: 'test.unknown_item',
			fields: [
				{
					name: 'things',
					title: 'Things',
					description: '',
					kind: 'list',
					item_kind: 'source',
					required: true,
				},
			],
		};
		const itemBuilt = buildActionFields(badItem, { things: ['x'] });
		expect(itemBuilt.valid).toBe(false);
		expect(itemBuilt.errors.things).toContain('unsupported list item type');
	});

	it('validates file paths and empty enum value lists', () => {
		const entry: ActionEntry = {
			id: 'test.shapes',
			group: 'workspace',
			title: 'Shapes',
			description: '',
			target: 'workspace',
			requires_repo: false,
			requires_source: false,
			destructive: false,
			endpoint: { method: 'POST', path: '/api/workspaces/read' },
			fields: [
				{ name: 'file', title: 'File', description: '', kind: 'file', required: true },
				{
					name: 'empty_enum',
					title: 'Empty enum',
					description: '',
					kind: 'enum',
					enum_values: [],
					required: true,
				},
			],
		};
		const built = buildActionFields(entry, { file: '../escape.rs', empty_enum: 'anything' });
		expect(built.valid).toBe(false);
		expect(built.errors.file).toContain('Path must not contain');
		expect(built.errors.empty_enum).toContain('no allowed values');
	});

	it('drives build -> send to the declared endpoint for every entry', async () => {
		for (const entry of actions) {
			const state = requiredSampleState(entry);
			const builtFields = buildActionFields(entry, state);
			expect(builtFields.valid, entry.id).toBe(true);
			const calls: { url: string; init: RequestInit }[] = [];
			vi.stubGlobal(
				'fetch',
				vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
					const url = String(input);
					calls.push({ url, init });
					if (url === '/api/actions/build') {
						const built: BuiltRequest = {
							method: entry.endpoint.method,
							path: entry.endpoint.path,
							body: builtFields.fields,
						};
						return jsonResponse(200, built);
					}
					return jsonResponse(200, { id: 'job-contract', status: 'queued' });
				}),
			);
			const outcome = await runAction(entry, builtFields.fields, entry.destructive ? () => true : undefined);
			expect(outcome.status, entry.id).toBe('done');
			expect(
				calls.map((call) => call.url),
				entry.id,
			).toEqual(['/api/actions/build', entry.endpoint.path]);
			expect(JSON.parse(String(calls[0]?.init.body)), entry.id).toEqual({
				action_id: entry.id,
				fields: builtFields.fields,
			});
			expect(JSON.parse(String(calls[1]?.init.body)), entry.id).toEqual(builtFields.fields);
		}
	});
});

describe('destructive actions require confirmation', () => {
	const destructive = actions.filter((entry) => entry.destructive);

	it('covers destructive entries in every execution target', () => {
		expect(destructive.length).toBeGreaterThan(40);
		for (const target of ['job', 'github', 'workspace', 'session']) {
			expect(
				destructive.some((entry) => entry.target === target),
				target,
			).toBe(true);
		}
	});

	it('stops after building when no confirmation gate is supplied', async () => {
		for (const entry of destructive) {
			const sample = requiredSampleState(entry);
			const builtFields = buildActionFields(entry, sample);
			expect(builtFields.valid, entry.id).toBe(true);
			const calls: string[] = [];
			vi.stubGlobal(
				'fetch',
				vi.fn(async (input: RequestInfo | URL) => {
					const url = String(input);
					calls.push(url);
					return jsonResponse(200, {
						method: entry.endpoint.method,
						path: entry.endpoint.path,
						body: builtFields.fields,
					});
				}),
			);
			const outcome = await runAction(entry, builtFields.fields);
			expect(outcome.status, entry.id).toBe('needs_confirmation');
			expect(calls, entry.id).toEqual(['/api/actions/build']);
		}
	});

	it('does not send when the gate declines and sends only when it allows', async () => {
		const sampleEntries = [
			destructive.find((entry) => entry.id === 'workspace.delete'),
			destructive.find((entry) => entry.id === 'git.push'),
			destructive.find((entry) => entry.id === 'session.exec'),
			destructive.find((entry) => entry.id === 'github.gateway.pulls_merge'),
		].filter((entry): entry is ActionEntry => !!entry);
		expect(sampleEntries).toHaveLength(4);
		for (const entry of sampleEntries) {
			const sample = requiredSampleState(entry);
			const builtFields = buildActionFields(entry, sample);
			let sent = 0;
			vi.stubGlobal(
				'fetch',
				vi.fn(async (input: RequestInfo | URL) => {
					const url = String(input);
					if (url === '/api/actions/build') {
						return jsonResponse(200, {
							method: entry.endpoint.method,
							path: entry.endpoint.path,
							body: builtFields.fields,
						});
					}
					sent += 1;
					return jsonResponse(200, { ok: true });
				}),
			);
			const declined = await runAction(entry, builtFields.fields, async () => false);
			expect(declined.status, entry.id).toBe('cancelled');
			expect(sent, entry.id).toBe(0);
			const accepted = await runAction(entry, builtFields.fields, async () => true);
			expect(accepted.status, entry.id).toBe('done');
			expect(sent, entry.id).toBe(1);
		}
	});
});

describe('job-target response shapes and blocked actions', () => {
	it('classifies standard job, wrapped job, batch jobs, evidence bundle and degraded results', () => {
		expect(classifyJobTargetResponse({ id: 'job-1', status: 'queued' })).toEqual({
			kind: 'job',
			id: 'job-1',
		});
		expect(
			classifyJobTargetResponse({
				workspace_id: 'ws-1',
				revision: 1,
				state: 'submitted',
				argv: ['cargo', 'fetch'],
				mutates: true,
				job: { id: 'job-9', status: 'queued' },
				note: 'submission does not prove installation',
			}),
		).toEqual({ kind: 'job', id: 'job-9' });
		expect(classifyJobTargetResponse({ jobs: [{ id: 'job-a' }, { id: 'job-b' }] })).toEqual({
			kind: 'jobs',
			ids: ['job-a', 'job-b'],
		});
		expect(classifyJobTargetResponse({ jobs: [] })).toEqual({ kind: 'jobs', ids: [] });
		expect(
			classifyJobTargetResponse({
				schema: 'coding.evidence/1',
				bundle: 'bug_hunt',
				workspace_id: 'ws-1',
				findings: [],
			}),
		).toEqual({ kind: 'bundle', schema: 'coding.evidence/1', bundle: 'bug_hunt' });
		expect(classifyJobTargetResponse({ schema: 'coding.evidence/1' })).toEqual({
			kind: 'bundle',
			schema: 'coding.evidence/1',
			bundle: '',
		});
		expect(
			classifyJobTargetResponse({
				workspace_id: 'ws-1',
				revision: 1,
				state: 'unavailable',
				reason: 'no manager detected',
				note: 'nothing submitted',
			}),
		).toEqual({ kind: 'result' });
		expect(classifyJobTargetResponse({})).toEqual({ kind: 'unknown' });
		expect(classifyJobTargetResponse(null)).toEqual({ kind: 'unknown' });
		expect(classifyJobTargetResponse({ jobs: [{ id: 'job-a' }, {}] })).toEqual({
			kind: 'unknown',
		});
	});

	it('names the job-target entries whose responses use the wrapped, batch and bundle shapes', () => {
		const byId = new Map(actions.map((entry) => [entry.id, entry]));
		expect(byId.get('packages.install')?.target).toBe('job');
		expect(byId.get('packages.upgrade_in_range')?.target).toBe('job');
		expect(byId.get('testing.batch')?.target).toBe('job');
		expect(byId.get('evidence.bug_hunt')?.target).toBe('workspace');
		expect(byId.get('evidence.test_failure')?.target).toBe('workspace');
	});

	it('catalogues no blocked actions and omits the raw webhook route', () => {
		expect(actions.find((entry) => entry.id === 'webhooks.github.receive')).toBeUndefined();
		const blocked = actions.filter((entry) => actionSubmitBlocker(entry) !== null);
		expect(blocked.map((entry) => entry.id)).toEqual([]);
	});
});

describe('test case outcomes validate like the Rust RecordCase contract', () => {
	it('accepts typed case objects and rejects malformed, duplicate or unbounded ones', () => {
		const record = actions.find((entry) => entry.id === 'testing.history_record');
		expect(record).toBeDefined();
		const cases = record?.fields.find((field) => field.name === 'cases');
		expect(cases?.kind).toBe('test_cases');
		const valid = buildActionFields(record!, {
			workspace_id: 'ws-1',
			cases: JSON.stringify([
				{ name: 'suite::passes', status: 'passed', duration_ms: 5 },
				{ name: 'suite::fails', status: 'failed', message: 'boom' },
				{ name: 'suite::skips', status: 'skipped' },
			]),
		});
		expect(valid.valid, valid.reasons.join('; ')).toBe(true);
		expect(valid.fields.cases).toEqual([
			{ name: 'suite::passes', status: 'passed', duration_ms: 5 },
			{ name: 'suite::fails', status: 'failed', message: 'boom' },
			{ name: 'suite::skips', status: 'skipped' },
		]);

		for (const [label, payload] of [
			['non-object item', JSON.stringify(['not-an-object'])],
			['missing status', JSON.stringify([{ name: 'x' }])],
			['unknown status', JSON.stringify([{ name: 'x', status: 'unknown' }])],
			['unknown field', JSON.stringify([{ name: 'x', status: 'passed', extra: 1 }])],
			[
				'duplicate name',
				JSON.stringify([
					{ name: 'dup', status: 'passed' },
					{ name: ' dup ', status: 'failed' },
				]),
			],
			['empty name', JSON.stringify([{ name: '  ', status: 'passed' }])],
			['overlong name', JSON.stringify([{ name: 'x'.repeat(501), status: 'passed' }])],
			['negative duration', JSON.stringify([{ name: 'x', status: 'passed', duration_ms: -1 }])],
			['oversized duration', JSON.stringify([{ name: 'x', status: 'passed', duration_ms: 604_800_001 }])],
			['non-string message', JSON.stringify([{ name: 'x', status: 'passed', message: 1 }])],
			['not a list', JSON.stringify({ name: 'x', status: 'passed' })],
		] as const) {
			const built = buildActionFields(record!, { workspace_id: 'ws-1', cases: payload });
			expect(built.valid, label).toBe(false);
			expect(built.errors.cases, label).toBeDefined();
		}

		const empty = buildActionFields(record!, { workspace_id: 'ws-1', cases: '[]' });
		expect(empty.valid).toBe(false);
		expect(empty.errors.cases).toContain('required');
		const tooMany = buildActionFields(record!, {
			workspace_id: 'ws-1',
			cases: JSON.stringify(
				Array.from({ length: 501 }, (_, index) => ({ name: `case_${index}`, status: 'passed' })),
			),
		});
		expect(tooMany.valid).toBe(false);
		expect(tooMany.errors.cases).toContain('at most 500 items');

		expect(validateTestCases([{ name: 'ok', status: 'passed' }])).toEqual([]);
	});

	it('enforces min_items on the testing.batch filters list', () => {
		const batch = actions.find((entry) => entry.id === 'testing.batch');
		expect(batch).toBeDefined();
		const source: SourceFormState = {
			mode: 'workspace',
			workspaceId: 'ws-1',
			uploadId: '',
			gitUrl: '',
			gitRef: 'main',
			inlineFiles: [],
		};
		const empty = buildActionFields(batch!, { source, filters: [] });
		expect(empty.valid).toBe(false);
		expect(empty.errors.filters).toContain('required');
		const tooMany = buildActionFields(batch!, {
			source,
			filters: Array.from({ length: 17 }, (_, index) => `filter_${index}`),
		});
		expect(tooMany.valid).toBe(false);
		expect(tooMany.errors.filters).toContain('at most 16 items');
		const valid = buildActionFields(batch!, { source, filters: ['a'] });
		expect(valid.valid, valid.reasons.join('; ')).toBe(true);
	});
});

const BUILT_JOB_BODY: BuiltRequest = {
	method: 'POST',
	path: '/api/jobs',
	body: { kind: 'test', input: { source: { kind: 'workspace', id: 'ws-1' } }, timeout_seconds: 900 },
};

describe('job context attachment contract', () => {
	const context = buildJobContext({
		projectId: 'p-1',
		projectName: 'Console',
		repo: 'nonagenticai/coding',
		actionId: 'contract.scan',
		workspaceId: 'ws-1',
	});

	it('attaches context only to CreateJobRequest job submissions', () => {
		expect(context).toEqual({
			project_id: 'p-1',
			project_name: 'Console',
			repo: 'nonagenticai/coding',
			action_id: 'contract.scan',
			workspace_id: 'ws-1',
		});
		const bodies: Record<string, BuiltRequest> = {
			'contract.scan': {
				method: 'POST',
				path: '/api/contracts/scan',
				body: { mode: 'check' },
			},
			'contract.capabilities': {
				method: 'POST',
				path: '/api/contracts/capabilities',
				body: {},
			},
			'packages.system_script': {
				method: 'POST',
				path: '/api/packages/system/script',
				body: { format: 'shell' },
			},
			'job.test': BUILT_JOB_BODY,
			'testing.run': {
				method: 'POST',
				path: '/api/testing/tests/run',
				body: { kind: 'test', index: {} },
			},
		};
		for (const [id, built] of Object.entries(bodies)) {
			const entryAction = actions.find((item) => item.id === id);
			expect(entryAction, id).toBeDefined();
			const submitsJob = isJobSubmission(entryAction!, built);
			const attached = attachJobContext(entryAction!, built, context);
			// The method and path are never changed by context attachment.
			expect(attached.method, id).toBe(built.method);
			expect(attached.path, id).toBe(built.path);
			if (submitsJob) {
				expect(attached.body, id).toMatchObject({ context });
				expect(built.body, id).not.toHaveProperty('context');
			} else {
				expect(attached, id).toBe(built);
				expect(attached.body, id).not.toHaveProperty('context');
			}
		}
		// Every job-target action that only changes the endpoint away from /api/jobs stays untouched.
		const contractScan = actions.find((item) => item.id === 'contract.scan')!;
		expect(isJobSubmission(contractScan, bodies['contract.scan']!)).toBe(false);
		// Non-job targets are never job submissions even on /api/jobs.
		expect(isJobSubmission({ target: 'workspace' }, { method: 'POST', path: '/api/jobs', body: {} })).toBe(
			false,
		);
	});
});
