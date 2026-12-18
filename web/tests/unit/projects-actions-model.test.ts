import { describe, expect, it } from 'vitest';
import type { ProjectRepo } from '../../src/lib/api/types';
import {
	filterActions,
	fieldLimitsText,
	groupActions,
	groupLabel,
	parseActionCatalog,
	targetLabel,
	type ActionEntry,
	type FieldDescriptor,
} from '../../src/lib/actions/catalog';
import {
	allowedSourceModes,
	buildActionFields,
	initialFormState,
	initialSourceState,
	projectGitRepos,
	sourceModeChoices,
	sourceStateToValue,
	validateEditOps,
	validateNamedSources,
	type ActionFormState,
	type SourceFormState,
} from '../../src/lib/actions/form';
import { describeConfirmation } from '../../src/lib/actions/run';

function field(overrides: Partial<FieldDescriptor> & { name: string; kind: string }): FieldDescriptor {
	return {
		title: overrides.name,
		description: '',
		required: false,
		...overrides,
	};
}

function action(overrides: Partial<ActionEntry> = {}): ActionEntry {
	return {
		id: 'job.test',
		group: 'execution',
		title: 'Run tests',
		description: 'Run the test suite.',
		target: 'job',
		binding: { surface: 'job', operation: 'test' },
		requires_repo: false,
		requires_source: false,
		destructive: false,
		endpoint: { method: 'POST', path: '/api/jobs' },
		fields: [],
		...overrides,
	};
}

const repos: ProjectRepo[] = [
	{
		workspace_id: 'ws-1',
		name: 'web',
		position: 0,
		revision: 1,
		files: 4,
		bytes: 100,
		base_kind: 'upload',
	},
	{
		workspace_id: 'ws-2',
		name: 'coding',
		position: 1,
		revision: 1,
		files: 9,
		bytes: 200,
		base_kind: 'git',
		base_repo: 'nonagenticai/coding',
		base_ref: 'main',
	},
	{
		workspace_id: 'ws-3',
		name: 'tool',
		position: 2,
		revision: 1,
		files: 2,
		bytes: 50,
		base_kind: 'git',
		base_repo: 'https://github.com/acme/tool.git',
		base_ref: 'main',
	},
];

function sourceState(patch: Partial<SourceFormState> = {}): SourceFormState {
	return {
		mode: 'workspace',
		workspaceId: '',
		uploadId: '',
		gitUrl: '',
		gitRef: 'main',
		inlineFiles: [],
		...patch,
	};
}

describe('action catalogue parsing, grouping and filtering', () => {
	const raw = {
		version: '1',
		actions: [
			{
				id: 'job.test',
				group: 'execution',
				title: 'Run tests',
				description: 'Run the test suite.',
				target: 'job',
				binding: { surface: 'job', operation: 'test' },
				requires_repo: false,
				requires_source: true,
				destructive: false,
				endpoint: { method: 'POST', path: '/api/jobs' },
				fields: [
					{
						name: 'source',
						title: 'Source',
						description: 'Where the code comes from.',
						kind: 'source',
						required: true,
					},
				],
			},
			{
				id: 'github.pr_comment',
				group: 'github',
				title: 'Comment on PR',
				description: 'Posts a comment.',
				target: 'job',
				destructive: true,
				endpoint: { method: 'POST', path: '/api/jobs' },
				fields: [
					{
						name: 'repo',
						title: 'Repository',
						description: 'owner/name',
						kind: 'repo',
						required: true,
					},
				],
			},
			{
				id: 'scan.run',
				group: 'security',
				title: 'Secret scan',
				description: 'Scans for secrets.',
				target: 'job',
				endpoint: { method: 'POST', path: '/api/jobs' },
				fields: [],
			},
			{
				id: 'workspace.apply',
				group: 'workspace',
				title: 'Apply edits',
				description: 'Applies edits.',
				target: 'workspace',
				destructive: true,
				endpoint: { method: 'POST', path: '/api/workspaces/apply' },
				fields: [
					{
						name: 'changes',
						title: 'Changes',
						description: 'Edit ops.',
						kind: 'edits',
					},
				],
			},
			{
				id: 'annotations.list',
				group: 'annotations',
				title: 'List annotations',
				description: 'Evidence annotations.',
				target: 'workspace',
				endpoint: { method: 'POST', path: '/api/annotations/list' },
				fields: [],
			},
		],
	};

	it('rejects non-catalogue responses and normalises entries/fields', () => {
		expect(parseActionCatalog(null)).toBeNull();
		expect(parseActionCatalog({})).toBeNull();
		expect(parseActionCatalog({ actions: 'nope' })).toBeNull();
		expect(parseActionCatalog({ version: '1', actions: [] })).toEqual({ version: '1', actions: [] });
		const catalog = parseActionCatalog({
			version: '1',
			actions: [
				{ id: 'x.one', fields: [{ name: 'a', kind: 'string', title: 'A', required: true }] },
				{ title: 'missing id' },
			],
		});
		expect(catalog?.actions).toHaveLength(1);
		expect(catalog?.actions[0]?.id).toBe('x.one');
		expect(catalog?.actions[0]?.group).toBe('other');
		expect(catalog?.actions[0]?.endpoint).toEqual({ method: 'POST', path: '' });
		expect(catalog?.actions[0]?.fields[0]).toMatchObject({ name: 'a', kind: 'string', required: true });
	});

	it('groups actions in documented order with human labels', () => {
		const catalog = parseActionCatalog(raw);
		expect(catalog).not.toBeNull();
		const groups = groupActions(catalog?.actions ?? []);
		expect(groups.map((group) => group.label)).toEqual([
			'Execution',
			'Security',
			'Github',
			'Workspace',
			'Annotations',
		]);
		expect(groups.flatMap((group) => group.actions.map((entry) => entry.id))).toEqual([
			'job.test',
			'scan.run',
			'github.pr_comment',
			'workspace.apply',
			'annotations.list',
		]);
		expect(groupLabel('execution')).toBe('Execution');
		expect(groupLabel('github')).toBe('Github');
		expect(groupLabel('custom_group')).toBe('Custom Group');
		expect(targetLabel('job')).toBe('Job');
		expect(targetLabel('github')).toBe('GitHub');
		expect(targetLabel('session')).toBe('Session');
	});

	it('filters by all search terms and by target', () => {
		const actions = parseActionCatalog(raw)?.actions ?? [];
		expect(filterActions(actions, 'secret').map((entry) => entry.id)).toEqual(['scan.run']);
		expect(filterActions(actions, 'comment repo').map((entry) => entry.id)).toEqual(['github.pr_comment']);
		expect(filterActions(actions, 'workspace').map((entry) => entry.id)).toEqual(['workspace.apply']);
		expect(filterActions(actions, '').length).toBe(5);
		expect(filterActions(actions, '', 'workspace').map((entry) => entry.id)).toEqual([
			'workspace.apply',
			'annotations.list',
		]);
		expect(filterActions(actions, 'secret', 'workspace')).toEqual([]);
	});

	it('describes field limits for the UI', () => {
		expect(
			fieldLimitsText(
				field({
					name: 'timeout_seconds',
					kind: 'integer',
					required: true,
					limits: { min: 1, max: 86_400 },
				}),
			),
		).toBe('Required · 1..86400');
		expect(fieldLimitsText(field({ name: 'description', kind: 'string', limits: { max_length: 350 } }))).toBe(
			'max 350 bytes',
		);
		expect(fieldLimitsText(field({ name: 'argv', kind: 'list', limits: { max_items: 64 } }))).toBe(
			'at most 64 items',
		);
	});
});

describe('action form defaults from descriptors and project repositories', () => {
	it('pre-fills source from the first project workspace, repo from a git repo and descriptor defaults', () => {
		const entry = action({
			fields: [
				field({ name: 'source', title: 'Source', kind: 'source', required: true }),
				field({ name: 'repo', title: 'Repository', kind: 'repo', required: true }),
				field({
					name: 'timeout_seconds',
					title: 'Timeout (seconds)',
					kind: 'integer',
					default: 900,
					limits: { min: 1, max: 86_400 },
				}),
				field({
					name: 'profile',
					title: 'Profile',
					kind: 'enum',
					enum_values: ['rust', 'python'],
					default: 'rust',
				}),
				field({ name: 'coverage', title: 'Coverage', kind: 'boolean', default: true }),
				field({
					name: 'build_args',
					title: 'Build args',
					kind: 'list',
					item_kind: 'string',
					default: ['--release'],
				}),
			],
		});
		const state = initialFormState(entry, repos);
		expect(state.source).toMatchObject({ mode: 'workspace', workspaceId: 'ws-1' });
		expect(state.repo).toBe('nonagenticai/coding');
		expect(state.timeout_seconds).toBe('900');
		expect(state.profile).toBe('rust');
		expect(state.coverage).toBe(true);
		expect(state.build_args).toEqual(['--release']);

		const built = buildActionFields(entry, state);
		expect(built.valid).toBe(true);
		expect(built.fields).toEqual({
			source: { kind: 'workspace', id: 'ws-1' },
			repo: 'nonagenticai/coding',
			timeout_seconds: 900,
			profile: 'rust',
			coverage: true,
			build_args: ['--release'],
		});
		expect(projectGitRepos(repos)).toEqual(['nonagenticai/coding', 'acme/tool']);
	});

	it('leaves optional sources omitted even when project workspaces exist', () => {
		const entry = action({
			fields: [field({ name: 'source', title: 'Source', kind: 'source', required: false })],
		});
		const state = initialFormState(entry, []);
		expect(state.source).toMatchObject({ mode: 'none' });
		const built = buildActionFields(entry, state);
		expect(built.valid).toBe(true);
		expect(built.fields).toEqual({});
		expect(initialSourceState(entry.fields[0]!, repos)).toMatchObject({ mode: 'none' });
	});

	it('omits the optional image_scan source so image and source are never sent together', () => {
		const entry = action({
			id: 'job.image_scan',
			fields: [
				field({ name: 'source', title: 'Source', kind: 'source', required: false }),
				field({ name: 'image', title: 'Image', kind: 'string' }),
				field({
					name: 'timeout_seconds',
					title: 'Timeout (seconds)',
					kind: 'integer',
					default: 900,
				}),
			],
		});
		const state = initialFormState(entry, repos);
		expect(state.source).toMatchObject({ mode: 'none' });
		state.image = 'ghcr.io/acme/app:1.2.3';
		const built = buildActionFields(entry, state);
		expect(built.valid).toBe(true);
		expect(built.fields).toEqual({
			image: 'ghcr.io/acme/app:1.2.3',
			timeout_seconds: 900,
		});
		expect(built.fields).not.toHaveProperty('source');
	});

	it('restricts workspace.create to upload/git sources and allows omitting the source', () => {
		const entry = action({
			id: 'workspace.create',
			target: 'workspace',
			endpoint: { method: 'POST', path: '/api/workspaces' },
			fields: [field({ name: 'source', title: 'Source', kind: 'source', required: false })],
		});
		const sourceField = entry.fields[0]!;
		expect(allowedSourceModes('workspace.create', sourceField)).toEqual(['upload', 'git']);
		expect(sourceModeChoices('workspace.create', sourceField)).toEqual(['none', 'upload', 'git']);
		expect(allowedSourceModes('job.test', sourceField)).toEqual(['workspace', 'upload', 'git', 'inline']);
		expect(
			allowedSourceModes(
				undefined,
				field({
					name: 'source',
					title: 'Source',
					kind: 'source',
					description: "Where the new workspace's tree comes from: an upload or a GitHub source.",
				}),
			),
		).toEqual(['upload', 'git']);

		const state = initialFormState(entry, repos);
		expect(state.source).toMatchObject({ mode: 'none' });
		const empty = buildActionFields(entry, state);
		expect(empty.valid).toBe(true);
		expect(empty.fields).toEqual({});

		const workspace = buildActionFields(entry, {
			source: sourceState({ mode: 'workspace', workspaceId: 'ws-1' }),
		});
		expect(workspace.valid).toBe(false);
		expect(workspace.errors.source).toContain('workspace source is not accepted');

		const inline = buildActionFields(entry, {
			source: sourceState({
				mode: 'inline',
				inlineFiles: [{ path: 'a.txt', text: 'hello' }],
			}),
		});
		expect(inline.valid).toBe(false);
		expect(inline.errors.source).toContain('inline source is not accepted');

		const upload = buildActionFields(entry, {
			source: sourceState({ mode: 'upload', uploadId: 'up-1' }),
		});
		expect(upload.valid).toBe(true);
		expect(upload.fields).toEqual({ source: { kind: 'upload', id: 'up-1' } });

		const git = buildActionFields(entry, {
			source: sourceState({ mode: 'git', gitUrl: 'acme/app', gitRef: 'main' }),
		});
		expect(git.valid).toBe(true);
		expect(git.fields).toEqual({
			source: { kind: 'git', url: 'https://github.com/acme/app', ref: 'main' },
		});
	});

	it('uses a source descriptor default when supplied', () => {
		const entry = action({
			fields: [
				field({
					name: 'source',
					title: 'Source',
					kind: 'source',
					required: true,
					default: { kind: 'git', url: 'https://github.com/acme/tool', ref: 'release' },
				}),
			],
		});
		const state = initialFormState(entry, repos);
		expect(state.source).toMatchObject({
			mode: 'git',
			gitUrl: 'https://github.com/acme/tool',
			gitRef: 'release',
		});
		expect(buildActionFields(entry, state).fields).toEqual({
			source: { kind: 'git', url: 'https://github.com/acme/tool', ref: 'release' },
		});
	});

	it('populates list item enum choices and preserves defaults', () => {
		const entry = action({
			fields: [
				field({
					name: 'families',
					title: 'Families',
					kind: 'list',
					item_kind: 'enum',
					enum_values: ['structure', 'complexity'],
					default: ['structure'],
				}),
			],
		});
		const state = initialFormState(entry, repos);
		expect(state.families).toEqual(['structure']);
		expect(buildActionFields(entry, state).fields).toEqual({ families: ['structure'] });
	});
});

describe('action form validation (required fields and limits)', () => {
	it('reports required fields as errors and blocks an invalid payload', () => {
		const entry = action({
			fields: [
				field({ name: 'title', title: 'PR title', kind: 'string', required: true }),
				field({ name: 'repo', title: 'Repository', kind: 'repo', required: true }),
				field({ name: 'argv', title: 'argv', kind: 'list', item_kind: 'string', required: true }),
				field({
					name: 'profile',
					title: 'Profile',
					kind: 'enum',
					enum_values: ['rust', 'python'],
					required: true,
				}),
			],
		});
		const state: ActionFormState = {
			title: '   ',
			repo: '',
			argv: [],
			profile: '',
		};
		const built = buildActionFields(entry, state);
		expect(built.valid).toBe(false);
		expect(built.errors.title).toContain('PR title is required');
		expect(built.errors.repo).toContain('Repository is required');
		expect(built.errors.argv).toContain('argv is required');
		expect(built.errors.profile).toContain('Profile is required');
		expect(built.reasons).toHaveLength(4);
	});

	it('validates repo shape, enum values, integer ranges, byte length, pattern and list limits', () => {
		const entry = action({
			fields: [
				field({ name: 'repo', title: 'Repository', kind: 'repo' }),
				field({
					name: 'profile',
					title: 'Profile',
					kind: 'enum',
					enum_values: ['rust', 'python'],
				}),
				field({
					name: 'timeout',
					title: 'Timeout',
					kind: 'integer',
					limits: { min: 1, max: 10 },
				}),
				field({
					name: 'label',
					title: 'Label',
					kind: 'string',
					limits: { max_length: 3, pattern: '^[a-z]+$' },
				}),
				field({
					name: 'tags',
					title: 'Tags',
					kind: 'list',
					item_kind: 'string',
					limits: { max_items: 2 },
				}),
				field({
					name: 'checks',
					title: 'Checks',
					kind: 'list',
					item_kind: 'enum',
					enum_values: ['secret', 'deps'],
				}),
				field({
					name: 'numbers',
					title: 'Numbers',
					kind: 'list',
					item_kind: 'integer',
					limits: { min: 1, max: 5 },
				}),
			],
		});
		const built = buildActionFields(entry, {
			repo: 'not-a-repo',
			profile: 'go',
			timeout: '11',
			label: 'éé', // 4 UTF-8 bytes, over the 3-byte limit
			tags: ['a', 'b', 'c'],
			checks: ['secret', 'other'],
			numbers: ['1', '9', 'x'],
		});
		expect(built.valid).toBe(false);
		expect(built.errors.repo).toContain('owner/name');
		expect(built.errors.profile).toBe('Profile must be one of: rust, python.');
		expect(built.errors.timeout).toBe('Timeout must be at most 10.');
		expect(built.errors.label).toBe('Label must be at most 3 bytes (got 4).');
		expect(built.errors.tags).toBe('Tags must have at most 2 items.');
		expect(built.errors.checks).toContain('item 2 must be one of: secret, deps');
		expect(built.errors.numbers).toContain('item 2 must be at most 5');
	});

	it('accepts boundary values and reports non-integer and pattern failures', () => {
		const entry = action({
			fields: [
				field({ name: 'count', title: 'Count', kind: 'integer', limits: { min: 1, max: 10 } }),
				field({ name: 'code', title: 'Code', kind: 'string', limits: { pattern: '^[A-Z]{2}$' } }),
				field({ name: 'none', title: 'None', kind: 'string', limits: { max_length: 2 } }),
			],
		});
		const ok = buildActionFields(entry, { count: '10', code: 'AB', none: 'ok' });
		expect(ok.valid).toBe(true);
		expect(ok.fields).toEqual({ count: 10, code: 'AB', none: 'ok' });

		const bad = buildActionFields(entry, { count: '1.5', code: 'abc', none: 'long' });
		expect(bad.valid).toBe(false);
		expect(bad.errors.count).toBe('Count must be a whole number.');
		expect(bad.errors.code).toBe('Code must match the pattern ^[A-Z]{2}$.');
		expect(bad.errors.none).toBe('None must be at most 2 bytes (got 4).');
	});

	it('includes required booleans and omits empty optional fields', () => {
		const entry = action({
			fields: [
				field({ name: 'draft', title: 'Draft', kind: 'boolean', required: true }),
				field({ name: 'note', title: 'Note', kind: 'string' }),
				field({ name: 'optional_flag', title: 'Flag', kind: 'boolean' }),
			],
		});
		const built = buildActionFields(entry, { draft: false, note: '', optional_flag: false });
		expect(built.valid).toBe(true);
		expect(built.fields).toEqual({ draft: false });
	});
});

describe('source payload builder', () => {
	const fieldSource = field({ name: 'source', title: 'Source', kind: 'source', required: true });

	it('builds workspace, upload and git sources', () => {
		expect(sourceStateToValue(sourceState({ mode: 'workspace', workspaceId: 'ws-2' }))).toEqual({
			value: { kind: 'workspace', id: 'ws-2' },
			error: null,
		});
		expect(sourceStateToValue(sourceState({ mode: 'upload', uploadId: 'up-1' }))).toEqual({
			value: { kind: 'upload', id: 'up-1' },
			error: null,
		});
		expect(
			sourceStateToValue(sourceState({ mode: 'git', gitUrl: 'https://github.com/acme/tool', gitRef: 'dev' })),
		).toEqual({
			value: { kind: 'git', url: 'https://github.com/acme/tool', ref: 'dev' },
			error: null,
		});
		expect(sourceStateToValue(sourceState({ mode: 'git', gitUrl: 'acme/tool', gitRef: '' }))).toEqual({
			value: { kind: 'git', url: 'https://github.com/acme/tool', ref: 'main' },
			error: null,
		});
	});

	it('builds inline sources and validates paths and duplicates', () => {
		expect(
			sourceStateToValue(
				sourceState({
					mode: 'inline',
					inlineFiles: [
						{ path: 'src/lib.rs', text: 'pub fn x() {}' },
						{ path: '', text: '' },
					],
				}),
			),
		).toEqual({
			value: { kind: 'inline', files: [{ path: 'src/lib.rs', text: 'pub fn x() {}' }] },
			error: null,
		});
		expect(
			sourceStateToValue(sourceState({ mode: 'inline', inlineFiles: [{ path: '', text: 'x' }] })).error,
		).toContain('needs a path');
		expect(
			sourceStateToValue(sourceState({ mode: 'inline', inlineFiles: [{ path: '/abs.rs', text: 'x' }] }))
				.error,
		).toContain('must be a relative path');
		expect(
			sourceStateToValue(
				sourceState({
					mode: 'inline',
					inlineFiles: [
						{ path: 'a.rs', text: '' },
						{ path: 'a.rs', text: '' },
					],
				}),
			).error,
		).toContain('repeat path');
		expect(sourceStateToValue(sourceState({ mode: 'inline', inlineFiles: [] })).error).toContain(
			'Add at least one inline file',
		);
	});

	it('rejects invalid workspace/upload ids, git urls and refs', () => {
		expect(sourceStateToValue(sourceState({ mode: 'workspace', workspaceId: '' })).error).toBe(
			'Workspace id is required.',
		);
		expect(sourceStateToValue(sourceState({ mode: 'workspace', workspaceId: 'bad id' })).error).toBe(
			'Workspace id must not contain spaces or special characters.',
		);
		expect(sourceStateToValue(sourceState({ mode: 'upload', uploadId: '' })).error).toBe(
			'Upload id is required.',
		);
		expect(
			sourceStateToValue(sourceState({ mode: 'git', gitUrl: 'ftp://example.com/x', gitRef: 'main' })).error,
		).toContain('http(s) URL');
		expect(
			sourceStateToValue(sourceState({ mode: 'git', gitUrl: 'acme/tool', gitRef: '../bad' })).error,
		).toContain('must not contain ".."');
	});

	it('omits an optional source in none mode but requires a required one', () => {
		const requiredEntry = action({ fields: [fieldSource] });
		const required = buildActionFields(requiredEntry, { source: sourceState({ mode: 'none' }) });
		expect(required.valid).toBe(false);
		expect(required.errors.source).toBe('Source is required.');

		const optionalEntry = action({
			fields: [field({ name: 'source', title: 'Source', kind: 'source' })],
		});
		const optional = buildActionFields(optionalEntry, { source: sourceState({ mode: 'none' }) });
		expect(optional.valid).toBe(true);
		expect(optional.fields).toEqual({});
	});
});

describe('edits and named_sources payload builders', () => {
	const editsEntry = action({
		fields: [
			field({
				name: 'changes',
				title: 'Changes',
				kind: 'edits',
				required: true,
				limits: { max_items: 3 },
			}),
		],
	});

	it('accepts every known edit operation shape', () => {
		const ops = [
			{ op: 'write', path: 'src/a.rs', text: 'fn main() {}' },
			{ op: 'edit', path: 'src/a.rs', old_text: 'main', new_text: 'run' },
			{ op: 'patch', path: 'src/b.rs', diff: '--- a\n+++ b\n' },
		];
		const built = buildActionFields(editsEntry, { changes: JSON.stringify(ops) });
		expect(built.valid).toBe(true);
		expect(built.fields.changes).toEqual(ops);
		expect(validateEditOps(ops)).toEqual([]);
		expect(
			validateEditOps([
				{ op: 'mkdir', path: 'docs' },
				{ op: 'delete', path: 'old.rs' },
				{ op: 'move', from: 'a.rs', to: 'b.rs' },
				{ op: 'copy', from: 'a.rs', to: 'c.rs' },
				{ op: 'write', path: 'bin.rs', base64: 'AA==', encoding: 'base64', executable: true },
			]),
		).toEqual([]);
	});

	it('reports invalid JSON, unknown ops, missing fields and write text/base64 rules', () => {
		expect(validateEditOps(null)).toEqual(['must be a list of edit operations']);
		expect(validateEditOps([{ op: 'explode', path: 'x' }])).toContain('item 1: unknown op "explode"');
		expect(validateEditOps([{ op: 'delete' }])).toContain('item 1: path must be a string');
		expect(validateEditOps([{ op: 'write', path: 'a.rs' }])).toContain('item 1: write needs text or base64');
		expect(validateEditOps([{ op: 'write', path: 'a.rs', text: 'x', base64: 'AA==' }])).toContain(
			'item 1: write needs exactly one of text or base64',
		);
		expect(validateEditOps([{ op: 'delete', path: 'a.rs', extra: true }])).toContain(
			'item 1: unknown field "extra"',
		);
		expect(validateEditOps([{ op: 'write', path: 'a.rs', text: 'x', encoding: 'hex' }])).toContain(
			'item 1: encoding must be "base64" or "gzip+base64"',
		);

		const badJson = buildActionFields(editsEntry, { changes: '{not json' });
		expect(badJson.valid).toBe(false);
		expect(badJson.errors.changes).toContain('must be valid JSON');
		const notList = buildActionFields(editsEntry, { changes: '{"op":"delete"}' });
		expect(notList.errors.changes).toContain('must be a list');
		const tooMany = buildActionFields(editsEntry, {
			changes: JSON.stringify([
				{ op: 'delete', path: 'a' },
				{ op: 'delete', path: 'b' },
				{ op: 'delete', path: 'c' },
				{ op: 'delete', path: 'd' },
			]),
		});
		expect(tooMany.errors.changes).toContain('at most 3 items');
		const empty = buildActionFields(editsEntry, { changes: '' });
		expect(empty.errors.changes).toBe('Changes is required.');
		const emptyList = buildActionFields(editsEntry, { changes: '[]' });
		expect(emptyList.errors.changes).toBe('Changes is required.');
	});

	const namedEntry = action({
		fields: [
			field({
				name: 'sources',
				title: 'Named sources',
				kind: 'named_sources',
				required: true,
			}),
		],
	});

	it('accepts valid named sources and rejects bad profiles/sources', () => {
		const sources = [
			{ name: 'target', profile: 'rust', source: { kind: 'workspace', id: 'ws-2' } },
			{
				name: 'origin',
				profile: 'python',
				source: { kind: 'inline', files: [{ path: 'a.py', text: 'x = 1' }] },
			},
		];
		expect(validateNamedSources(sources)).toEqual([]);
		const built = buildActionFields(namedEntry, { sources: JSON.stringify(sources) });
		expect(built.valid).toBe(true);
		expect(built.fields.sources).toEqual(sources);

		expect(
			validateNamedSources([{ name: '', profile: 'go', source: { kind: 'upload', id: 'u' } }]),
		).toContain('item 1: name is required');
		expect(
			validateNamedSources([{ name: 'a', profile: 'cobol', source: { kind: 'upload', id: 'u' } }]),
		).toContain('item 1: profile must be one of rust, python, js, go, c, java, csharp');
		expect(validateNamedSources([{ name: 'a', profile: 'go', source: { kind: 'weird' } }])).toContain(
			'item 1: unknown source kind "weird"',
		);
		expect(buildActionFields(namedEntry, { sources: '[]' }).errors.sources).toBe(
			'Named sources is required.',
		);
		expect(buildActionFields(namedEntry, { sources: 'not json' }).errors.sources).toContain(
			'must be valid JSON',
		);
	});
});

describe('destructive confirmation details', () => {
	it('names the exact action, endpoint and target values from a job built body', () => {
		const entry = action({
			id: 'job.github_op',
			title: 'Deliver branch and PR',
			destructive: true,
			fields: [],
		});
		const built = {
			method: 'post',
			path: '/api/jobs',
			body: {
				kind: 'github_op',
				input: {
					source: { kind: 'workspace', id: 'ws-2' },
					profile: 'rust',
					output: {
						repo: 'acme/tool',
						base: 'main',
						title: 'Add feature',
						body: 'Fixes the bug',
						path: 'src/lib.rs',
					},
				},
				timeout_seconds: 900,
			},
		};
		const details = describeConfirmation(entry, built);
		expect(details.actionId).toBe('job.github_op');
		expect(details.actionTitle).toBe('Deliver branch and PR');
		expect(details.endpoint).toBe('POST /api/jobs');
		const byLabel = Object.fromEntries(details.targets.map((row) => [row.label, row.value]));
		expect(byLabel.Repository).toBe('acme/tool');
		expect(byLabel.Workspace).toBe('ws-2');
		expect(byLabel.Path).toBe('src/lib.rs');
		expect(byLabel['Body text']).toBe('Fixes the bug');
		expect(byLabel.Title).toBe('Add feature');
		expect(byLabel['Base ref']).toBe('main');
	});

	it('names workspace ids and edit operations for a workspace built body', () => {
		const entry = action({
			id: 'workspace.op_delete',
			title: 'Delete file',
			target: 'workspace',
			destructive: true,
			endpoint: { method: 'POST', path: '/api/workspaces/apply' },
		});
		const details = describeConfirmation(entry, {
			method: 'POST',
			path: '/api/workspaces/apply',
			body: { id: 'ws-1', ops: [{ op: 'delete', path: 'src/old.rs', extra: 'ignored' }] },
		});
		expect(details.endpoint).toBe('POST /api/workspaces/apply');
		const byLabel = Object.fromEntries(details.targets.map((row) => [row.label, row.value]));
		expect(byLabel.Workspace).toBe('ws-1');
		expect(byLabel['Edit operation']).toBe('delete src/old.rs');
	});

	it('summarises upload, git and inline sources when no other targets exist', () => {
		const entry = action({ id: 'x', target: 'workspace' });
		const upload = describeConfirmation(entry, {
			method: 'POST',
			path: '/api/workspaces',
			body: { source: { kind: 'upload', id: 'up-9' } },
		});
		expect(upload.targets).toEqual([{ label: 'Uploaded source', value: 'up-9' }]);
		const git = describeConfirmation(entry, {
			method: 'POST',
			path: '/api/workspaces',
			body: { source: { kind: 'git', url: 'https://github.com/acme/tool', ref: 'main' } },
		});
		expect(git.targets).toEqual([
			{ label: 'Git source', value: 'https://github.com/acme/tool' },
			{ label: 'Ref', value: 'main' },
		]);
		const inline = describeConfirmation(entry, {
			method: 'POST',
			path: '/api/workspaces',
			body: {
				source: {
					kind: 'inline',
					files: [
						{ path: 'a.rs', text: '' },
						{ path: 'b.rs', text: '' },
					],
				},
			},
		});
		expect(inline.targets).toEqual([{ label: 'Inline files', value: 'a.rs, b.rs' }]);
	});
});
