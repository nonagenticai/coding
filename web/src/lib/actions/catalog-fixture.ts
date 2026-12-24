// Fixture mirroring the serialized shape of GET /api/actions (src/action_catalog/*.rs).
//
// Every entry in the Rust catalog (`catalog()` in src/action_catalog/mod.rs) is represented here
// with the exact JSON keys the serde structs emit: optional FieldDescriptor/FieldLimits members
// are omitted when absent, bindings carry `surface` + `operation`, and every endpoint is POST.
// The contract test parses this fixture with `parseActionCatalog` and drives the typed form model
// and widgets over every entry and every field kind.

export const FIXTURE_VERSION = '1';

export const FIXTURE_FIELD_KINDS = [
	'string',
	'text',
	'enum',
	'integer',
	'boolean',
	'list',
	'path',
	'ref',
	'repo',
	'source',
	'file',
	'symbol',
	'snippet',
	'edits',
	'named_sources',
	'test_cases',
] as const;

export const FIXTURE_GROUPS = [
	'execution',
	'analysis',
	'security',
	'github',
	'workspace',
	'contracts',
	'testing',
	'quality',
	'sessions',
	'packages',
	'annotations',
	'projects',
] as const;

export const FIXTURE_TARGETS = ['job', 'github', 'workspace', 'session'] as const;

const I64_MAX = 9_223_372_036_854_775_807;
const U32_MAX = 4_294_967_295;

const PROFILES = ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'];
const ANALYZE_FAMILIES = [
	'structure',
	'complexity',
	'duplication',
	'dependency',
	'quality',
	'hunts',
	'documentation',
	'design',
	'tests',
	'data_architecture',
];
const GITHUB_OPERATIONS = [
	'pr_state',
	'pr_checks',
	'pr_files',
	'pr_comments',
	'issue',
	'issue_comments',
	'branch',
	'compare',
	'pr_comment',
	'issue_comment',
];
const EVALUATE_KINDS = ['check', 'test', 'lint', 'build'];
const CONTRACT_MODES = ['check', 'dead_surface', 'flow', 'graphql'];
const STEP_KINDS = ['test', 'check', 'lint', 'build'];
const REPORT_FORMATS = ['junit', 'trx', 'go_test_json'];
const COVERAGE_FORMATS = [
	'lcov',
	'pytest_json',
	'llvm_cov_json',
	'go_coverprofile',
	'istanbul_json',
	'jacoco',
	'cobertura',
	'gcovr',
];
const PACKAGE_MANAGERS = ['cargo', 'uv', 'pip', 'poetry', 'npm', 'pnpm', 'yarn', 'bun'];
const ECOSYSTEMS = ['rust', 'python', 'javascript'];
const SYSTEM_MANAGERS = ['apt-get', 'apk', 'dnf', 'yum', 'brew', 'pacman', 'zypper'];
const SCRIPT_FORMATS = ['shell'];
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const SECURITY_LEVELS = ['strict', 'standard', 'relaxed'];
const SCAN_TYPES = ['full', 'quick', 'targeted'];
const VALIDATION_LANGUAGES = [
	'rust',
	'python',
	'javascript',
	'typescript',
	'tsx',
	'go',
	'c',
	'cpp',
	'java',
	'csharp',
];
const SECURITY_LANGUAGES = [
	'rust',
	'python',
	'javascript',
	'typescript',
	'go',
	'java',
	'csharp',
	'c',
	'cpp',
	'ruby',
	'php',
	'shell',
	'yaml',
	'dockerfile',
	'terraform',
];
const ANALYSES = ['cycles', 'coupling', 'routes', 'dead_code', 'boundaries'];
const STATES = ['open', 'closed', 'all'];
const WRITE_STATES = ['open', 'closed'];
const REVIEW_EVENTS = ['approve', 'request_changes', 'comment'];
const MERGE_METHODS = ['merge', 'squash', 'rebase'];
const INSIGHT_TYPES = ['architecture', 'security', 'performance', 'maintainability', 'quality', 'testing'];
const ANNOTATION_TARGET_KINDS = ['workspace_revision', 'job'];
const ANNOTATION_KINDS = ['note', 'review', 'proposal', 'evidence'];

type Extra = {
	required?: boolean;
	enum_values?: string[];
	default?: unknown;
	limits?: Record<string, number | string | undefined>;
	item_kind?: string;
};

function compactLimits(limits: Extra['limits']): Record<string, number | string> | undefined {
	if (!limits) return undefined;
	const out: Record<string, number | string> = {};
	for (const [key, value] of Object.entries(limits)) {
		if (value !== undefined) out[key] = value;
	}
	return Object.keys(out).length > 0 ? out : undefined;
}

function field(
	name: string,
	title: string,
	description: string,
	kind: string,
	extra: Extra = {},
): Record<string, unknown> {
	const out: Record<string, unknown> = {
		name,
		title,
		description,
		kind,
		required: extra.required === true,
	};
	if (extra.enum_values && extra.enum_values.length > 0) out.enum_values = extra.enum_values;
	if (extra.default !== undefined) out.default = extra.default;
	const limits = compactLimits(extra.limits);
	if (limits) out.limits = limits;
	if (extra.item_kind !== undefined) out.item_kind = extra.item_kind;
	return out;
}

const str = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'string', extra);
const text = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'text', extra);
const choice = (name: string, title: string, description: string, values: string[], extra: Extra = {}) =>
	field(name, title, description, 'enum', { ...extra, enum_values: values });
const integer = (
	name: string,
	title: string,
	description: string,
	min: number,
	max: number,
	extra: Extra = {},
) => field(name, title, description, 'integer', { ...extra, limits: { min, max } });
const bool = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'boolean', extra);
const list = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'list', { item_kind: 'string', ...extra });
const pathField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'path', extra);
const fileField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'file', extra);
const repoField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'repo', extra);
const refField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'ref', extra);
const sourceField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'source', extra);
const snippetField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'snippet', extra);
const editsField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'edits', extra);
const namedSourcesField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'named_sources', extra);
const testCasesField = (name: string, title: string, description: string, extra: Extra = {}) =>
	field(name, title, description, 'test_cases', extra);

type Flags = { requires_repo?: boolean; requires_source?: boolean; destructive?: boolean };

function entry(
	id: string,
	group: string,
	title: string,
	description: string,
	target: string,
	binding: Record<string, unknown>,
	endpointPath: string,
	fields: Record<string, unknown>[],
	flags: Flags = {},
): Record<string, unknown> {
	return {
		id,
		group,
		title,
		description,
		target,
		binding,
		requires_repo: flags.requires_repo === true,
		requires_source: flags.requires_source === true,
		destructive: flags.destructive === true,
		endpoint: { method: 'POST', path: endpointPath },
		fields,
	};
}

const routeBinding = (path: string) => ({ surface: 'route', operation: { method: 'POST', path } });

// ── execution: every accepted job kind (src/action_catalog/jobs.rs) ────────────────────────

const jobSource = () =>
	sourceField(
		'source',
		'Source',
		'Where the code comes from: a workspace {kind:"workspace", id}, an uploaded archive {kind:"upload", id}, a git clone {kind:"git", url, ref} or inline files.',
		{ required: true },
	);
const optionalSource = () =>
	sourceField(
		'source',
		'Source',
		'Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.',
	);
const jobProfile = () =>
	choice('profile', 'Profile', 'Toolchain family; omitted detects from the source tree.', PROFILES, {
		default: 'rust',
	});
const jobTimeout = () =>
	integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
		default: 900,
	});
const jobIdempotency = () =>
	str(
		'idempotency_key',
		'Idempotency key',
		'Replay with the same key returns the original job for this tenant.',
	);

function jobOptionFields(includeTestOptions: boolean): Record<string, unknown>[] {
	const fields = [
		bool('skip_doc_tests', 'Skip doc tests', 'Rust check/test only: omit the doctest step.'),
		str(
			'test_filter',
			'Test filter',
			'Restrict test/check to matching tests (nextest -E, pytest -k, bun -t, npm -- filter).',
			{ limits: { max_length: 512 } },
		),
		bool(
			'integration',
			'Integration tests',
			'test/check on java, go or csharp: run the integration-test plan.',
		),
		list(
			'build_args',
			'Build args',
			'Extra allowlisted build-tool arguments for test/check/build/lint on java, csharp, go.',
		),
	];
	if (includeTestOptions) {
		fields.push(
			bool('coverage', 'Coverage', 'test only: compute a coverage report into result.coverage.'),
			bool(
				'list_tests',
				'List tests',
				'test only: list test names into result.list_tests instead of running them.',
			),
			bool('race', 'Race detector', 'Go test only: run go test with -race.'),
		);
	}
	return fields;
}

function gateFields(includeTestOptions: boolean): Record<string, unknown>[] {
	return [jobSource(), jobProfile(), jobTimeout(), jobIdempotency(), ...jobOptionFields(includeTestOptions)];
}

function parityFields(kind: 'openapi' | 'schema' | 'behaviour'): Record<string, unknown>[] {
	const fields = [
		namedSourcesField(
			'sources',
			'Named sources',
			'At least two named sources, each with name, profile and source; the target carries the rewrite contract and the others are pinned origins.',
			{ required: true },
		),
		str('target', 'Target source', 'Name of the source whose contract is compared (default target).', {
			default: 'target',
		}),
	];
	if (kind !== 'openapi') {
		fields.push(
			text(
				'schema',
				'Schema contract',
				'JSON object matching the typed parity schema contract (parity_schema).',
			),
		);
	}
	if (kind === 'behaviour') {
		fields.push(
			text(
				'behaviour',
				'Behaviour contract',
				'JSON object matching the typed parity behaviour contract (parity_behaviour).',
				{ required: true },
			),
		);
	}
	return fields;
}

function intelligenceFields(includeDiagrams: boolean, includeAnchors: boolean): Record<string, unknown>[] {
	const fields = [
		jobSource(),
		jobTimeout(),
		jobIdempotency(),
		pathField('path_prefix', 'Path prefix', 'Restrict analysis to files under this relative directory.'),
		list('include', 'Include globs', 'Keep only paths matching these globs.', { limits: { max_items: 64 } }),
		list('exclude', 'Exclude globs', 'Skip paths matching these globs.', { limits: { max_items: 64 } }),
		list('languages', 'Languages', 'Restrict analysis to these language names.'),
		list('analyses', 'Graph analyses', 'Graph only: cycles, coupling, routes, dead_code, boundaries.'),
		list('paths', 'Changed paths', 'Impact only: changed paths relative to the tree root.'),
		bool(
			'include_workspace_diff',
			'Include workspace diff',
			'Impact only: include the workspace diff when the source is a workspace.',
		),
	];
	if (includeDiagrams) {
		fields.push(
			str(
				'diagrams',
				'Diagrams',
				'JSON list of {kind, formats?} entries (at least one); kind is class, package, component, sequence, er or use_case.',
				{ required: true, limits: { min_items: 1 } },
			),
		);
	}
	if (includeAnchors) {
		fields.push(str('anchors', 'Anchors', 'JSON list of artifact anchors to trace against the tree.'));
	}
	return fields;
}

const jobEntries: Record<string, unknown>[] = [
	entry(
		'job.test',
		'execution',
		'Run tests',
		"Run the repository's test suite and return normalized results.",
		'job',
		{ surface: 'job', operation: 'test' },
		'/api/jobs',
		gateFields(true),
	),
	entry(
		'job.lint',
		'execution',
		'Run linters',
		"Run the repository's linters/formatters and return their parsed output.",
		'job',
		{ surface: 'job', operation: 'lint' },
		'/api/jobs',
		gateFields(false),
	),
	entry(
		'job.build',
		'execution',
		'Build',
		'Compile or build the repository.',
		'job',
		{ surface: 'job', operation: 'build' },
		'/api/jobs',
		gateFields(false),
	),
	entry(
		'job.check',
		'execution',
		'Pre-commit check',
		'Format, lint and test the repository in one Pod and one clone.',
		'job',
		{ surface: 'job', operation: 'check' },
		'/api/jobs',
		gateFields(true),
	),
	entry(
		'job.format',
		'execution',
		'Format',
		'Rewrite the tree with its formatter and return the changed files; the workspace is not touched by the job itself.',
		'job',
		{ surface: 'job', operation: 'format' },
		'/api/jobs',
		[jobSource(), jobProfile(), jobTimeout(), jobIdempotency()],
	),
	entry(
		'job.lock',
		'execution',
		'Refresh lockfile',
		'Re-resolve the lockfile and return the changed lockfile(s).',
		'job',
		{ surface: 'job', operation: 'lock' },
		'/api/jobs',
		[jobSource(), jobProfile(), jobTimeout(), jobIdempotency()],
	),
	entry(
		'job.command',
		'execution',
		'Run command',
		'Execute one bounded, allowlisted argv directly in the Pod (no shell).',
		'job',
		{ surface: 'job', operation: 'command' },
		'/api/jobs',
		[
			jobSource(),
			jobProfile(),
			jobTimeout(),
			jobIdempotency(),
			list('argv', 'argv', 'Program and arguments; argv[0] and its subcommand are allowlisted.', {
				required: true,
			}),
			pathField('cwd', 'Working directory', 'Relative directory inside the source tree.'),
			bool('mutates', 'Mutates files', 'Return changed files (gzip+base64) instead of only command output.'),
			integer(
				'timeout',
				'Command timeout (seconds)',
				'Per-command timeout; omitted uses the job deadline.',
				1,
				86_400,
			),
			bool('services_postgres', 'Postgres service', 'Start a throwaway PostgreSQL and export its URL.'),
			bool('services_redis', 'Redis service', 'Start a throwaway Redis and export its URL.'),
		],
	),
	entry(
		'job.evaluate',
		'execution',
		'Evaluate edits',
		"Apply proposed edits to an ephemeral copy, run the profile's check plan and return the diff and checks without touching the workspace.",
		'job',
		{ surface: 'job', operation: 'evaluate' },
		'/api/jobs',
		[
			jobSource(),
			jobProfile(),
			jobTimeout(),
			jobIdempotency(),
			editsField(
				'changes',
				'Changes',
				'Workspace edit operations to trial (write, edit, patch, mkdir, delete, move, copy).',
			),
			integer(
				'expected_revision',
				'Expected revision',
				'Refuse a stale workspace with revision_conflict.',
				0,
				I64_MAX,
			),
			choice(
				'evaluate_kind',
				'Plan',
				'Which runnable plan to evaluate with; omitted means check.',
				EVALUATE_KINDS,
			),
			str('target', 'Target slice', 'Named slice whose workspace receives the changes.'),
		],
	),
	entry(
		'job.analyze',
		'execution',
		'Analyze',
		'Run static-analysis families over a source tree: structure, complexity, duplication, dependency inventory, quality linters and security hunts.',
		'job',
		{ surface: 'job', operation: 'analyze' },
		'/api/jobs',
		[
			jobSource(),
			jobTimeout(),
			jobIdempotency(),
			list('families', 'Families', 'Families to run; empty means every applicable family.', {
				item_kind: 'enum',
				enum_values: ANALYZE_FAMILIES,
			}),
			pathField('path_prefix', 'Path prefix', 'Restrict analysis to files under this relative directory.'),
			list('include', 'Include globs', 'Keep only paths matching these globs (at most 64).', {
				limits: { max_items: 64 },
			}),
			list('exclude', 'Exclude globs', 'Skip paths matching these globs (at most 64).', {
				limits: { max_items: 64 },
			}),
			list('languages', 'Languages', 'Restrict analysis to these language names.'),
		],
	),
	entry(
		'job.scan',
		'execution',
		'Security scan',
		'Scan a source tree for committed secrets, vulnerable dependencies and infrastructure-as-code misconfiguration; degraded checks are reported, never clean.',
		'job',
		{ surface: 'job', operation: 'scan' },
		'/api/jobs',
		[jobSource(), jobTimeout(), jobIdempotency()],
	),
	entry(
		'job.sbom',
		'execution',
		'SBOM',
		'Build a software bill of materials over a source tree.',
		'job',
		{ surface: 'job', operation: 'sbom' },
		'/api/jobs',
		[jobSource(), jobTimeout(), jobIdempotency()],
	),
	entry(
		'job.sbom_vulns',
		'execution',
		'SBOM vulnerabilities',
		'Catalog the source tree with syft and scan the SBOM for known vulnerabilities with grype.',
		'job',
		{ surface: 'job', operation: 'sbom_vulns' },
		'/api/jobs',
		[jobSource(), jobTimeout(), jobIdempotency()],
	),
	entry(
		'job.image_scan',
		'execution',
		'Image scan',
		"Vulnerability scan of a container image reference or a source tree's Dockerfile.",
		'job',
		{ surface: 'job', operation: 'image_scan' },
		'/api/jobs',
		[
			optionalSource(),
			str('image', 'Image', 'Container image reference, e.g. ghcr.io/org/name:tag. Omit source when set.'),
			jobTimeout(),
			jobIdempotency(),
		],
	),
	entry(
		'job.github',
		'execution',
		'GitHub PR/issue read',
		'Read PR state/checks/files/comments or an issue, or post a comment, worker-side.',
		'job',
		{ surface: 'job', operation: 'github' },
		'/api/jobs',
		[
			choice('operation', 'Operation', 'GitHub read or comment operation.', GITHUB_OPERATIONS, {
				required: true,
			}),
			repoField('repo', 'Repository', 'owner/name on github.com.', { required: true }),
			integer('number', 'PR/issue number', 'PR or issue number for numbered operations.', 1, I64_MAX),
			refField('ref', 'Ref', 'Branch/ref for branch and compare.'),
			refField('base', 'Base ref', 'Base ref for compare.'),
			text('body', 'Comment body', 'Comment body for pr_comment or issue_comment.'),
			integer('page', 'Page', '1-based page for paged reads.', 1, 1_000),
			integer('per_page', 'Per page', 'Items per page (1..=100).', 1, 100),
			jobTimeout(),
			jobIdempotency(),
		],
		{ requires_repo: true },
	),
	entry(
		'job.github_op',
		'execution',
		'Deliver branch and PR',
		'Deliver a bounded tree as a branch and a pull request (worker-side; no Pod).',
		'job',
		{ surface: 'job', operation: 'github_op' },
		'/api/jobs',
		[
			jobSource(),
			repoField('repo', 'Target repository', 'owner/name on github.com.', { required: true }),
			refField('base', 'Base branch', 'Branch the PR is based on.', { default: 'main' }),
			str('branch_prefix', 'Branch prefix', 'Created branch is <prefix>/<job id>.', {
				default: 'coding/deliver',
			}),
			str('title', 'PR title', 'Required PR title.', { required: true }),
			text('body', 'PR body', 'Pull request body.'),
			refField('branch', 'Branch', 'Explicit branch name; must start with <branch_prefix>/.'),
			text('commit_message', 'Commit message', 'Defaults to title and body.'),
			bool('draft', 'Draft', 'Open the PR as a draft.'),
			list('include', 'Include globs', 'Deliver only paths matching these globs.'),
			list('exclude', 'Exclude globs', 'Skip paths matching these globs.'),
			pathField('root', 'Root', 'Workspace subtree whose contents become the repository root.'),
			bool('prune', 'Prune', 'Delete imported paths absent from the delivered subtree.'),
			bool('mark_ready', 'Mark ready', 'Mark a draft PR ready for review after creating it.'),
			jobTimeout(),
			jobIdempotency(),
		],
		{ requires_repo: true, requires_source: true, destructive: true },
	),
	entry(
		'job.dependency_upgrade',
		'execution',
		'Upgrade dependencies',
		'Outdated lookup, or rewrite the lockfile within manifest constraints when apply is set.',
		'job',
		{ surface: 'job', operation: 'dependency_upgrade' },
		'/api/jobs',
		[
			jobSource(),
			jobProfile(),
			jobTimeout(),
			jobIdempotency(),
			bool('apply', 'Apply', 'Rewrite the lockfile and return changed files.'),
			list('packages', 'Packages', 'Restrict to these direct dependency names; empty means all outdated.'),
		],
		{ destructive: true },
	),
	entry(
		'job.crate_map',
		'execution',
		'PyPI to crate map',
		'Return the compiled-in PyPI package to Rust crate mapping.',
		'job',
		{ surface: 'job', operation: 'crate_map' },
		'/api/jobs',
		[jobSource(), jobTimeout(), jobIdempotency()],
	),
	entry(
		'job.repo_create',
		'execution',
		'Create repository',
		'Create a new repository in an allowlisted GitHub organisation (worker-side).',
		'job',
		{ surface: 'job', operation: 'repo_create' },
		'/api/jobs',
		[
			repoField('repo', 'Repository', 'org/name; the organisation must be allowlisted.', {
				required: true,
			}),
			bool('private', 'Private', 'Whether the new repository is private.', { default: true }),
			str('description', 'Description', 'Optional GitHub description (at most 350 characters).', {
				limits: { max_length: 350 },
			}),
			jobTimeout(),
			jobIdempotency(),
		],
		{ destructive: true },
	),
	entry(
		'job.parity_openapi',
		'execution',
		'Parity: OpenAPI diff',
		'Compare the OpenAPI contracts of named sources.',
		'job',
		{ surface: 'job', operation: 'parity_openapi' },
		'/api/jobs',
		parityFields('openapi'),
	),
	entry(
		'job.parity_schema',
		'execution',
		'Parity: schema diff',
		'Compare database schemas of named sources.',
		'job',
		{ surface: 'job', operation: 'parity_schema' },
		'/api/jobs',
		parityFields('schema'),
	),
	entry(
		'job.parity_behaviour',
		'execution',
		'Parity: behaviour diff',
		'Replay recorded requests against named sources and compare responses.',
		'job',
		{ surface: 'job', operation: 'parity_behaviour' },
		'/api/jobs',
		parityFields('behaviour'),
	),
	entry(
		'job.repo_tree',
		'execution',
		'Read repository tree',
		"Return a branch's pinned tree: sorted {path, blob_sha} entries, capped.",
		'job',
		{ surface: 'job', operation: 'repo_tree' },
		'/api/jobs',
		[
			repoField('repo', 'Repository', 'owner/name on github.com.', { required: true }),
			refField('ref', 'Ref', 'Branch, tag or commit.', { default: 'main' }),
			pathField('prefix', 'Prefix', 'Restrict to entries under this relative path.'),
			integer('limit', 'Limit', 'Most entries to return.', 1, 20_000),
			jobTimeout(),
			jobIdempotency(),
		],
		{ requires_repo: true },
	),
	entry(
		'job.repo_file',
		'execution',
		'Read repository file',
		"Return one file's exact UTF-8 text at a ref with its blob sha and sha256.",
		'job',
		{ surface: 'job', operation: 'repo_file' },
		'/api/jobs',
		[
			repoField('repo', 'Repository', 'owner/name on github.com.', { required: true }),
			refField('ref', 'Ref', 'Branch, tag or commit.', { default: 'main' }),
			pathField('path', 'Path', 'File path relative to the repository root.', { required: true }),
			jobTimeout(),
			jobIdempotency(),
		],
		{ requires_repo: true },
	),
	entry(
		'job.graph',
		'execution',
		'Code graph',
		'Deterministic multi-language code graph (coding.graph/1) over a source tree.',
		'job',
		{ surface: 'job', operation: 'graph' },
		'/api/jobs',
		intelligenceFields(false, false),
		{ requires_source: true },
	),
	entry(
		'job.diagram',
		'execution',
		'Diagrams',
		'Programmatic UML/architecture diagrams (coding.diagram/1) over a source tree.',
		'job',
		{ surface: 'job', operation: 'diagram' },
		'/api/jobs',
		intelligenceFields(true, false),
		{ requires_source: true },
	),
	entry(
		'job.architecture',
		'execution',
		'Architecture',
		'Architecture artifact bundle (coding.architecture/1) over a source tree.',
		'job',
		{ surface: 'job', operation: 'architecture' },
		'/api/jobs',
		intelligenceFields(false, false),
		{ requires_source: true },
	),
	entry(
		'job.traceability',
		'execution',
		'Traceability',
		'BDD and artifact-anchor traceability (coding.traceability/1) over a source tree.',
		'job',
		{ surface: 'job', operation: 'traceability' },
		'/api/jobs',
		intelligenceFields(false, true),
		{ requires_source: true },
	),
	entry(
		'job.impact',
		'execution',
		'Impact analysis',
		'Change impact (coding.impact/1) for changed paths over a source tree.',
		'job',
		{ surface: 'job', operation: 'impact' },
		'/api/jobs',
		intelligenceFields(false, false),
		{ requires_source: true },
	),
];

// ── analysis: families, hunts and validation/analysis routes (analyze.rs) ────────────────

function analyzeFamilyFields(): Record<string, unknown>[] {
	return [
		sourceField(
			'source',
			'Source',
			'Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.',
			{ required: true },
		),
		integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
			default: 900,
		}),
		jobIdempotency(),
		pathField('path_prefix', 'Path prefix', 'Restrict analysis to files under this relative directory.'),
		list('include', 'Include globs', 'Keep only paths matching these globs (at most 64).', {
			limits: { max_items: 64 },
		}),
		list('exclude', 'Exclude globs', 'Skip paths matching these globs (at most 64).', {
			limits: { max_items: 64 },
		}),
		list('languages', 'Languages', 'Restrict analysis to these language names.'),
	];
}

function analyzeRoute(
	id: string,
	title: string,
	description: string,
	path: string,
	fields: Record<string, unknown>[],
) {
	return entry(id, 'analysis', title, description, 'workspace', routeBinding(path), path, fields);
}

const WORKSPACE_ID_ANALYSIS = () => str('id', 'Workspace', 'Workspace id to analyze.', { required: true });

function analyzeScopeFields(): Record<string, unknown>[] {
	return [
		WORKSPACE_ID_ANALYSIS(),
		pathField('path_prefix', 'Path prefix', 'Restrict analysis to files under this relative directory.'),
		list('include', 'Include globs', 'Keep only paths matching these globs.'),
		list('exclude', 'Exclude globs', 'Skip paths matching these globs.'),
		list('languages', 'Languages', 'Restrict analysis to these language names.'),
	];
}

const huntCommonFields = () => [
	sourceField(
		'source',
		'Source',
		'Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.',
		{ required: true },
	),
	integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
		default: 900,
	}),
	jobIdempotency(),
];

const huntProfileFields = () => [
	choice(
		'profile',
		'Profile',
		'Hunt profile to apply (rust, python, js, go, c, java, csharp); omitted scans detected languages.',
		PROFILES,
	),
	list('include', 'Include globs', 'Keep only paths matching these relative globs.'),
	list('exclude', 'Exclude globs', 'Skip paths matching these relative globs.'),
];

const analyzeEntries: Record<string, unknown>[] = [
	...[
		['structure', 'Structure analysis', 'Files, symbols and lines of code from the tree-sitter outline.'],
		['complexity', 'Complexity analysis', 'Bounded per-function complexity metrics (top-N).'],
		[
			'duplication',
			'Duplication analysis',
			'Deterministic exact, normalized and near code-duplication clusters.',
		],
		['dependency', 'Dependency inventory', 'Lockfile/manifest dependency inventory.'],
		['quality', 'Quality linters', 'Existing linter diagnostics (clippy, ruff, eslint, go vet).'],
		['hunts', 'Security hunts', 'Security rules from clippy, ruff S rules and semgrep community rules.'],
	].map(([family, title, description]) =>
		entry(
			`analyze.${family}`,
			'analysis',
			title!,
			description!,
			'job',
			{ surface: 'analyze', operation: family },
			'/api/jobs',
			analyzeFamilyFields(),
			{ requires_source: true },
		),
	),
	entry(
		'analyze.documentation',
		'analysis',
		'Documentation analysis',
		'Public-symbol doc coverage, missing docs, TODO/commented-code inventories, heuristic stale references, broken relative links and docs-sync with changed lines.',
		'job',
		{ surface: 'analyze', operation: 'documentation' },
		'/api/jobs',
		[
			...analyzeFamilyFields(),
			integer(
				'max_files',
				'Maximum files',
				'Maximum eligible files read before the scan is marked incomplete (1..=5000).',
				1,
				5000,
			),
			str(
				'changed_base_revision',
				'Changed base revision',
				'Workspace revision or git ref the change is relative to (docs-sync needs changed_lines in the runner).',
			),
			text(
				'changed_lines',
				'Changed lines JSON',
				'JSON array of {path, start_line, end_line} changed line ranges for docs-sync (at most 500 files).',
			),
		],
		{ requires_source: true },
	),
	entry(
		'analyze.design',
		'analysis',
		'Design analysis',
		'Function length, parameter count, nesting depth, boolean-flag parameters, wildcard imports, typing hygiene, suppression inventory and recomputed graph facts (cycles, dead code, architecture rules, fan-out).',
		'job',
		{ surface: 'analyze', operation: 'design' },
		'/api/jobs',
		[
			...analyzeFamilyFields(),
			integer(
				'max_function_length',
				'Maximum function length',
				'Maximum function length in lines before long_function fires (1..=10000; default 50).',
				1,
				10000,
			),
			integer(
				'max_parameters',
				'Maximum parameters',
				'Maximum parameter count before parameter_count fires (1..=255; default 5).',
				1,
				255,
			),
			integer(
				'max_nesting_depth',
				'Maximum nesting depth',
				'Maximum nesting depth before nesting_depth fires (1..=64; default 4).',
				1,
				64,
			),
			integer(
				'max_fan_out',
				'Maximum fan-out',
				'Maximum outbound imports per module before high_fan_out fires (1..=1000; default 10).',
				1,
				1000,
			),
			list(
				'enabled_rules',
				'Enabled rules',
				'Rule ids to run: long_function, parameter_count, nesting_depth, boolean_flag_parameter, wildcard_import, circular_import, typing_hygiene, suppressions, dead_code, architecture_rules, fan_out; empty means every rule.',
				{ limits: { max_items: 32 } },
			),
			str(
				'changed_base_revision',
				'Changed base revision',
				'Workspace revision or git ref the change is relative to.',
			),
			text(
				'changed_lines',
				'Changed lines JSON',
				'JSON array of {path, start_line, end_line} changed line ranges for new-suppression checks (at most 500 files).',
			),
		],
		{ requires_source: true },
	),
	entry(
		'analyze.tests',
		'analysis',
		'Tests and coverage analysis',
		'Tri-state coverage threshold gate, patch coverage on changed lines, coverage delta against a base report and test-quality rules (skipped, assertion-free, untested change, flaky).',
		'job',
		{ surface: 'analyze', operation: 'tests' },
		'/api/jobs',
		[
			...analyzeFamilyFields(),
			choice(
				'coverage_format',
				'Coverage format',
				'Format of coverage_report: lcov, pytest_json, llvm_cov_json, go_coverprofile, istanbul_json, jacoco, cobertura or gcovr.',
				[
					'lcov',
					'pytest_json',
					'llvm_cov_json',
					'go_coverprofile',
					'istanbul_json',
					'jacoco',
					'cobertura',
					'gcovr',
				],
			),
			text(
				'coverage_report',
				'Coverage report',
				'Coverage report text in the chosen format (at most 32 MiB).',
			),
			text(
				'coverage_lines',
				'Coverage lines JSON',
				'Pre-summarised line counts as JSON {covered, total}.',
			),
			integer('coverage_pct', 'Coverage percent', 'Pre-summarised line coverage percentage (0..=100).', 0, 100),
			integer(
				'coverage_functions_bp',
				'Function coverage bp',
				'Pre-summarised function coverage in basis points (0..=10000).',
				0,
				10000,
			),
			integer(
				'coverage_branches_bp',
				'Branch coverage bp',
				'Pre-summarised branch coverage in basis points (0..=10000).',
				0,
				10000,
			),
			integer(
				'threshold_lines_bp',
				'Line threshold bp',
				'Minimum line coverage in basis points (0..=10000).',
				0,
				10000,
			),
			integer(
				'threshold_functions_bp',
				'Function threshold bp',
				'Minimum function coverage in basis points (0..=10000).',
				0,
				10000,
			),
			integer(
				'threshold_branches_bp',
				'Branch threshold bp',
				'Minimum branch coverage in basis points (0..=10000).',
				0,
				10000,
			),
			bool(
				'enforced',
				'Enforced',
				'Whether a failing coverage gate fails the family check (default false, advisory).',
			),
			list('flaky_tests', 'Flaky tests', 'Caller-supplied flaky test names (at most 1000).', {
				limits: { max_items: 1000 },
			}),
			choice(
				'base_coverage_format',
				'Base coverage format',
				'Format of base_coverage_report (same choices as coverage_format).',
				[
					'lcov',
					'pytest_json',
					'llvm_cov_json',
					'go_coverprofile',
					'istanbul_json',
					'jacoco',
					'cobertura',
					'gcovr',
				],
			),
			text(
				'base_coverage_report',
				'Base coverage report',
				'Optional base coverage report text for a read-time delta (at most 32 MiB).',
			),
			integer(
				'base_coverage_pct',
				'Base coverage percent',
				'Optional pre-summarised base line coverage percentage (0..=100).',
				0,
				100,
			),
			str(
				'changed_base_revision',
				'Changed base revision',
				'Workspace revision or git ref the change is relative to.',
			),
			text(
				'changed_lines',
				'Changed lines JSON',
				'JSON array of {path, start_line, end_line} changed line ranges for patch coverage and untested-change checks (at most 500 files).',
			),
		],
		{ requires_source: true },
	),
	entry(
		'analyze.data_architecture',
		'analysis',
		'Data architecture analysis',
		'Schema and migration rules (missing primary key, unindexed foreign key, naming, nullability, orphan tables, numbering gaps), destructive-migration detection, migration immutability and replayed schema drift.',
		'job',
		{ surface: 'analyze', operation: 'data_architecture' },
		'/api/jobs',
		[
			...analyzeFamilyFields(),
			text(
				'applied',
				'Applied manifest JSON',
				'JSON array of {path, checksum} applied-migration manifest entries (at most 10000).',
			),
			str(
				'changed_base_revision',
				'Changed base revision',
				'Workspace revision or git ref the change is relative to (immutability needs a git tree).',
			),
			text(
				'changed_lines',
				'Changed lines JSON',
				'JSON array of {path, start_line, end_line} changed line ranges (at most 500 files).',
			),
		],
		{ requires_source: true },
	),
	entry(
		'job.hunt',
		'analysis',
		'Bug hunt',
		'Run deterministic bug-hunter detectors over a source tree in the worker process; returns normalized findings with stable fingerprints, no LLM and no Pod.',
		'job',
		{ surface: 'job', operation: 'hunt' },
		'/api/jobs',
		[
			...huntCommonFields(),
			choice(
				'mode',
				'Mode',
				'hunt runs the detectors; recheck compares against baseline_job_id (use the recheck entry).',
				['hunt', 'recheck'],
				{ default: 'hunt' },
			),
			...huntProfileFields(),
		],
		{ requires_source: true },
	),
	entry(
		'job.hunt_recheck',
		'analysis',
		'Bug hunt recheck',
		'Run the bug-hunter detectors and compare finding fingerprints against a completed baseline hunt job, reporting new, fixed and unchanged findings.',
		'job',
		{ surface: 'job', operation: 'hunt' },
		'/api/jobs',
		[
			...huntCommonFields(),
			str(
				'baseline_job_id',
				'Baseline job',
				'Completed hunt job id whose findings are compared by fingerprint.',
				{
					required: true,
				},
			),
			choice('mode', 'Mode', 'Recheck compares fingerprints against the baseline hunt job.', ['recheck'], {
				default: 'recheck',
			}),
			...huntProfileFields(),
		],
		{ requires_source: true },
	),
	analyzeRoute(
		'validation.syntax',
		'Syntax validation',
		'Validate a workspace file, function or class with tree-sitter; parse failure is not a pass.',
		'/api/validation/syntax',
		[
			WORKSPACE_ID_ANALYSIS(),
			fileField('path', 'File', 'Workspace-relative file path to validate.', { required: true }),
			field('symbol', 'Symbol', 'Optional symbol name to slice and parse.', 'symbol'),
			choice('symbol_kind', 'Symbol kind', 'Symbol kind family to select.', ['function', 'class', 'any']),
		],
	),
	analyzeRoute(
		'validation.snippet',
		'Snippet validation',
		'Validate one code snippet (including multi-line code) with tree-sitter under an explicit language.',
		'/api/validation/snippet',
		[
			choice('language', 'Language', 'Snippet language.', VALIDATION_LANGUAGES, { required: true }),
			snippetField('code', 'Code', 'Code snippet to parse (at most 256 KiB).', { required: true }),
		],
	),
	analyzeRoute(
		'validation.snippets',
		'Batch snippet validation',
		'Validate up to 32 snippets in one request (512 KiB combined), returning per-snippet parse status.',
		'/api/validation/snippets',
		[
			text('snippets', 'Snippets JSON', 'JSON array of {name?, language, code} objects (at least one).', {
				required: true,
				limits: { min_items: 1 },
			}),
		],
	),
	analyzeRoute(
		'validation.references',
		'Reference checks',
		'Check workspace imports and call references, reporting unresolved relative imports and calls.',
		'/api/validation/references',
		[
			WORKSPACE_ID_ANALYSIS(),
			fileField('path', 'File', 'Optional single file to check.'),
			...analyzeScopeFields().slice(1),
		],
	),
	analyzeRoute(
		'validation.consistency',
		'Consistency checks',
		'Run duplicate-symbol, unresolved-import, route-handler, duplicate-table and syntax checks.',
		'/api/validation/consistency',
		analyzeScopeFields(),
	),
	analyzeRoute(
		'validation.architecture_rules',
		'Architecture rules',
		'Evaluate no_import, layers, no_cycles and max_fan_out rules over the code graph with offending edges.',
		'/api/validation/architecture-rules',
		[
			...analyzeScopeFields(),
			text(
				'rules',
				'Rules JSON',
				'JSON array of rule objects ({kind, name?, from?, forbid?, layers?, max?, unit?}); empty loads .coding/architecture.json.',
			),
		],
	),
	analyzeRoute(
		'validation.stats',
		'Graph statistics and centrality',
		'Bounded fan-in/fan-out rankings and approximate PageRank over the code graph.',
		'/api/validation/stats',
		analyzeScopeFields(),
	),
	analyzeRoute(
		'analysis.api_surface',
		'API surface',
		'HTTP routes and resolved handler symbols extracted from source.',
		'/api/analysis/api-surface',
		analyzeScopeFields(),
	),
	analyzeRoute(
		'analysis.data_models',
		'Data tables and models',
		'SQL migration tables and model-like symbols with inferred name matches.',
		'/api/analysis/data-models',
		analyzeScopeFields(),
	),
	analyzeRoute(
		'analysis.entrypoints',
		'Entrypoints',
		'Runtime entrypoints: HTTP routes and main symbols.',
		'/api/analysis/entrypoints',
		analyzeScopeFields(),
	),
	analyzeRoute(
		'analysis.service_graph',
		'Service graph',
		'Component-level graph with aggregated import and call edges.',
		'/api/analysis/service-graph',
		analyzeScopeFields(),
	),
	analyzeRoute(
		'analysis.call_graph',
		'Call graph',
		'Symbol call graph with confidence-labelled edges.',
		'/api/analysis/call-graph',
		analyzeScopeFields(),
	),
	analyzeRoute(
		'analysis.docs',
		'Generate documentation',
		'Deterministic markdown or JSON documentation from the code graph and symbols.',
		'/api/analysis/docs',
		[
			...analyzeScopeFields(),
			choice('format', 'Format', 'Output format.', ['markdown', 'json']),
			str('title', 'Title', 'Optional document title.'),
		],
	),
];

// ── security: scan run and security/dependency routes (security.rs) ───────────────────────

function securitySourceFields(): Record<string, unknown>[] {
	return [
		sourceField(
			'source',
			'Source',
			'Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.',
			{ required: true },
		),
		integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
			default: 900,
		}),
		jobIdempotency(),
	];
}

function securityRoute(
	id: string,
	title: string,
	description: string,
	path: string,
	fields: Record<string, unknown>[],
) {
	return entry(id, 'security', title, description, 'workspace', routeBinding(path), path, fields);
}

const securityWorkspaceId = () =>
	str(
		'workspace_id',
		'Workspace',
		'Tenant workspace to read; a missing or foreign workspace answers 404 workspace_not_found.',
		{ required: true, limits: { max_length: 128 } },
	);

const maxFilesField = () =>
	integer('max_files', 'Max files', 'Maximum text files examined, 1..=10000.', 1, 10_000);

function scanFields(): Record<string, unknown>[] {
	return [
		securityWorkspaceId(),
		choice(
			'scan_type',
			'Scan type',
			'full, quick (high/critical only, no dependencies) or targeted (requires file_paths).',
			SCAN_TYPES,
			{ default: 'full' },
		),
		bool(
			'include_dependencies',
			'Include dependencies',
			'Run the dependency check; forced false for quick scans.',
			{ default: true },
		),
		list('severity_filter', 'Severity filter', 'Keep only these severities when present.', {
			item_kind: 'enum',
			enum_values: SEVERITIES,
		}),
		bool(
			'include_low_confidence',
			'Include low confidence',
			'Keep low-confidence rules; forced false for quick scans.',
			{ default: true },
		),
		maxFilesField(),
		list('file_paths', 'File paths', 'Workspace-relative paths for a targeted scan.', {
			item_kind: 'path',
			limits: { max_items: 1_000 },
		}),
	];
}

const securityEntries: Record<string, unknown>[] = [
	entry(
		'scan.run',
		'security',
		'Security scan',
		'Runs every security scan check over the source tree (secrets, vulnerable dependencies and infrastructure-as-code misconfiguration); matched secrets are redacted and checks whose engine is unavailable are reported degraded per check, never clean.',
		'job',
		{ surface: 'job', operation: 'scan' },
		'/api/jobs',
		securitySourceFields(),
		{ requires_source: true },
	),
	securityRoute(
		'security.patterns',
		'Security rule catalog',
		'List the deterministic in-process rule catalog, categories, language engines and scanner availability map. A catalog is not a coverage guarantee.',
		'/api/security/patterns',
		[],
	),
	securityRoute(
		'security.validate',
		'Validate code against security rules',
		'Validate a code snippet or a workspace file/tree against the deterministic rule catalog. is_safe is a rule outcome, never proof of safety; degraded is_safe is false.',
		'/api/security/validate',
		[
			snippetField(
				'code',
				'Code snippet',
				'Code snippet to validate; send exactly one of code or workspace_id.',
				{
					limits: { max_length: 262_144 },
				},
			),
			choice(
				'language',
				'Language',
				'Language of the snippet, or an optional language filter for a workspace tree.',
				SECURITY_LANGUAGES,
			),
			choice(
				'security_level',
				'Security level',
				'Advisory sandbox level echoed into the recommendation.',
				SECURITY_LEVELS,
				{ default: 'standard' },
			),
			str('workspace_id', 'Workspace', 'Tenant workspace to validate instead of a snippet.', {
				limits: { max_length: 128 },
			}),
			pathField(
				'path',
				'Path',
				'Workspace-relative file; omitted with workspace_id validates the whole tree.',
			),
			str(
				'execution_context',
				'Execution context',
				'Informational context echoed in the response (default analysis).',
				{
					limits: { max_length: 64 },
				},
			),
		],
	),
	securityRoute(
		'security.sandbox_config',
		'Sandbox config recommendation',
		'Return advisory sandbox settings for a language and security level. The recommendation is never enforced by this service.',
		'/api/security/sandbox-config',
		[
			str('language', 'Language', 'Language spelling to normalize and recommend for.', {
				required: true,
				limits: { max_length: 64 },
			}),
			choice(
				'security_level',
				'Security level',
				'Isolation level: strict, standard or relaxed.',
				SECURITY_LEVELS,
				{ default: 'standard' },
			),
		],
	),
	securityRoute(
		'security.scan',
		'Workspace security scan',
		'Run a bounded deterministic scan over a tenant workspace and store the result. Checks whose engine is unavailable are reported degraded, never clean.',
		'/api/security/scan',
		scanFields(),
	),
	securityRoute(
		'security.scan_async',
		'Async workspace security scan',
		'Queue a durable workspace scan and return a task_id. A queued task is not a result; poll POST /api/security/scan/results.',
		'/api/security/scan/async',
		scanFields(),
	),
	securityRoute(
		'security.scan_quick',
		'Quick workspace security scan',
		'Run a bounded critical/high-only scan without dependency checks. A clean quick scan does not cover medium/low issues or CVEs.',
		'/api/security/scan/quick',
		[securityWorkspaceId(), maxFilesField()],
	),
	securityRoute(
		'security.scan_results',
		'Poll async security scan',
		"Poll an async scan task by task_id. Pending/queued/running/expired are not results; another tenant's task is 404.",
		'/api/security/scan/results',
		[
			str('task_id', 'Task id', 'Task id returned by POST /api/security/scan/async.', {
				required: true,
				limits: { max_length: 128 },
			}),
		],
	),
	securityRoute(
		'security.scan_stored',
		'Read stored security scan result',
		'Read a stored synchronous scan/quick/report result by result_id (tenant-scoped; expired results are reported, not returned).',
		'/api/security/scan/stored',
		[
			str(
				'result_id',
				'Result id',
				'Stored result id returned by a sync scan, quick scan or report response.',
				{ required: true, limits: { max_length: 128 } },
			),
		],
	),
	securityRoute(
		'security.report',
		'Workspace security report',
		'Run a full scan plus graded report (A-F, hotspots, recommendations) from real findings and store it. A degraded report is never a certificate.',
		'/api/security/report',
		[
			securityWorkspaceId(),
			bool(
				'include_dependencies',
				'Include dependencies',
				'Run the dependency check as part of the report (default true).',
				{ default: true },
			),
			maxFilesField(),
		],
	),
	securityRoute(
		'security.dependencies_inventory',
		'Dependency inventory',
		'Parse workspace lockfiles/manifests into a bounded dependency inventory. An inventory does not prove packages are patched.',
		'/api/dependencies/inventory',
		[securityWorkspaceId()],
	),
	securityRoute(
		'security.dependencies_outdated',
		'Outdated dependencies',
		'List packages with newer versions available. The registry lookup is unavailable in this environment and reported degraded, never as up to date.',
		'/api/dependencies/outdated',
		[securityWorkspaceId()],
	),
	securityRoute(
		'security.dependencies_vulnerable',
		'Vulnerable dependencies',
		'List vulnerable packages from advisory lookup. The lookup is unavailable in this environment and reported degraded, never as clean.',
		'/api/dependencies/vulnerable',
		[securityWorkspaceId()],
	),
	securityRoute(
		'security.dependencies_report',
		'Dependency report',
		'Combined dependency report with inventory, outdated/vulnerable sections and scanner availability. Degraded sections are never a CVE certification.',
		'/api/dependencies/report',
		[securityWorkspaceId()],
	),
];

// ── github legacy job operations (github.rs) ──────────────────────────────────────────────

const LEGACY_GITHUB: [string, string][] = [
	['pr_state', 'PR state'],
	['pr_checks', 'PR checks'],
	['pr_files', 'PR files'],
	['pr_comments', 'PR comments'],
	['issue', 'Issue'],
	['issue_comments', 'Issue comments'],
	['branch', 'Branch'],
	['compare', 'Compare refs'],
	['pr_comment', 'Comment on PR'],
	['issue_comment', 'Comment on issue'],
];

function legacyGithubFields(op: string): Record<string, unknown>[] {
	const write = op === 'pr_comment' || op === 'issue_comment';
	const needsNumber = op !== 'branch' && !(op === 'compare');
	const needsRef = op === 'branch' || op === 'compare';
	const fields = [
		choice('operation', 'Operation', 'GitHub read or comment operation.', GITHUB_OPERATIONS, {
			default: op,
		}),
		repoField('repo', 'Repository', 'owner/name on github.com.', { required: true }),
		integer('number', 'PR/issue number', 'PR or issue number for numbered operations.', 1, I64_MAX, {
			required: needsNumber,
		}),
		refField('ref', 'Ref', 'Head branch/ref for branch and compare.', { required: needsRef }),
		refField('base', 'Base ref', 'Base ref for compare.', { required: op === 'compare' }),
		text('body', 'Comment body', 'Comment body for pr_comment or issue_comment.', {
			required: write,
		}),
		integer('page', 'Page', '1-based page for paged reads.', 1, 1_000),
		integer('per_page', 'Per page', 'Items per page (1..=100).', 1, 100),
		integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
			default: 900,
		}),
		jobIdempotency(),
	];
	return fields;
}

const githubLegacyEntries: Record<string, unknown>[] = LEGACY_GITHUB.map(([op, title]) =>
	entry(
		`github.${op}`,
		'github',
		title,
		op === 'pr_comment' || op === 'issue_comment'
			? 'Posts a comment through the worker-side GitHub job using the write allowlist; the exact repository and number are shown before submission.'
			: 'Reads GitHub PR/issue state through the worker-side GitHub job using the read allowlist.',
		'job',
		{ surface: 'github', operation: op },
		'/api/jobs',
		legacyGithubFields(op),
		{ requires_repo: true, destructive: op === 'pr_comment' || op === 'issue_comment' },
	),
);

// ── github gateway operations (gateway.rs + the 5 ops in git.rs) ──────────────────────────

const gwRepo = () =>
	repoField(
		'repo',
		'Repository',
		"Target repository owner/name on github.com; the operation's allowlist must include it.",
		{ limits: { max_length: 140 } },
	);
const gwOwner = () =>
	str(
		'owner',
		'Organisation',
		'GitHub organisation whose repositories are listed; results are filtered to the source allowlist.',
		{ limits: { max_length: 39 } },
	);
const gwIssueNumber = () => integer('issue_number', 'Issue number', 'Issue number (1-based).', 1, U32_MAX);
const gwPullNumber = () =>
	integer('pull_number', 'Pull request number', 'Pull request number (1-based).', 1, U32_MAX);
const gwMilestoneNumber = () =>
	integer('milestone_number', 'Milestone number', 'Milestone number (1-based).', 1, U32_MAX);
const gwRunId = () => integer('run_id', 'Run id', 'Actions workflow run id (1-based).', 1, I64_MAX);
const gwWorkflowId = () =>
	str('workflow_id', 'Workflow id', 'Workflow id or filename (for example ci.yml).', {
		limits: { max_length: 200 },
	});
const gwTitle = () =>
	str('title', 'Title', 'Issue, pull request or milestone title.', { limits: { max_length: 256 } });
const gwBody = () =>
	text('body', 'Body', 'Issue, pull request, comment, review or closing comment body.', {
		limits: { max_length: 65_536 },
	});
const gwDescription = () =>
	str('description', 'Milestone description', 'Milestone description.', { limits: { max_length: 1_000 } });
const gwDueOn = () =>
	str('due_on', 'Due date', 'Milestone due date in ISO-8601 (for example 2026-12-31T00:00:00Z).', {
		limits: { max_length: 40 },
	});
const gwMessage = () =>
	text('message', 'Commit message', 'Commit message for the file-change commit.', {
		limits: { max_length: 10_000 },
	});
const gwCommitTitle = () =>
	str('commit_title', 'Merge commit title', 'Title of the merge commit.', { limits: { max_length: 256 } });
const gwCommitMessage = () =>
	text('commit_message', 'Merge commit message', 'Message of the merge commit.', {
		limits: { max_length: 10_000 },
	});
const gwState = () => choice('state', 'State', 'State filter or new state.', STATES);
const gwWriteState = () => choice('state', 'State', 'State filter or new state.', WRITE_STATES);
const gwLabels = () =>
	list('labels', 'Labels', 'Label names to attach, set or remove (at most 50).', {
		limits: { max_items: 50 },
	});
const gwAssignees = () =>
	list('assignees', 'Assignees', 'Assignee logins to attach, set or remove (at most 10).', {
		limits: { max_items: 10 },
	});
const gwAssignee = () =>
	str('assignee', 'Assignee', 'Single assignee login filter.', { limits: { max_length: 39 } });
const gwClearMilestone = () =>
	bool(
		'clear_milestone',
		'Clear milestone',
		'Clear the issue milestone (mutually exclusive with milestone_number).',
	);
const gwRefField = (name: string, title: string, description: string) =>
	refField(name, title, description, { limits: { max_length: 255 } });
const gwBranch = () =>
	gwRefField('branch', 'Branch', "Branch name; must not be the repository's protected default branch.");
const gwBase = () => gwRefField('base', 'Base ref', 'Base branch or ref.');
const gwHead = () => gwRefField('head', 'Head ref', 'Head branch or ref (owner:branch is accepted).');
const gwSha = () => gwRefField('sha', 'Commit SHA', 'Commit SHA or ref.');
const gwHeadSha = () =>
	str('head_sha', 'Head SHA', '40-character hex commit SHA filter for workflow runs.', {
		limits: { max_length: 40 },
	});
const gwPage = () => integer('page', 'Page', '1-based page number (at most 10000).', 1, 10_000);
const gwPerPage = () => integer('per_page', 'Per page', 'Items per page (1..=100).', 1, 100);
const gwStatus = () =>
	str('status', 'Run status', 'Actions run status filter (for example completed, in_progress or queued).', {
		limits: { max_length: 64 },
	});
const gwEvent = () =>
	str('event', 'Run event', 'Actions run event filter (for example push or pull_request).', {
		limits: { max_length: 64 },
	});
const gwDraft = () => bool('draft', 'Draft', 'Open the pull request as a draft.');
const gwReviewEvent = () =>
	choice(
		'review_event',
		'Review event',
		"Review action; mapped to GitHub's APPROVE, REQUEST_CHANGES or COMMENT.",
		REVIEW_EVENTS,
	);
const gwMergeMethod = () =>
	choice('merge_method', 'Merge method', 'How the merge lands on the base branch.', MERGE_METHODS);
const gwExpectedChecks = () =>
	integer(
		'expected_checks',
		'Expected checks',
		'Minimum number of successful checks for a passing pulls_checks verdict (1..=1000).',
		1,
		1_000,
	);
const gwRequiredChecks = () =>
	list(
		'required_checks',
		'Required checks',
		'Check names whose latest run must conclude success (at most 50).',
		{ limits: { max_items: 50 } },
	);
const gwChanges = () =>
	text(
		'changes',
		'File changes',
		'Required for commits_create_file_changes: JSON array of FileChange objects {"path", "content"?, "encoding"? (utf8 or base64), "delete"?}; at most 100 changes, 512 KiB per file and 1 MiB total.',
	);
const gwInputs = () =>
	text(
		'inputs',
		'Workflow inputs',
		'JSON object of string values passed as workflow dispatch inputs (at most 20 entries).',
	);
const gwDebug = () =>
	bool('enable_debug_logging', 'Debug logging', 'Enable debug logging on the workflow re-run.');
const gwOpRef = () => gwRefField('ref', 'Ref', 'Branch or tag the workflow dispatch runs on.');
const gwPath = () =>
	pathField('path', 'Path', 'Repository-relative file or directory path; empty is the repository root.', {
		limits: { max_length: 512 },
	});
const gwQuery = () =>
	str('query', 'Query', 'Free-text GitHub code search query scoped to the repository.', {
		limits: { max_length: 256 },
	});

type GatewaySpec = {
	op: string;
	title: string;
	access: 'Read' | 'Write' | 'Admin';
	intent: string;
	fields: Record<string, unknown>[];
	requiresRepo?: boolean;
};

function gatewayFields(op: string): Record<string, unknown>[] {
	const repoRequired = () =>
		repoField(
			'repo',
			'Repository',
			"Target repository owner/name on github.com; the operation's allowlist must include it.",
			{
				required: true,
				limits: { max_length: 140 },
			},
		);
	const required = (f: Record<string, unknown>): Record<string, unknown> => ({ ...f, required: true });
	const switchOp: Record<string, Record<string, unknown>[]> = {
		issues_create: [
			required(gwRepo()),
			required(gwTitle()),
			gwBody(),
			gwLabels(),
			gwAssignees(),
			gwMilestoneNumber(),
		],
		issues_get: [repoRequired(), required(gwIssueNumber())],
		issues_list: [
			repoRequired(),
			gwState(),
			gwLabels(),
			gwAssignee(),
			gwMilestoneNumber(),
			gwPage(),
			gwPerPage(),
		],
		issues_update: [
			repoRequired(),
			required(gwIssueNumber()),
			gwTitle(),
			gwBody(),
			gwWriteState(),
			gwLabels(),
			gwAssignees(),
			gwMilestoneNumber(),
			gwClearMilestone(),
		],
		issues_comment: [repoRequired(), required(gwIssueNumber()), required(gwBody())],
		issues_close: [repoRequired(), required(gwIssueNumber()), gwBody()],
		issues_labels_add: [repoRequired(), required(gwIssueNumber()), required(gwLabels())],
		issues_labels_remove: [repoRequired(), required(gwIssueNumber()), required(gwLabels())],
		issues_assignees_add: [repoRequired(), required(gwIssueNumber()), required(gwAssignees())],
		issues_assignees_remove: [repoRequired(), required(gwIssueNumber()), required(gwAssignees())],
		issues_milestones_list: [repoRequired(), gwState(), gwPage(), gwPerPage()],
		issues_milestones_create: [
			repoRequired(),
			required(gwTitle()),
			gwWriteState(),
			gwDescription(),
			gwDueOn(),
		],
		branches_list: [repoRequired(), gwPage(), gwPerPage()],
		branches_get: [repoRequired(), required(gwBranch())],
		branches_create: [repoRequired(), required(gwBranch()), gwSha(), gwBase()],
		branches_delete: [repoRequired(), required(gwBranch())],
		commits_get: [repoRequired(), required(gwSha())],
		commits_files: [repoRequired(), required(gwSha())],
		commits_compare: [repoRequired(), required(gwBase()), required(gwHead())],
		commits_create_file_changes: [
			repoRequired(),
			required(gwBranch()),
			required(gwMessage()),
			required(gwChanges()),
		],
		pulls_create: [repoRequired(), required(gwTitle()), required(gwHead()), gwBase(), gwBody(), gwDraft()],
		pulls_get: [repoRequired(), required(gwPullNumber())],
		pulls_files: [repoRequired(), required(gwPullNumber())],
		pulls_list: [repoRequired(), gwState(), gwHead(), gwBase(), gwPage(), gwPerPage()],
		pulls_list_files: [repoRequired(), required(gwPullNumber()), gwPage(), gwPerPage()],
		pulls_commits_list: [repoRequired(), required(gwPullNumber()), gwPage(), gwPerPage()],
		pulls_update: [repoRequired(), required(gwPullNumber()), gwTitle(), gwBody(), gwWriteState(), gwBase()],
		pulls_review: [repoRequired(), required(gwPullNumber()), required(gwReviewEvent()), gwBody(), gwSha()],
		pulls_comment: [repoRequired(), required(gwPullNumber()), required(gwBody())],
		pulls_checks: [repoRequired(), required(gwPullNumber()), gwExpectedChecks(), gwRequiredChecks()],
		pulls_merge: [
			repoRequired(),
			required(gwPullNumber()),
			gwMergeMethod(),
			gwCommitTitle(),
			gwCommitMessage(),
			gwSha(),
		],
		actions_runs_list: [
			repoRequired(),
			gwBranch(),
			gwStatus(),
			gwEvent(),
			gwHeadSha(),
			gwPage(),
			gwPerPage(),
		],
		actions_runs_get: [repoRequired(), required(gwRunId())],
		actions_runs_logs: [repoRequired(), required(gwRunId())],
		actions_runs_rerun: [repoRequired(), required(gwRunId()), gwDebug()],
		actions_runs_cancel: [repoRequired(), required(gwRunId())],
		workflows_list: [repoRequired(), gwPage(), gwPerPage()],
		workflows_dispatch: [repoRequired(), required(gwWorkflowId()), required(gwOpRef()), gwInputs()],
		workflows_enable: [repoRequired(), required(gwWorkflowId())],
		workflows_disable: [repoRequired(), required(gwWorkflowId())],
		repos_get: [repoRequired()],
		repos_list: [required(gwOwner()), gwPage(), gwPerPage()],
		repo_tree: [repoRequired(), gwSha(), gwOpRef()],
		repo_contents: [repoRequired(), gwPath(), gwOpRef(), gwSha()],
		code_search: [repoRequired(), required(gwQuery()), gwPage(), gwPerPage()],
		commits_checks: [repoRequired(), required(gwSha()), gwExpectedChecks(), gwRequiredChecks()],
		pulls_mark_ready: [repoRequired(), required(gwPullNumber())],
	};
	const fields = switchOp[op];
	if (!fields) throw new Error(`missing gateway fields for ${op}`);
	return fields;
}

const GATEWAY_SPECS: GatewaySpec[] = [
	{
		op: 'issues_create',
		title: 'Create issue',
		access: 'Write',
		intent: 'Creates an issue with a title and optional body, labels, assignees and milestone.',
		fields: [],
	},
	{
		op: 'issues_get',
		title: 'Get issue',
		access: 'Read',
		intent: 'Reads one issue by number; a pull request number is refused.',
		fields: [],
	},
	{
		op: 'issues_list',
		title: 'List issues',
		access: 'Read',
		intent:
			'Lists issues excluding pull requests, with optional state, label, assignee, milestone and paging filters.',
		fields: [],
	},
	{
		op: 'issues_update',
		title: 'Update issue',
		access: 'Write',
		intent:
			"Updates an issue's title, body, state, labels, assignees or milestone; clear_milestone clears the milestone.",
		fields: [],
	},
	{
		op: 'issues_comment',
		title: 'Comment on issue',
		access: 'Write',
		intent: 'Posts a comment on an issue or pull request.',
		fields: [],
	},
	{
		op: 'issues_close',
		title: 'Close issue',
		access: 'Write',
		intent: 'Closes an issue, optionally posting a closing comment first.',
		fields: [],
	},
	{
		op: 'issues_labels_add',
		title: 'Add issue labels',
		access: 'Write',
		intent: 'Adds labels to an issue and returns the updated issue.',
		fields: [],
	},
	{
		op: 'issues_labels_remove',
		title: 'Remove issue labels',
		access: 'Write',
		intent: 'Removes labels from an issue and returns the updated issue.',
		fields: [],
	},
	{
		op: 'issues_assignees_add',
		title: 'Add issue assignees',
		access: 'Write',
		intent: 'Adds assignees to an issue and returns the updated issue.',
		fields: [],
	},
	{
		op: 'issues_assignees_remove',
		title: 'Remove issue assignees',
		access: 'Write',
		intent: 'Removes assignees from an issue and returns the updated issue.',
		fields: [],
	},
	{
		op: 'issues_milestones_list',
		title: 'List milestones',
		access: 'Read',
		intent: 'Lists repository milestones with optional state and paging filters.',
		fields: [],
	},
	{
		op: 'issues_milestones_create',
		title: 'Create milestone',
		access: 'Write',
		intent: 'Creates a milestone with a title and optional state, description and due date.',
		fields: [],
	},
	{
		op: 'branches_list',
		title: 'List branches',
		access: 'Read',
		intent: 'Lists repository branches with paging.',
		fields: [],
	},
	{
		op: 'branches_get',
		title: 'Get branch',
		access: 'Read',
		intent: 'Reads one branch by name.',
		fields: [],
	},
	{
		op: 'branches_create',
		title: 'Create branch',
		access: 'Write',
		intent: 'Creates a branch at a commit SHA or from a base branch (sha and base are mutually exclusive).',
		fields: [],
	},
	{
		op: 'branches_delete',
		title: 'Delete branch',
		access: 'Write',
		intent: 'Deletes a non-default branch.',
		fields: [],
	},
	{
		op: 'commits_get',
		title: 'Get commit',
		access: 'Read',
		intent: 'Reads one commit by sha or ref.',
		fields: [],
	},
	{
		op: 'commits_files',
		title: 'Commit changed files',
		access: 'Read',
		intent: 'Lists the files changed by a commit with bounded patches.',
		fields: [],
	},
	{
		op: 'commits_compare',
		title: 'Compare refs',
		access: 'Read',
		intent: 'Compares base...head and returns a bounded commit list and file patches.',
		fields: [],
	},
	{
		op: 'commits_create_file_changes',
		title: 'Commit file changes',
		access: 'Write',
		intent:
			'Creates one commit on a non-default branch from a batch of file writes and deletions, then moves the branch.',
		fields: [],
	},
	{
		op: 'pulls_create',
		title: 'Create pull request',
		access: 'Write',
		intent: 'Opens a pull request with a title, head branch and optional base, body and draft flag.',
		fields: [],
	},
	{
		op: 'pulls_get',
		title: 'Get pull request',
		access: 'Read',
		intent: 'Reads one pull request by number.',
		fields: [],
	},
	{
		op: 'pulls_files',
		title: 'Pull request changed files',
		access: 'Read',
		intent: "Lists a pull request's changed files as one bounded response with patches.",
		fields: [],
	},
	{
		op: 'pulls_list',
		title: 'List pull requests',
		access: 'Read',
		intent: 'Lists pull requests with optional state, head, base and paging filters.',
		fields: [],
	},
	{
		op: 'pulls_list_files',
		title: 'List pull request files',
		access: 'Read',
		intent: 'Pages through the raw GitHub file list for a pull request.',
		fields: [],
	},
	{
		op: 'pulls_commits_list',
		title: 'List pull request commits',
		access: 'Read',
		intent: 'Lists the commits in a pull request, paged and bounded.',
		fields: [],
	},
	{
		op: 'pulls_update',
		title: 'Update pull request',
		access: 'Write',
		intent: "Updates a pull request's title, body, state or base.",
		fields: [],
	},
	{
		op: 'pulls_review',
		title: 'Review pull request',
		access: 'Write',
		intent:
			'Submits a pull request review (approve, request changes or comment); a body is required unless approving.',
		fields: [],
	},
	{
		op: 'pulls_comment',
		title: 'Comment on pull request',
		access: 'Write',
		intent: 'Posts a comment on a pull request.',
		fields: [],
	},
	{
		op: 'pulls_checks',
		title: 'Pull request checks verdict',
		access: 'Read',
		intent: "Reads a pull request's check runs and combined status and returns a three-valued verdict.",
		fields: [],
	},
	{
		op: 'pulls_merge',
		title: 'Merge pull request',
		access: 'Admin',
		intent: 'Merges a pull request with an optional merge method, commit title/message and expected sha.',
		fields: [],
	},
	{
		op: 'actions_runs_list',
		title: 'List workflow runs',
		access: 'Read',
		intent: 'Lists Actions workflow runs with optional branch, status, event, head_sha and paging filters.',
		fields: [],
	},
	{
		op: 'actions_runs_get',
		title: 'Get workflow run',
		access: 'Read',
		intent: 'Reads an Actions workflow run together with its jobs.',
		fields: [],
	},
	{
		op: 'actions_runs_logs',
		title: 'Download workflow run logs',
		access: 'Read',
		intent: "Downloads an Actions workflow run's log archive as base64 (at most 8 MiB).",
		fields: [],
	},
	{
		op: 'actions_runs_rerun',
		title: 'Re-run workflow run',
		access: 'Admin',
		intent: 'Re-runs an Actions workflow run, optionally enabling debug logging.',
		fields: [],
	},
	{
		op: 'actions_runs_cancel',
		title: 'Cancel workflow run',
		access: 'Admin',
		intent: 'Cancels an Actions workflow run.',
		fields: [],
	},
	{
		op: 'workflows_list',
		title: 'List workflows',
		access: 'Read',
		intent: 'Lists Actions workflows with paging.',
		fields: [],
	},
	{
		op: 'workflows_dispatch',
		title: 'Dispatch workflow',
		access: 'Admin',
		intent: 'Dispatches a workflow on a ref with optional string inputs.',
		fields: [],
	},
	{
		op: 'workflows_enable',
		title: 'Enable workflow',
		access: 'Admin',
		intent: 'Enables a workflow.',
		fields: [],
	},
	{
		op: 'workflows_disable',
		title: 'Disable workflow',
		access: 'Admin',
		intent: 'Disables a workflow.',
		fields: [],
	},
	{
		op: 'repos_get',
		title: 'Get repository',
		access: 'Read',
		intent: "Reads one allowlisted repository's metadata.",
		fields: [],
	},
	{
		op: 'repos_list',
		title: 'List organisation repositories',
		access: 'Read',
		intent: "Lists an allowlisted organisation's repositories, filtered to the source allowlist.",
		fields: [],
		requiresRepo: false,
	},
];

function gatewayAccessDescription(access: 'Read' | 'Write' | 'Admin'): string {
	if (access === 'Read') {
		return 'Read-only: the repository must be on the source allowlist (CODING_SOURCE_REPOS).';
	}
	if (access === 'Write') {
		return 'Write: the repository must be on the output allowlist (CODING_OUTPUT_REPOS) and must be private; public repositories and protected default branches are refused before any GitHub call.';
	}
	return 'Elevated write: the repository must be on the admin allowlist (CODING_GITHUB_ADMIN_REPOS, falling back to CODING_OUTPUT_REPOS) and must be private; public repositories and protected default branches are refused before any GitHub call.';
}

const gatewayEntries: Record<string, unknown>[] = GATEWAY_SPECS.map((spec) =>
	entry(
		`github.gateway.${spec.op}`,
		'github',
		spec.title,
		`${spec.intent} ${gatewayAccessDescription(spec.access)}`,
		'github',
		{ surface: 'gateway', operation: spec.op },
		'/api/github',
		gatewayFields(spec.op),
		{
			requires_repo: spec.requiresRepo !== false,
			destructive: spec.access !== 'Read',
		},
	),
);

// The five parity gateway ops live in git.rs but share github.gateway.<op> ids.
const gatewayGitEntries: Record<string, unknown>[] = [
	entry(
		'github.gateway.repo_tree',
		'github',
		'Repository tree',
		"Reads one allowlisted repository's recursive tree at a ref or sha, bounded in entries and reporting truncation.",
		'github',
		{ surface: 'gateway', operation: 'repo_tree' },
		'/api/github',
		[
			repoField('repo', 'Repository', 'Allowlisted source repository.', {
				required: true,
				limits: { max_length: 140 },
			}),
			refField('sha', 'SHA or ref', 'Commit sha, tag or branch ref.', { limits: { max_length: 255 } }),
			gwRefField('ref', 'Ref', 'Branch/tag/commit ref to read the tree at.'),
		],
		{ requires_repo: true },
	),
	entry(
		'github.gateway.repo_contents',
		'github',
		'Repository contents',
		'Reads a file or directory listing from an allowlisted repository at an optional ref; file content is base64 and bounded.',
		'github',
		{ surface: 'gateway', operation: 'repo_contents' },
		'/api/github',
		[
			repoField('repo', 'Repository', 'Allowlisted source repository.', {
				required: true,
				limits: { max_length: 140 },
			}),
			gwPath(),
			gwRefField('ref', 'Ref', 'Branch/tag/commit ref for the contents read.'),
			refField('sha', 'SHA or ref', 'Commit sha, tag or branch ref.', { limits: { max_length: 255 } }),
		],
		{ requires_repo: true },
	),
	entry(
		'github.gateway.code_search',
		'github',
		'Code search',
		'Searches code inside one allowlisted repository with a bounded query and page size; results from other repositories are filtered out.',
		'github',
		{ surface: 'gateway', operation: 'code_search' },
		'/api/github',
		[
			repoField('repo', 'Repository', 'Allowlisted source repository.', {
				required: true,
				limits: { max_length: 140 },
			}),
			{ ...gwQuery(), required: true },
			gwPage(),
			gwPerPage(),
		],
		{ requires_repo: true },
	),
	entry(
		'github.gateway.commits_checks',
		'github',
		'Commit checks verdict',
		"Reads a commit's check runs and combined status and returns the three-valued verdict (passed/pending/failed); missing checks are never passed.",
		'github',
		{ surface: 'gateway', operation: 'commits_checks' },
		'/api/github',
		[
			repoField('repo', 'Repository', 'Allowlisted source repository.', {
				required: true,
				limits: { max_length: 140 },
			}),
			refField('sha', 'SHA or ref', 'Commit sha, tag or branch ref.', {
				required: true,
				limits: { max_length: 255 },
			}),
			integer(
				'expected_checks',
				'Expected checks',
				'Minimum successful check count for a passed verdict.',
				1,
				1_000,
			),
			list('required_checks', 'Required checks', 'Check names that must each have a successful latest run.'),
		],
		{ requires_repo: true },
	),
	entry(
		'github.gateway.pulls_mark_ready',
		'github',
		'Mark pull request ready',
		'Marks a draft pull request ready for review on an allowlisted private output repository; public repositories and protected branches are refused.',
		'github',
		{ surface: 'gateway', operation: 'pulls_mark_ready' },
		'/api/github',
		[
			repoField('repo', 'Repository', 'Allowlisted output repository.', {
				required: true,
				limits: { max_length: 140 },
			}),
			integer('pull_number', 'Pull request number', 'Pull request number (1-based).', 1, U32_MAX, {
				required: true,
			}),
		],
		{ requires_repo: true, destructive: true },
	),
];

// ── git / CI wait / PR validation / webhooks (git.rs) ─────────────────────────────────────

const gitWorkspaceId = () =>
	str('workspace_id', 'Workspace id', 'Tenant-owned workspace id from POST /api/workspaces.', {
		required: true,
		limits: { max_length: 64 },
	});
const gitOptionalBranch = () =>
	refField('branch', 'Branch', 'Workspace branch name; omitted uses the current branch.', {
		limits: { max_length: 255 },
	});
const gitExpectedRevision = () =>
	integer(
		'expected_revision',
		'Expected revision',
		'Optimistic concurrency guard: the workspace must still be at this revision.',
		0,
		I64_MAX,
	);
const gitOptionalRef = (name: string, title: string, description: string, extra: Extra = {}) =>
	refField(name, title, description, { limits: { max_length: 255 }, ...extra });
const gitOptionalPath = () =>
	pathField('path', 'Path', 'Repository-relative file or directory path; empty is the repository root.', {
		limits: { max_length: 512 },
	});
const gitOptionalQuery = () =>
	str('query', 'Query', 'Free-text GitHub code search query scoped to the repository.', {
		limits: { max_length: 256 },
	});
const gitShaField = (req: boolean) =>
	refField('sha', 'SHA or ref', 'Commit sha, tag or branch ref.', {
		required: req,
		limits: { max_length: 255 },
	});
const gitPageField = () => integer('page', 'Page', '1-based page number.', 1, 10_000);
const gitPerPageField = () => integer('per_page', 'Per page', 'Items per page (1..=100).', 1, 100);

const gitRouteEntries: Record<string, unknown>[] = [
	entry(
		'git.status',
		'github',
		'Workspace git status',
		'Reads the workspace branch, head commit, dirty working tree, remote base and push state.',
		'workspace',
		routeBinding('/api/git/status'),
		'/api/git/status',
		[gitWorkspaceId(), gitOptionalBranch()],
		{ requires_repo: true },
	),
	entry(
		'git.diff',
		'github',
		'Workspace git diff',
		'Compares the branch head, base snapshot, numbered revisions or working tree with a bounded unified diff.',
		'workspace',
		routeBinding('/api/git/diff'),
		'/api/git/diff',
		[
			gitWorkspaceId(),
			gitOptionalBranch(),
			choice('mode', 'Mode', 'Comparison mode.', ['working', 'base', 'revisions']),
			integer('from_revision', 'From revision', 'Base revision.', 0, I64_MAX),
			integer('to_revision', 'To revision', 'Head revision.', 0, I64_MAX),
			list('paths', 'Paths', 'Exact workspace paths to include.'),
		],
		{ requires_repo: true },
	),
	entry(
		'git.commit',
		'github',
		'Commit workspace branch',
		'Creates a local commit mapped to a workspace revision and advances the branch; never writes to GitHub.',
		'workspace',
		routeBinding('/api/git/commit'),
		'/api/git/commit',
		[
			gitWorkspaceId(),
			text('message', 'Message', 'Commit message, 1..=10000 bytes.', { required: true }),
			str('author', 'Author', 'Optional author label.', { limits: { max_length: 200 } }),
			gitOptionalBranch(),
			gitExpectedRevision(),
			integer(
				'revision',
				'Revision',
				'Workspace revision to map the commit to; default current.',
				0,
				I64_MAX,
			),
		],
		{ requires_repo: true, destructive: true },
	),
	entry(
		'git.restore',
		'github',
		'Restore workspace revision',
		'Restores the workspace tree to a recorded revision without rewriting branch history.',
		'workspace',
		routeBinding('/api/git/restore'),
		'/api/git/restore',
		[
			gitWorkspaceId(),
			integer('revision', 'Revision', 'Target workspace revision.', 0, I64_MAX, { required: true }),
			gitOptionalBranch(),
			gitExpectedRevision(),
		],
		{ requires_repo: true, destructive: true },
	),
	entry(
		'git.branch',
		'github',
		'Workspace branches',
		'Creates, lists or switches workspace branches over durable git metadata.',
		'workspace',
		routeBinding('/api/git/branch'),
		'/api/git/branch',
		[
			gitWorkspaceId(),
			choice('operation', 'Operation', 'Branch operation.', ['create', 'list', 'switch'], {
				required: true,
			}),
			gitOptionalRef('name', 'Name', 'Branch name.'),
			gitOptionalRef('from', 'From', 'Source branch name or local commit id for create.'),
			gitExpectedRevision(),
		],
		{ requires_repo: true, destructive: true },
	),
	entry(
		'git.push',
		'github',
		'Push workspace branch',
		'Explicitly pushes a committed branch to a private allowlisted output repository; refuses public repositories, protected/default branches and stale remotes.',
		'workspace',
		routeBinding('/api/git/push'),
		'/api/git/push',
		[
			gitWorkspaceId(),
			gitOptionalBranch(),
			repoField('repo', 'Repository', 'Allowlisted output repository owner/name.', {
				required: true,
				limits: { max_length: 140 },
			}),
			gitOptionalRef('remote_branch', 'Remote branch', 'Remote branch name; default local name.'),
			gitOptionalRef('base', 'Base ref', 'Base ref when creating a new remote branch.'),
			text('message', 'Message', 'Optional remote commit message.', { limits: { max_length: 10_000 } }),
			gitExpectedRevision(),
		],
		{ requires_repo: true, destructive: true },
	),
	entry(
		'git.fetch',
		'github',
		'Fetch GitHub ref',
		'Fetches an allowlisted source repository ref into the workspace and records the remote base metadata; never writes to GitHub.',
		'workspace',
		routeBinding('/api/git/fetch'),
		'/api/git/fetch',
		[
			gitWorkspaceId(),
			repoField('repo', 'Repository', 'Allowlisted source repository owner/name.', {
				required: true,
				limits: { max_length: 140 },
			}),
			gitOptionalRef('ref', 'Ref', 'Source branch, tag or commit.', { required: true }),
			gitOptionalBranch(),
			bool('switch', 'Switch', 'Make the fetched branch current.'),
			gitExpectedRevision(),
		],
		{ requires_repo: true, destructive: true },
	),
	entry(
		'validation.pr',
		'github',
		'Validate pull request',
		'Produces a deterministic PR validation evidence bundle: diff, changed symbols, impact, rule findings, test recommendations and score. Semantic review needs an external model.',
		'workspace',
		routeBinding('/api/validation/pr'),
		'/api/validation/pr',
		[
			gitWorkspaceId(),
			integer(
				'base_revision',
				'Base revision',
				'Base revision side; default 0 (creation/base snapshot).',
				0,
				I64_MAX,
			),
			integer(
				'head_revision',
				'Head revision',
				'Head revision side; default the current working tree.',
				0,
				I64_MAX,
			),
		],
		{ requires_repo: true },
	),
	entry(
		'webhooks.list',
		'github',
		'List webhook events',
		'Lists stored GitHub webhook deliveries tenant-scoped, newest delivery id first.',
		'workspace',
		routeBinding('/api/webhooks/list'),
		'/api/webhooks/list',
		[
			integer('limit', 'Limit', 'Maximum events (1..=100).', 1, 100),
			str('event', 'Event', 'Filter by GitHub event name.', { limits: { max_length: 128 } }),
			str('after_delivery_id', 'After delivery', 'Delivery id cursor.', { limits: { max_length: 128 } }),
		],
	),
];

// The gateway parity ops and git entries are merged in catalog order below.
const gitEntries: Record<string, unknown>[] = [
	entry(
		'job.ci_wait',
		'execution',
		'Wait for CI',
		'Polls GitHub check runs and Actions runs for a pull request or commit until terminal state or timeout; missing checks are never reported as success. No source tree is used.',
		'job',
		{ surface: 'job', operation: 'ci_wait' },
		'/api/jobs',
		[
			repoField('repo', 'Repository', 'owner/name on github.com on the source allowlist.', {
				required: true,
				limits: { max_length: 140 },
			}),
			integer(
				'pr',
				'Pull request',
				'Pull request number whose head checks/runs are watched; mutually exclusive with commit.',
				1,
				U32_MAX,
			),
			refField('commit', 'Commit', 'Commit SHA whose checks/runs are watched; mutually exclusive with pr.', {
				limits: { max_length: 40 },
			}),
			integer(
				'timeout_seconds',
				'Timeout (seconds)',
				'CI wait timeout in seconds (also the job timeout), 1..=86400.',
				1,
				86_400,
				{ default: 900 },
			),
			jobIdempotency(),
		],
		{ requires_repo: true },
	),
	...gitRouteEntries,
];

// ── workspace: durable workspace routes and edit operations (workspace.rs) ─────────────────

const wsId = () =>
	str('id', 'Workspace', 'Workspace id returned by workspace creation or list; tenant-scoped.', {
		required: true,
	});
const wsExpectedRevision = () =>
	integer(
		'expected_revision',
		'Expected revision',
		'Refuse a stale workspace with revision_conflict when the current revision differs.',
		0,
		I64_MAX,
	);
const wsFile = (name: string, title: string, description: string, extra: Extra = {}) =>
	fileField(name, title, description, { limits: { max_length: 512 }, ...extra });
const wsPath = (name: string, title: string, description: string, extra: Extra = {}) =>
	pathField(name, title, description, { limits: { max_length: 512 }, ...extra });
const wsList = (name: string, title: string, description: string) => list(name, title, description);
const wsFileList = (name: string, title: string, description: string, extra: Extra = {}) =>
	list(name, title, description, { item_kind: 'file', ...extra });
const wsPathPrefix = () =>
	wsPath('path_prefix', 'Path prefix', 'Restrict to files under this relative directory prefix.');
const wsInclude = () => wsList('include', 'Include globs', 'Keep only paths matching these globs.');
const wsExclude = () => wsList('exclude', 'Exclude globs', 'Skip paths matching these globs.');
const wsLanguages = () => wsList('languages', 'Languages', 'Restrict analysis to these language names.');

function wsEntry(
	action: string,
	id: string,
	title: string,
	description: string,
	path: string,
	fields: Record<string, unknown>[],
	destructive = false,
): Record<string, unknown> {
	return entry(
		id,
		'workspace',
		title,
		description,
		'workspace',
		{
			surface: 'workspace',
			operation: action,
		},
		path,
		fields,
		{ destructive },
	);
}

const MUTATING_WORKSPACE = new Set([
	'op_write',
	'op_edit',
	'op_patch',
	'op_mkdir',
	'op_delete',
	'op_move',
	'op_copy',
	'checkpoint',
	'restore',
	'delete',
]);

const workspaceEntries: Record<string, unknown>[] = [
	wsEntry(
		'create',
		'workspace.create',
		'Create workspace',
		"Creates a durable editable workspace from an uploaded tree, an allowlisted GitHub repository (cloned with the service's GitHub App token) or an empty tree.",
		'/api/workspaces',
		[
			sourceField(
				'source',
				'Source',
				'Where the new workspace\'s tree comes from: an upload {kind:"upload",id} or a GitHub {kind:"git",url,ref} (url is owner/name or a github.com URL; must be on the source allowlist). Omit for an empty workspace. No token may be set.',
			),
			str('name', 'Name', 'Optional workspace name, 1..=200 characters after trimming.', {
				limits: { max_length: 200 },
			}),
			bool(
				'read_only',
				'Read-only root',
				"Mark the workspace's whole-tree root read-only; later mutations under it are refused with path_protected.",
				{ default: false },
			),
		],
	),
	wsEntry(
		'status',
		'workspace.status',
		'Workspace status',
		"Reads a workspace's metadata, revision and protected roots.",
		'/api/workspaces/status',
		[wsId()],
	),
	wsEntry(
		'tree',
		'workspace.tree',
		'List workspace files',
		"Lists a workspace's files with prefix and glob filters and a keyset cursor.",
		'/api/workspaces/tree',
		[
			wsId(),
			wsPath('prefix', 'Prefix', 'Restrict entries to paths under this relative directory prefix.'),
			wsInclude(),
			wsExclude(),
			wsPath(
				'after',
				'After',
				"Return entries with a path strictly greater than this cursor (the previous page's next).",
			),
			integer('limit', 'Limit', 'Maximum entries to return; default 1000, at most 20000.', 1, 20_000),
		],
	),
	wsEntry(
		'read',
		'workspace.read',
		'Read workspace files',
		'Reads one file (optionally a line range) or up to 16 files from a workspace.',
		'/api/workspaces/read',
		[
			wsId(),
			wsFile('path', 'Path', 'One file to read.'),
			wsFileList(
				'paths',
				'Paths',
				'Several files to read in one response (at most 16); mutually exclusive with path.',
				{ limits: { max_items: 16 } },
			),
			integer(
				'start_line',
				'Start line',
				'First line to return, 1-based (single-file form only).',
				1,
				I64_MAX,
			),
			integer(
				'end_line',
				'End line',
				'Last line to return, 1-based inclusive (single-file form only).',
				1,
				I64_MAX,
			),
			integer(
				'revision',
				'Revision',
				'Historical revision number to read instead of the current tree; omit for the current tree',
				0,
				I64_MAX,
			),
		],
	),
	wsEntry(
		'blob',
		'workspace.blob',
		'Read workspace file bytes',
		'Reads a base64 byte range of one workspace file for binaries and large files.',
		'/api/workspaces/blob',
		[
			wsId(),
			wsFile('path', 'Path', 'File path relative to the workspace root.', { required: true }),
			integer('offset', 'Offset', 'Byte offset to start from; default 0.', 0, I64_MAX),
			integer(
				'length',
				'Length',
				'Bytes to return; default and inline chunk cap 512 KiB, at most the 8 MiB file cap.',
				1,
				8 * 1024 * 1024,
			),
			integer(
				'revision',
				'Revision',
				'Historical revision number to read instead of the current tree; omit for the current tree',
				0,
				I64_MAX,
			),
		],
	),
	wsEntry(
		'search',
		'workspace.search',
		'Search workspace',
		"Searches a workspace's text files for a literal or regular expression.",
		'/api/workspaces/search',
		[
			wsId(),
			str('pattern', 'Pattern', 'Literal text to find, or a regular expression when regex is true.', {
				required: true,
				limits: { max_length: 4_096 },
			}),
			bool('regex', 'Regular expression', 'Treat pattern as a regular expression.', { default: false }),
			bool('case_sensitive', 'Case sensitive', 'Case-sensitive match; default true.', { default: true }),
			wsPathPrefix(),
			wsInclude(),
			wsExclude(),
			integer('context_lines', 'Context lines', 'Lines of context around each hit (0..=5).', 0, 5),
			integer('max_results', 'Max results', 'Maximum hits to return (1..=500).', 1, 500),
		],
	),
	wsEntry(
		'apply',
		'workspace.apply',
		'Apply edit operations',
		'Applies a batch of edit operations atomically and advances the workspace revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsExpectedRevision(),
			editsField(
				'ops',
				'Edit operations',
				'Edit operations tagged by op: write, edit, patch, mkdir, delete, move or copy (at most 200).',
				{ required: true, limits: { max_items: 200 } },
			),
		],
	),
	wsEntry(
		'import',
		'workspace.import',
		'Import into workspace',
		"Imports an uploaded tree (upload_id) or an allowlisted GitHub repository (repo/ref, cloned with the service's GitHub App token) into an existing workspace, optionally under a destination prefix.",
		'/api/workspaces/import',
		[
			wsId(),
			repoField(
				'repo',
				'Repository',
				'Repository owner/name on github.com; cloned through the GitHub App and must be on the source allowlist. Required unless upload_id is set.',
				{ limits: { max_length: 140 } },
			),
			refField('ref', 'Ref', 'Branch, tag or commit to import (default main).', {
				default: 'main',
				limits: { max_length: 255 },
			}),
			str(
				'upload_id',
				'Upload id',
				'Uploaded source id from POST /api/sources; when set, the import uses that archive instead of repo/ref.',
			),
			wsPath(
				'prefix',
				'Prefix',
				'Destination directory for imported files (for example sources/billing); omitted means the root.',
			),
			wsInclude(),
			wsExclude(),
			bool('replace', 'Replace', 'Overwrite existing files at colliding paths instead of skipping them.', {
				default: false,
			}),
			wsExpectedRevision(),
			bool(
				'read_only',
				'Read-only root',
				'Mark the imported root read-only; later mutations under it are refused with path_protected.',
				{ default: false },
			),
		],
	),
	wsEntry(
		'list',
		'workspace.list',
		'List workspaces',
		"Lists the tenant's workspaces in id order.",
		'/api/workspaces/list',
		[
			integer('limit', 'Limit', 'Maximum workspaces to return; default 50, at most 200.', 1, 200),
			str(
				'after',
				'After',
				"Return workspaces with an id greater than this cursor (the previous page's next).",
			),
		],
	),
	wsEntry(
		'delete',
		'workspace.delete',
		'Delete workspace',
		'Deletes a workspace and blobs no other workspace references.',
		'/api/workspaces/delete',
		[wsId()],
	),
	wsEntry(
		'restore',
		'workspace.restore',
		'Restore workspace',
		'Restores a workspace (all paths or explicit paths) to a recorded revision or its creation snapshot.',
		'/api/workspaces/restore',
		[
			wsId(),
			wsFileList(
				'paths',
				'Paths',
				'Exact paths to restore from the target snapshot; omitted or empty restores the whole tree.',
			),
			wsExpectedRevision(),
			integer(
				'revision',
				'Revision',
				'Revision to restore to; omitted restores the creation/base snapshot (revision 0).',
				0,
				I64_MAX,
			),
		],
	),
	wsEntry(
		'revisions',
		'workspace.revisions',
		'Workspace revisions',
		"Lists a workspace's immutable revision history in ascending revision order.",
		'/api/workspaces/revisions',
		[
			wsId(),
			integer('limit', 'Limit', 'Maximum revisions to return; default 50, at most 200.', 1, 200),
			integer('after', 'After', 'Return revisions strictly greater than this revision cursor.', 0, I64_MAX),
		],
	),
	wsEntry(
		'checkpoint',
		'workspace.checkpoint',
		'Checkpoint workspace',
		'Labels a recorded workspace revision (default: the current revision) without moving it.',
		'/api/workspaces/checkpoint',
		[
			wsId(),
			str(
				'label',
				'Label',
				'Label to attach to the revision, 1..=200 characters without control characters; the route also accepts name as an alias.',
				{ required: true, limits: { max_length: 200 } },
			),
			integer('revision', 'Revision', 'Revision to label; omitted labels the current revision.', 0, I64_MAX),
		],
	),
	wsEntry(
		'diff',
		'workspace.diff',
		'Diff workspace',
		"Diffs the workspace's current tree against its base snapshot.",
		'/api/workspaces/diff',
		[
			wsId(),
			wsFileList('paths', 'Paths', 'Restrict the diff to these exact paths; empty diffs the whole tree.'),
		],
	),
	wsEntry(
		'symbols',
		'workspace.symbols',
		'Workspace symbols',
		'Outlines definitions and imports for workspace files with tree-sitter; navigation, not a security verdict.',
		'/api/workspaces/symbols',
		[
			wsId(),
			wsFile('path', 'Path', 'One file to outline.'),
			wsFileList('paths', 'Paths', 'Several files to outline; mutually exclusive with path.'),
			wsPathPrefix(),
			wsInclude(),
			wsExclude(),
		],
	),
	wsEntry(
		'graph',
		'workspace.graph',
		'Workspace code graph',
		'Builds the deterministic multi-language code graph (coding.graph/1) over a pinned workspace snapshot with optional analyses.',
		'/api/workspaces/graph',
		[
			wsId(),
			wsPathPrefix(),
			wsInclude(),
			wsExclude(),
			wsLanguages(),
			list('analyses', 'Graph analyses', 'Optional graph analyses to compute.', {
				item_kind: 'enum',
				enum_values: ANALYSES,
			}),
		],
	),
	wsEntry(
		'architecture',
		'workspace.architecture',
		'Workspace architecture',
		'Returns the architecture artifact bundle (coding.architecture/1) for a pinned workspace snapshot.',
		'/api/workspaces/architecture',
		[wsId(), wsPathPrefix(), wsInclude(), wsExclude(), wsLanguages()],
	),
	wsEntry(
		'diagrams',
		'workspace.diagrams',
		'Workspace diagrams',
		'Generates UML/architecture diagrams (coding.diagram/1) from the workspace code graph.',
		'/api/workspaces/diagrams',
		[
			wsId(),
			wsPathPrefix(),
			wsInclude(),
			wsExclude(),
			wsLanguages(),
			text(
				'diagrams',
				'Diagrams',
				'Required for this route: JSON list of {"kind", "formats"?} entries (at least one); kind is class, package, component, sequence, er or use_case; formats are conveyor_uml, mermaid, plantuml or dot (default conveyor_uml and mermaid).',
				{ required: true, limits: { min_items: 1 } },
			),
		],
	),
	wsEntry(
		'traceability',
		'workspace.traceability',
		'Workspace traceability',
		'Resolves BDD scenarios and caller-supplied artifact anchors to code anchors and computes conformance gaps (coding.traceability/1).',
		'/api/workspaces/traceability',
		[
			wsId(),
			wsPathPrefix(),
			wsInclude(),
			wsExclude(),
			wsLanguages(),
			text(
				'anchors',
				'Anchors',
				'JSON list of AnchorInput objects {id, kind?, paths?, symbols?, routes?, tests?, verify?}.',
			),
		],
	),
	wsEntry(
		'impact',
		'workspace.impact',
		'Workspace impact',
		'Reports code elements affected by changed workspace paths or the workspace diff (coding.impact/1).',
		'/api/workspaces/impact',
		[
			wsId(),
			wsFileList('paths', 'Changed paths', 'Changed paths relative to the workspace root.'),
			bool(
				'include_workspace_diff',
				'Include workspace diff',
				"Include the workspace's current diff against its base snapshot; default true.",
				{ default: true },
			),
			wsPathPrefix(),
			wsInclude(),
			wsExclude(),
			wsLanguages(),
		],
	),
	wsEntry(
		'op_write',
		'workspace.op_write',
		'Write file',
		'Writes one edit operation that creates or replaces a file in a workspace at a pinned expected_revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsFile('path', 'Path', 'File path relative to the workspace root.', { required: true }),
			text('text', 'Text', 'File text; exactly one of text or base64 must be supplied.'),
			text('base64', 'Base64', 'Base64-encoded bytes; exactly one of text or base64 must be supplied.'),
			choice(
				'encoding',
				'Encoding',
				"Encoding of base64 when set: raw base64 or gzip+base64 (the encoding a job's result.files uses).",
				['base64', 'gzip+base64'],
			),
			bool('executable', 'Executable', 'Mark the file executable.'),
			wsExpectedRevision(),
		],
	),
	wsEntry(
		'op_edit',
		'workspace.op_edit',
		'Edit file anchor',
		'Writes one edit operation that replaces an exact text anchor in a workspace file at a pinned expected_revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsFile('path', 'Path', 'File path relative to the workspace root.', { required: true }),
			text(
				'old_text',
				'Old text',
				'Exact anchor to replace; must match exactly once unless replace_all is set.',
				{ required: true },
			),
			text('new_text', 'New text', 'Replacement text.', { required: true }),
			bool('replace_all', 'Replace all', 'Replace every occurrence instead of requiring a single match.'),
			wsExpectedRevision(),
		],
	),
	wsEntry(
		'op_patch',
		'workspace.op_patch',
		'Patch file',
		'Writes one edit operation that applies a strict unified diff to a workspace file at a pinned expected_revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsFile('path', 'Path', 'File path relative to the workspace root.', { required: true }),
			text('diff', 'Unified diff', 'Strict unified diff to apply to the existing text file; no fuzz.', {
				required: true,
			}),
			wsExpectedRevision(),
		],
	),
	wsEntry(
		'op_mkdir',
		'workspace.op_mkdir',
		'Make directory',
		'Writes one edit operation that validates a directory path (directories are implicit in file paths) at a pinned expected_revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsFile('path', 'Path', 'File path relative to the workspace root.', { required: true }),
			wsExpectedRevision(),
		],
	),
	wsEntry(
		'op_delete',
		'workspace.op_delete',
		'Delete path',
		'Writes one edit operation that deletes a file or every file beneath a directory prefix at a pinned expected_revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsFile('path', 'Path', 'File path relative to the workspace root.', { required: true }),
			wsExpectedRevision(),
		],
	),
	wsEntry(
		'op_move',
		'workspace.op_move',
		'Move path',
		'Writes one edit operation that moves a file or directory prefix to a new path at a pinned expected_revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsFile('from', 'From', 'Existing source path relative to the workspace root.', { required: true }),
			wsFile('to', 'To', 'Destination path relative to the workspace root.', { required: true }),
			wsExpectedRevision(),
		],
	),
	wsEntry(
		'op_copy',
		'workspace.op_copy',
		'Copy path',
		'Writes one edit operation that copies a file or directory prefix to a new path at a pinned expected_revision.',
		'/api/workspaces/apply',
		[
			wsId(),
			wsFile('from', 'From', 'Existing source path relative to the workspace root.', { required: true }),
			wsFile('to', 'To', 'Destination path relative to the workspace root.', { required: true }),
			wsExpectedRevision(),
		],
	),
].map((item) => ({
	...item,
	destructive:
		MUTATING_WORKSPACE.has(String((item.binding as Record<string, unknown>).operation)) ||
		item.destructive === true,
}));

// ── contracts: one contract job entry per mode (contracts.rs) ─────────────────────────────

function contractFields(mode: string): Record<string, unknown>[] {
	return [
		sourceField(
			'source',
			'Source',
			'Where the code comes from: a workspace {kind:"workspace", id}, an uploaded archive {kind:"upload", id}, a git clone {kind:"git", url, ref} or inline files.',
			{ required: true },
		),
		choice(
			'mode',
			'Mode',
			'Which contract family to evaluate: check, dead_surface, flow or graphql.',
			CONTRACT_MODES,
			{ default: mode },
		),
		list(
			'paths',
			'Paths',
			'Relative source paths the contract covers; empty means the whole tree (at most 100).',
			{ item_kind: 'path', limits: { max_items: 100, max_length: 512 } },
		),
		integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
			default: 900,
		}),
		jobIdempotency(),
	];
}

const contractEntries: Record<string, unknown>[] = [
	...[
		[
			'check',
			'API contract check',
			'Compares Python and TS/JS/Svelte client calls against FastAPI routes, Pydantic models and OpenAPI specs: route path, method, request fields, response fields, query parameters and status codes. Dynamic paths and parse errors are reported honestly, never read as a clean pass. Output schema coding.contracts/1.',
		],
		[
			'dead_surface',
			'Dead surface scan',
			'Reconciles declared routes (manifests, OpenAPI specs or FastAPI markers) against Python, frontend and GraphQL-resolver consumers and the provenance-only supergraph. Reports consumed, allowlisted, dead and supergraph-only routes, enforces allowlist reasons and compares a non-mutating ratchet against the committed baseline.',
		],
		[
			'flow',
			'Data-flow contract check',
			'Checks declared producer/consumer model edges (contracts/flow.json) for missing fields, dropped required fields and incompatible type annotations. Output schema coding.contracts/1.',
		],
		[
			'graphql',
			'GraphQL contract check',
			'Parses GraphQL operation documents (gql tagged templates and .graphql files) and validates them against the SDL schema or federated supergraph: unknown fields and arguments, missing required arguments, variable type positions and parse errors. Output schema coding.contracts/1.',
		],
	].map(([mode, title, description]) =>
		entry(
			`contract.${mode}`,
			'contracts',
			title!,
			description!,
			'job',
			{ surface: 'job', operation: 'contract' },
			'/api/jobs',
			contractFields(mode!),
			{ requires_source: true },
		),
	),
	entry(
		'contract.scan',
		'contracts',
		'Contract scan job',
		'Submit a contract job through POST /api/contracts/scan with the mode, source, paths, timeout and optional idempotency key; returns the queued job id and status. The job result carries the coding.contracts/1 report.',
		'job',
		routeBinding('/api/contracts/scan'),
		'/api/contracts/scan',
		[
			sourceField(
				'source',
				'Source',
				'Where the code comes from: a workspace {kind:"workspace", id}, an uploaded archive {kind:"upload", id}, a git clone {kind:"git", url, ref} or inline files.',
				{ required: true },
			),
			choice(
				'mode',
				'Mode',
				'Which contract family to evaluate: check, dead_surface, flow or graphql.',
				CONTRACT_MODES,
				{ required: true },
			),
			list(
				'paths',
				'Paths',
				'Relative source paths the contract covers; empty means the whole tree (at most 100).',
				{ item_kind: 'path', limits: { max_items: 100, max_length: 512 } },
			),
			integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
				default: 900,
			}),
			jobIdempotency(),
		],
		{ requires_source: true },
	),
	entry(
		'contract.capabilities',
		'contracts',
		'Contract scan capabilities',
		'Report the supported contract modes (check, dead_surface, flow, graphql), the coding.contracts/1 output schema and the input expectations of POST /api/contracts/scan.',
		'workspace',
		routeBinding('/api/contracts/capabilities'),
		'/api/contracts/capabilities',
		[],
	),
];

// ── testing: discovery, test jobs, suites, history, selection, parsers (testing.rs) ───────

function testJobFields(force: 'coverage' | 'list_tests' | null): Record<string, unknown>[] {
	const fields = [
		sourceField(
			'source',
			'Source',
			'Where the code comes from: a workspace {kind:"workspace", id}, uploaded archive, git clone or inline files.',
			{ required: true },
		),
		choice('profile', 'Profile', 'Toolchain family; omitted detects from the source tree.', PROFILES, {
			default: 'rust',
		}),
		integer('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
			default: 900,
		}),
		jobIdempotency(),
		bool('skip_doc_tests', 'Skip doc tests', 'Rust test only: omit the doctest step.'),
	];
	if (force === 'coverage') {
		fields.push(
			bool(
				'coverage',
				'Coverage',
				'Forced on by this route: compute a coverage report into result.coverage.',
				{
					default: true,
				},
			),
			str('test_filter', 'Test filter', 'Restrict test to matching tests (nextest -E, pytest -k, ...).'),
			bool('race', 'Race detector', 'Go test only: run go test with -race.'),
			list('build_args', 'Build args', 'Extra allowlisted build-tool arguments.'),
		);
	} else if (force === 'list_tests') {
		fields.push(
			bool(
				'list_tests',
				'List tests',
				'Forced on by this route: list test names into result.list_tests instead of running them.',
				{ default: true },
			),
		);
	} else {
		fields.push(
			str(
				'test_filter',
				'Test filter',
				'Restrict test to matching tests (nextest -E, pytest -k, bun -t, npm -- filter).',
				{ limits: { max_length: 512 } },
			),
			bool('coverage', 'Coverage', 'Test only: compute a coverage report into result.coverage.'),
			bool('list_tests', 'List tests', 'Test only: list test names into result.list_tests.'),
			bool('race', 'Race detector', 'Go test only: run go test with -race.'),
			bool('integration', 'Integration tests', 'Java/go/csharp: run the integration-test plan.'),
			list('build_args', 'Build args', 'Extra allowlisted build-tool arguments for java/csharp/go.'),
		);
	}
	return fields;
}

function testingRoute(
	id: string,
	title: string,
	description: string,
	path: string,
	fields: Record<string, unknown>[],
) {
	return entry(id, 'testing', title, description, 'workspace', routeBinding(path), path, fields, {
		requires_repo: true,
	});
}

function testingJob(
	id: string,
	title: string,
	description: string,
	path: string,
	force: 'coverage' | 'list_tests' | null,
) {
	return entry(
		id,
		'testing',
		title,
		description,
		'job',
		{ surface: 'job', operation: 'test' },
		path,
		testJobFields(force),
		{ requires_source: true },
	);
}

function stepFields(): Record<string, unknown>[] {
	return [
		str('suite_id', 'Suite id', 'Suite UUID.', { required: true }),
		str('id', 'Step id', 'Unique step id (1..=64 chars).', { required: true }),
		choice('kind', 'Kind', 'Step job kind.', STEP_KINDS, { required: true }),
		str('workspace_id', 'Workspace id', 'Workspace override for this step.'),
		choice('profile', 'Profile', 'Toolchain profile.', PROFILES),
		list('depends_on', 'Depends on', 'Step ids that must succeed first.'),
		str('test_filter', 'Test filter', 'Test filter expression.'),
		bool('coverage', 'Coverage', 'Request coverage (test step).'),
		bool('integration', 'Integration', 'Request integration tests.'),
		bool('race', 'Race', 'Go race detector.'),
		bool('skip_doc_tests', 'Skip doc tests', 'Skip Rust doctests.'),
		list('build_args', 'Build args', 'Extra allowlisted build-tool args.'),
		integer('timeout_seconds', 'Timeout', 'Step job timeout 1..=86400.', 1, 86_400),
	];
}

function selectFields(includeLimit: boolean): Record<string, unknown>[] {
	const fields = [
		str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
		list('changed_files', 'Changed files', 'Relative paths changed by the edit.', { required: true }),
	];
	if (includeLimit) {
		fields.push(integer('limit', 'Limit', 'Max selected tests 1..=500.', 1, 500, { default: 50 }));
	}
	fields.push(
		pathField('path_prefix', 'Path prefix', 'Limit graph scope.'),
		list('include', 'Include globs', 'Keep paths matching globs.'),
		list('exclude', 'Exclude globs', 'Skip paths matching globs.'),
		list('languages', 'Languages', 'Restrict graph languages.'),
	);
	return fields;
}

const testingEntries: Record<string, unknown>[] = [
	testingRoute(
		'testing.discover',
		'Discover test setup',
		'Statically detect toolchains, languages and test types from a workspace snapshot; no toolchain runs.',
		'/api/testing/discover',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			pathField('path_prefix', 'Path prefix', 'Limit inspection to a directory.'),
		],
	),
	testingJob(
		'testing.run',
		'Run tests',
		'Submit a test job for a workspace or other source through the shared job store.',
		'/api/testing/tests/run',
		null,
	),
	testingJob(
		'testing.coverage',
		'Run tests with coverage',
		'Submit a test job with coverage forced on; the job result carries result.coverage.',
		'/api/testing/coverage/run',
		'coverage',
	),
	testingJob(
		'testing.list_tests',
		'List tests',
		'Submit a test job with list_tests forced on; the job result carries result.list_tests.',
		'/api/testing/tests/list',
		'list_tests',
	),
	entry(
		'testing.batch',
		'testing',
		'Batch test runs',
		'Create one test job per filter (1..=16) against the same source.',
		'job',
		routeBinding('/api/testing/tests/batch'),
		'/api/testing/tests/batch',
		[
			sourceField('source', 'Source', 'Where the code comes from.', { required: true }),
			choice('profile', 'Profile', 'Toolchain profile.', PROFILES, { default: 'rust' }),
			list('filters', 'Filters', 'One test filter per job (1..=16 entries).', {
				required: true,
				limits: { min_items: 1, max_items: 16 },
			}),
			bool('integration', 'Integration', 'Run integration plan.'),
			bool('race', 'Race', 'Go race detector.'),
			bool('skip_doc_tests', 'Skip doc tests', 'Skip Rust doctests.'),
			integer('timeout_seconds', 'Timeout', 'Job timeout 1..=86400.', 1, 86_400, { default: 900 }),
		],
		{ requires_source: true },
	),
	testingRoute(
		'testing.suites_create',
		'Create suite',
		'Create an empty durable test suite (add steps next).',
		'/api/testing/suites/create',
		[
			str('name', 'Name', 'Suite name 1..=200 bytes.', {
				required: true,
				limits: { max_length: 200 },
			}),
			str('description', 'Description', 'Optional description.'),
			str('workspace_id', 'Workspace id', 'Default workspace id.'),
		],
	),
	testingRoute(
		'testing.suites_update',
		'Update suite',
		'Update suite metadata.',
		'/api/testing/suites/update',
		[
			str('id', 'Suite id', 'Suite UUID.', { required: true }),
			str('name', 'Name', 'Suite name 1..=200 bytes.', { limits: { max_length: 200 } }),
			str('description', 'Description', 'Optional description.'),
			str('workspace_id', 'Workspace id', 'Default workspace id.'),
		],
	),
	testingRoute(
		'testing.suites_get',
		'Get suite',
		'Read one suite with its bounded step DAG.',
		'/api/testing/suites/get',
		[str('id', 'Suite id', 'Suite UUID.', { required: true })],
	),
	testingRoute(
		'testing.suites_list',
		'List suites',
		"List the tenant's suites newest first.",
		'/api/testing/suites/list',
		[integer('limit', 'Limit', 'Max suites 1..=200.', 1, 200, { default: 50 })],
	),
	testingRoute(
		'testing.suites_delete',
		'Delete suite',
		'Delete a suite and its run history (linked jobs are not cancelled).',
		'/api/testing/suites/delete',
		[str('id', 'Suite id', 'Suite UUID.', { required: true })],
	),
	testingRoute(
		'testing.suites_step_add',
		'Add suite step',
		'Add one job step to a suite DAG (max 32 steps, depth 8, cycles refused).',
		'/api/testing/suites/steps/add',
		stepFields(),
	),
	testingRoute(
		'testing.suites_step_update',
		'Update suite step',
		'Replace one suite step by id and revalidate the bounded DAG.',
		'/api/testing/suites/steps/update',
		stepFields(),
	),
	testingRoute(
		'testing.suites_step_remove',
		'Remove suite step',
		'Remove a suite step when no other step depends on it.',
		'/api/testing/suites/steps/remove',
		[
			str('suite_id', 'Suite id', 'Suite UUID.', { required: true }),
			str('id', 'Step id', 'Step id.', { required: true }),
		],
	),
	testingRoute(
		'testing.suites_execute',
		'Execute suite',
		'Snapshot a suite into a run and enqueue its ready root step jobs.',
		'/api/testing/suites/execute',
		[str('id', 'Suite id', 'Suite UUID.', { required: true })],
	),
	testingRoute(
		'testing.suites_run_get',
		'Get suite run',
		'Read one suite run and its step job links.',
		'/api/testing/suites/runs/get',
		[str('run_id', 'Run id', 'Suite run UUID.', { required: true })],
	),
	testingRoute(
		'testing.suites_run_advance',
		'Advance suite run',
		'Poll live step jobs, enqueue ready steps, block dependents and finalize the run.',
		'/api/testing/suites/runs/advance',
		[str('run_id', 'Run id', 'Suite run UUID.', { required: true })],
	),
	testingRoute(
		'testing.suites_history',
		'Suite run history',
		'List suite runs newest first, optionally filtered by suite.',
		'/api/testing/suites/history',
		[
			str('suite_id', 'Suite id', 'Optional suite UUID.'),
			integer('limit', 'Limit', 'Max runs 1..=200.', 1, 200, { default: 50 }),
		],
	),
	testingRoute(
		'testing.suites_metrics',
		'Suite metrics',
		"Aggregate status and duration metrics over a suite's latest runs.",
		'/api/testing/suites/metrics',
		[
			str('suite_id', 'Suite id', 'Suite UUID.', { required: true }),
			integer('limit', 'Limit', 'Max runs 1..=200.', 1, 200, { default: 50 }),
		],
	),
	testingRoute(
		'testing.history_record',
		'Record test run',
		'Record an explicit test run with named case outcomes for history, metrics and flaky detection.',
		'/api/testing/history/record',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			str('job_id', 'Job id', 'Optional linked job UUID.'),
			str('label', 'Label', 'Optional label (max 200 bytes).', { limits: { max_length: 200 } }),
			choice('status', 'Status', 'Run status; omitted derives from cases.', [
				'passed',
				'failed',
				'cancelled',
			]),
			integer('duration_ms', 'Duration ms', 'Run duration 0..=604800000.', 0, 604_800_000),
			integer('coverage_percent', 'Coverage percent', 'Optional coverage percentage 0..=100.', 0, 100),
			testCasesField('cases', 'Cases', 'List of {name, status, duration_ms?, message?} objects (1..=500).', {
				required: true,
				limits: { min_items: 1, max_items: 500 },
			}),
		],
	),
	testingRoute(
		'testing.history_ingest',
		'Ingest job result',
		"Persist a terminal test/check job's result.tests and coverage into test history.",
		'/api/testing/history/ingest',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			str('job_id', 'Job id', 'Terminal test/check job UUID.', { required: true }),
			str('label', 'Label', 'Optional label.'),
		],
	),
	testingRoute(
		'testing.history_list',
		'List test history',
		'List recorded/ingested test runs newest first.',
		'/api/testing/history/list',
		[
			str('workspace_id', 'Workspace id', 'Optional workspace UUID.'),
			integer('limit', 'Limit', 'Max runs 1..=200.', 1, 200, { default: 50 }),
		],
	),
	testingRoute(
		'testing.history_get',
		'Get test run',
		'Read one test run and its case rows.',
		'/api/testing/history/get',
		[str('run_id', 'Run id', 'Test run UUID.', { required: true })],
	),
	testingRoute(
		'testing.metrics',
		'Test metrics',
		'Aggregate pass rates, case counts, durations and coverage over latest runs.',
		'/api/testing/metrics',
		[
			str('workspace_id', 'Workspace id', 'Optional workspace UUID.'),
			integer('limit', 'Limit', 'Max runs 1..=200.', 1, 200, { default: 50 }),
		],
	),
	testingRoute(
		'testing.trends',
		'Test trends',
		'Chronological pass-rate and coverage trend points over latest runs.',
		'/api/testing/trends',
		[
			str('workspace_id', 'Workspace id', 'Optional workspace UUID.'),
			integer('limit', 'Limit', 'Max runs 1..=200.', 1, 200, { default: 50 }),
		],
	),
	testingRoute(
		'testing.select',
		'Select tests',
		'Deterministically select and prioritize tests from changed files, graph impact and recorded history.',
		'/api/testing/select',
		selectFields(true),
	),
	testingRoute(
		'testing.impact',
		'Testing impact',
		'Compute graph impact for changed files and list impacted tests.',
		'/api/testing/impact',
		selectFields(false),
	),
	testingRoute(
		'testing.flaky',
		'Detect flaky tests',
		'Detect tests with both passes and failures across recorded runs, with evidence and bounded thresholds.',
		'/api/testing/flaky',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			integer('min_runs', 'Min runs', 'Minimum recorded runs 2..=50.', 2, 50, { default: 3 }),
			integer('limit', 'Limit', 'Max candidates 1..=100.', 1, 100, { default: 50 }),
		],
	),
	testingRoute(
		'testing.recommendations',
		'Test recommendations',
		'Rule-based recommendations from bounded test history, flaky detection and metrics.',
		'/api/testing/recommendations',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			integer('limit', 'Limit', 'Max recommendations 1..=50.', 1, 50, { default: 20 }),
		],
	),
	testingRoute(
		'testing.parse_failures',
		'Parse failure log',
		'Bound the log and match common test-runner failure lines (Rust, Go, pytest, JS, panics, errors).',
		'/api/testing/parse/failures',
		[
			text('log', 'Log', 'Captured log text (at most 512 KiB).', { required: true }),
			integer('limit', 'Limit', 'Max failures 1..=200.', 1, 200, { default: 50 }),
		],
	),
	testingRoute(
		'testing.parse_junit',
		'Parse test report',
		"Parse a JUnit, TRX or go test -json report with the runner's own parser.",
		'/api/testing/parse/junit',
		[
			choice('format', 'Format', 'Report format.', REPORT_FORMATS, { default: 'junit' }),
			text('report', 'Report', 'Report text (at most 1 MiB).', { required: true }),
			str('source', 'Source', 'Optional named source.'),
			str('check', 'Check', 'Step name (default test).'),
		],
	),
	testingRoute(
		'testing.parse_coverage',
		'Parse coverage report',
		"Parse a coverage report with the runner's pure profile-independent parser.",
		'/api/testing/parse/coverage',
		[
			choice('format', 'Format', 'Coverage report format.', COVERAGE_FORMATS, { required: true }),
			text('report', 'Report', 'Report text (at most 1 MiB).', { required: true }),
		],
	),
];

// ── quality: scoring, history and trends (quality.rs) ─────────────────────────────────────

function qualityWeight(name: string, title: string, defaultValue: number): Record<string, unknown> {
	return integer(name, title, 'Relative integer weight 0..=1000.', 0, 1_000, { default: defaultValue });
}

const qualityEntries: Record<string, unknown>[] = [
	entry(
		'quality.check',
		'quality',
		'Quality check',
		'Evaluate weighted lint/complexity/duplication/coverage signals, persist the score and return its trend; missing signals are excluded and reported.',
		'workspace',
		routeBinding('/api/quality/check'),
		'/api/quality/check',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			qualityWeight('weight_lint', 'Lint weight', 30),
			qualityWeight('weight_complexity', 'Complexity weight', 25),
			qualityWeight('weight_duplication', 'Duplication weight', 25),
			qualityWeight('weight_coverage', 'Coverage weight', 20),
			str('analyze_job_id', 'Analyze job id', 'Pin analyze job for lint signal.'),
			str('lint_job_id', 'Lint job id', 'Pin lint job for lint signal.'),
			str('coverage_job_id', 'Coverage job id', 'Pin test job for coverage signal.'),
		],
		{ requires_repo: true },
	),
	entry(
		'quality.history',
		'quality',
		'Quality history',
		'List persisted quality scores newest first.',
		'workspace',
		routeBinding('/api/quality/history'),
		'/api/quality/history',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			integer('limit', 'Limit', 'Max scores 1..=200.', 1, 200, { default: 50 }),
		],
		{ requires_repo: true },
	),
	entry(
		'quality.trends',
		'quality',
		'Quality trends',
		'Return chronological quality score points and the first-to-last direction.',
		'workspace',
		routeBinding('/api/quality/trends'),
		'/api/quality/trends',
		[
			str('workspace_id', 'Workspace id', 'Workspace UUID.', { required: true }),
			integer('limit', 'Limit', 'Max points 1..=200.', 1, 200, { default: 50 }),
		],
		{ requires_repo: true },
	),
];

// ── sessions: interactive workspace-session operations (sessions.rs) ───────────────────────

const sessionIdField = () => str('id', 'Session', 'Session id returned by session open.', { required: true });
const sessionArgvField = () =>
	list(
		'argv',
		'Command',
		'Program and arguments validated against the compiled-in allowlist; never a shell string.',
		{
			required: true,
		},
	);

function sessionEntry(
	action: string | null,
	id: string,
	title: string,
	description: string,
	path: string,
	fields: Record<string, unknown>[],
	destructive: boolean,
): Record<string, unknown> {
	const binding = action === null ? routeBinding(path) : { surface: 'session', operation: action };
	return entry(id, 'sessions', title, description, 'session', binding, path, fields, {
		requires_repo: true,
		destructive,
	});
}

const sessionEntries: Record<string, unknown>[] = [
	sessionEntry(
		'open',
		'session.open',
		'Open workspace session',
		'Opt-in TTL-bounded sandbox Pod holding a pinned workspace revision. Returns immediately with status `opening`: the Pod starts and the workspace is materialised in the background (a cold runner-image pull can take minutes). Poll session.status until it reads `open` or `failed` before exec/services/sync.',
		'/api/sessions/open',
		[
			str('workspace_id', 'Workspace', 'Workspace id returned by workspace create/list; tenant-scoped.', {
				required: true,
			}),
			integer(
				'revision',
				'Revision pin',
				'Refuse with revision_conflict when the workspace moved past this revision.',
				0,
				I64_MAX,
			),
			integer(
				'ttl_seconds',
				'TTL seconds',
				'Requested session lifetime in seconds; default 900, clamped to 3600.',
				30,
				86_400,
			),
			bool('opt_in', 'Opt in', 'Must be true: sessions never start implicitly.', { required: true }),
			str('created_by', 'Created by', 'Optional caller label (at most 128 bytes).', {
				limits: { max_length: 128 },
			}),
		],
		true,
	),
	sessionEntry(
		'status',
		'session.status',
		'Session status',
		'Remaining TTL, logical status and observed Pod phase; an expired session is reported expired and lazily torn down.',
		'/api/sessions/status',
		[sessionIdField()],
		false,
	),
	sessionEntry(
		'exec',
		'session.exec',
		'Exec in session',
		'Run one bounded allowlisted argv inside the session Pod (no shell interpolation), with bounded timeout and output.',
		'/api/sessions/exec',
		[
			sessionIdField(),
			sessionArgvField(),
			pathField('cwd', 'Work directory', 'Relative directory inside the workspace; omitted means the root.', {
				limits: { max_length: 512 },
			}),
			integer(
				'timeout_seconds',
				'Timeout seconds',
				'Command timeout in seconds; default 60, at most 300.',
				1,
				300,
			),
		],
		true,
	),
	sessionEntry(
		'services_list',
		'session.services_list',
		'List session services',
		'List long-running services registered in the session (id, argv, port, pid, state).',
		'/api/sessions/services/list',
		[sessionIdField()],
		false,
	),
	sessionEntry(
		'service_start',
		'session.service_start',
		'Start session service',
		'Start a long-running allowlisted process in the session Pod, track its pid/port and wait for a loopback readiness probe.',
		'/api/sessions/services/start',
		[
			sessionIdField(),
			sessionArgvField(),
			integer('port', 'Port', 'Loopback port (1024..=65535, never 8000).', 1024, 65_535, {
				required: true,
			}),
			pathField(
				'workdir',
				'Work directory',
				'Relative work directory inside the workspace; omitted means the root.',
				{ limits: { max_length: 512 } },
			),
			str('name', 'Name', 'Optional service label ([A-Za-z0-9._-], at most 64 characters).', {
				limits: { max_length: 64 },
			}),
			str('readiness_path', 'Readiness path', 'HTTP path for the readiness probe (default /).', {
				limits: { max_length: 512 },
			}),
			integer(
				'ready_timeout_seconds',
				'Ready timeout',
				'Seconds to wait for readiness; default 30, at most 120.',
				1,
				120,
			),
			integer(
				'max_lifetime_seconds',
				'Max lifetime',
				'Service lifetime ceiling; default 3600, at most 14400.',
				1,
				14_400,
			),
		],
		true,
	),
	sessionEntry(
		'service_stop',
		'session.service_stop',
		'Stop session service',
		'Stop a registered service process group inside the session Pod.',
		'/api/sessions/services/stop',
		[
			sessionIdField(),
			str('service_id', 'Service', 'Service id returned by services/start.', {
				required: true,
				limits: { max_length: 64 },
			}),
		],
		true,
	),
	sessionEntry(
		'service_probe',
		'session.service_probe',
		'Probe session service',
		'Probe a loopback HTTP port inside the session Pod (by registered service id or explicit port).',
		'/api/sessions/services/probe',
		[
			sessionIdField(),
			str('service_id', 'Service', 'Registered service id to probe.', { limits: { max_length: 64 } }),
			integer('port', 'Port', 'Explicit loopback port to probe (1024..=65535, never 8000).', 1024, 65_535),
			str('path', 'Path', 'HTTP path to request (default /).', { limits: { max_length: 512 } }),
			integer(
				'timeout_seconds',
				'Timeout seconds',
				'Probe timeout in seconds; default 10, at most 60.',
				1,
				60,
			),
		],
		false,
	),
	sessionEntry(
		'close',
		'session.close',
		'Close session',
		'Delete the session Pod and verify its absence; an unverified deletion is reported, never hidden.',
		'/api/sessions/close',
		[sessionIdField()],
		true,
	),
	sessionEntry(
		null,
		'session.sync',
		'Sync session changes',
		'Apply explicit edit operations back into the workspace as a new revision, refusing a moved workspace with revision_conflict.',
		'/api/sessions/sync',
		[
			sessionIdField(),
			integer(
				'expected_revision',
				'Expected revision',
				"Workspace revision the changes are based on; omitted uses the session's last synced revision.",
				0,
				I64_MAX,
			),
			editsField(
				'changes',
				'Changes',
				'Workspace edit operations applied atomically through the workspace store.',
				{ required: true },
			),
		],
		true,
	),
	sessionEntry(
		null,
		'session.reap',
		'Reap expired sessions',
		'Delete expired session Pods for this tenant and verify absence; failed teardowns stay queued and are reported.',
		'/api/sessions/reap',
		[integer('limit', 'Limit', 'Maximum sessions processed by this call; default 50, at most 100.', 1, 100)],
		true,
	),
];

// ── packages: dependency and system-dependency operations (packages.rs) ───────────────────

const pkgWorkspaceId = () =>
	str('workspace_id', 'Workspace', 'Workspace id returned by workspace create/list; tenant-scoped.', {
		required: true,
	});
const pkgExpectedRevision = () =>
	integer(
		'expected_revision',
		'Expected revision',
		'Workspace revision these edits are based on; refused with revision_conflict when moved.',
		0,
		I64_MAX,
		{ required: true },
	);
const pkgRevision = () =>
	integer(
		'revision',
		'Revision pin',
		'Optional workspace revision pin; refused with revision_conflict when moved.',
		0,
		I64_MAX,
	);
const pkgEcosystem = () =>
	choice('ecosystem', 'Ecosystem', 'Restrict to one ecosystem when the workspace has several.', ECOSYSTEMS);
const pkgManifest = () =>
	pathField('manifest', 'Manifest', 'Restrict to one manifest path inside the workspace.', {
		limits: { max_length: 512 },
	});
const pkgTimeout = () =>
	integer(
		'timeout_seconds',
		'Timeout seconds',
		'Job timeout in seconds; default 900, between 10 and 1800.',
		10,
		1_800,
	);
const pkgName = (name: string, title: string, description: string, extra: Extra = {}) =>
	str(name, title, description, { limits: { max_length: 128 }, ...extra });

function pkgEntry(
	id: string,
	title: string,
	description: string,
	target: 'workspace' | 'job',
	path: string,
	fields: Record<string, unknown>[],
	destructive = false,
): Record<string, unknown> {
	return entry(id, 'packages', title, description, target, routeBinding(path), path, fields, {
		requires_repo: true,
		destructive,
	});
}

const packageEntries: Record<string, unknown>[] = [
	pkgEntry(
		'packages.status',
		'Package inventory',
		'Deterministic manifest/lockfile inventory; registry freshness and CVE data are not queried.',
		'workspace',
		'/api/packages/status',
		[pkgWorkspaceId(), pkgRevision()],
	),
	pkgEntry(
		'packages.install',
		'Install dependencies',
		'Submit a bounded allowlisted install command job; submission does not prove packages installed.',
		'job',
		'/api/packages/install',
		[
			pkgWorkspaceId(),
			choice(
				'manager',
				'Manager',
				'Manager to use; omitted requires exactly one detected manager.',
				PACKAGE_MANAGERS,
			),
			pkgRevision(),
			pkgTimeout(),
		],
		true,
	),
	pkgEntry(
		'packages.upgrade_in_range',
		'Upgrade dependencies in range',
		'Submit the existing dependency_upgrade job to rewrite Cargo.lock or uv.lock within manifest constraints.',
		'job',
		'/api/packages/upgrade/in-range',
		[
			pkgWorkspaceId(),
			pkgExpectedRevision(),
			list(
				'packages',
				'Packages',
				'Restrict to these direct package names; empty means every outdated package.',
			),
			bool('apply', 'Apply', 'Rewrite the lockfile (default true).', { default: true }),
			pkgEcosystem(),
			pkgTimeout(),
		],
		true,
	),
	pkgEntry(
		'packages.upgrade_major',
		'Upgrade major versions',
		'Rewrite manifest constraints from explicit new_constraint/target_version; registry lookup is unavailable deterministically.',
		'workspace',
		'/api/packages/upgrade/major',
		[
			pkgWorkspaceId(),
			pkgExpectedRevision(),
			list('packages', 'Packages', 'Packages whose manifest constraints should be rewritten.'),
			str('new_constraint', 'New constraint', 'New constraint/specifier to write (e.g. >=3,<4 or ^3.0.0).', {
				limits: { max_length: 128 },
			}),
			str(
				'target_version',
				'Target version',
				'Target version; a deterministic constraint is derived when new_constraint is absent.',
				{ limits: { max_length: 64 } },
			),
			pkgEcosystem(),
			pkgManifest(),
		],
		true,
	),
	pkgEntry(
		'packages.upgrade_cve',
		'Upgrade dependencies for CVEs',
		'Apply caller-supplied fix constraints to manifest entries; no advisory database is consulted and no clean CVE verdict is claimed.',
		'workspace',
		'/api/packages/upgrade/cve',
		[
			pkgWorkspaceId(),
			pkgExpectedRevision(),
			list(
				'packages',
				'Packages',
				'Packages whose manifest constraints should be rewritten from caller-supplied fixes.',
			),
			str('new_constraint', 'Fix constraint', 'Caller-supplied fixed constraint to write.', {
				limits: { max_length: 128 },
			}),
			str('target_version', 'Fixed version', 'Caller-supplied fixed version.', {
				limits: { max_length: 64 },
			}),
			pkgEcosystem(),
			pkgManifest(),
		],
		true,
	),
	pkgEntry(
		'packages.add',
		'Add dependency',
		'Add one dependency entry to a workspace manifest; lockfile is not updated.',
		'workspace',
		'/api/packages/add',
		[
			pkgWorkspaceId(),
			pkgExpectedRevision(),
			pkgName('name', 'Package', 'Dependency package name.', { required: true }),
			str('version', 'Version', 'Optional exact version.', { limits: { max_length: 64 } }),
			str('constraint', 'Constraint', 'Optional constraint/specifier.', { limits: { max_length: 128 } }),
			pkgEcosystem(),
			pkgManifest(),
			bool('dev', 'Dev dependency', 'Add to dev dependencies.'),
		],
		true,
	),
	pkgEntry(
		'packages.remove',
		'Remove dependency',
		'Remove one dependency entry from a workspace manifest; lockfile is not updated.',
		'workspace',
		'/api/packages/remove',
		[
			pkgWorkspaceId(),
			pkgExpectedRevision(),
			pkgName('name', 'Package', 'Dependency package name to remove.', { required: true }),
			pkgEcosystem(),
			pkgManifest(),
		],
		true,
	),
	pkgEntry(
		'packages.replace',
		'Replace dependency',
		'Atomically remove one dependency entry and add its replacement in a workspace manifest; lockfile is not updated.',
		'workspace',
		'/api/packages/replace',
		[
			pkgWorkspaceId(),
			pkgExpectedRevision(),
			pkgName('old_name', 'Old package', 'Existing dependency to remove.', { required: true }),
			pkgName('name', 'New package', 'Replacement dependency to add.', { required: true }),
			str('version', 'Version', 'Optional exact version.', { limits: { max_length: 64 } }),
			str('constraint', 'Constraint', 'Optional constraint/specifier.', { limits: { max_length: 128 } }),
			pkgEcosystem(),
			pkgManifest(),
			bool('dev', 'Dev dependency', 'Add replacement to dev dependencies.'),
		],
		true,
	),
	pkgEntry(
		'packages.system_known',
		'Known system dependencies',
		'List the deterministic mapping table of dependency names to apt/yum/brew/apk packages.',
		'workspace',
		'/api/packages/system/known',
		[],
	),
	pkgEntry(
		'packages.system_detect',
		'Detect system dependencies',
		'Detect mapped system dependencies from workspace manifests, imports, includes and markers with evidence.',
		'workspace',
		'/api/packages/system/detect',
		[pkgWorkspaceId(), pkgRevision()],
	),
	pkgEntry(
		'packages.system_dockerfile',
		'System deps Dockerfile snippet',
		'Generate deterministic Dockerfile apt-get lines from explicit packages or workspace detection; nothing is executed.',
		'workspace',
		'/api/packages/system/dockerfile',
		[
			str('workspace_id', 'Workspace', 'Workspace id for detection; required when dependencies is omitted.', {
				limits: { max_length: 64 },
			}),
			pkgRevision(),
			list(
				'dependencies',
				'Apt packages',
				'Explicit apt package names; when present, workspace detection is skipped.',
			),
		],
	),
	pkgEntry(
		'packages.system_ci',
		'System deps CI setup',
		'Generate deterministic CI setup script and GitHub Actions step from explicit packages or workspace detection; nothing is executed.',
		'workspace',
		'/api/packages/system/ci',
		[
			str('workspace_id', 'Workspace', 'Workspace id for detection; required when dependencies is omitted.', {
				limits: { max_length: 64 },
			}),
			pkgRevision(),
			list(
				'dependencies',
				'Apt packages',
				'Explicit apt package names; when present, workspace detection is skipped.',
			),
		],
	),
	pkgEntry(
		'packages.system_script',
		'System deps install script',
		'Generate a deterministic shell install script for explicit packages or workspace detection with a chosen package manager; nothing is executed.',
		'workspace',
		'/api/packages/system/script',
		[
			str('workspace_id', 'Workspace', 'Workspace id for detection; required when packages is omitted.', {
				limits: { max_length: 64 },
			}),
			pkgRevision(),
			list(
				'packages',
				'Packages',
				'Explicit package names for the target manager; when present, workspace detection is skipped.',
			),
			choice('manager', 'Manager', 'Target package manager; defaults to apt-get.', SYSTEM_MANAGERS),
			choice('format', 'Format', 'Script format; only shell is supported.', SCRIPT_FORMATS, {
				default: 'shell',
			}),
		],
	),
];

// ── annotations: evidence bundles and annotation routes (annotations.rs) ──────────────────

function annotationScopeFields(): Record<string, unknown>[] {
	return [
		pathField(
			'path_prefix',
			'Path prefix',
			'Optional relative directory prefix limiting the evidence scope.',
			{
				limits: { max_length: 512 },
			},
		),
		list('include', 'Include globs', 'Relative glob patterns to include.', {
			item_kind: 'path',
			limits: { max_items: 100, max_length: 512 },
		}),
		list('exclude', 'Exclude globs', 'Relative glob patterns to exclude.', {
			item_kind: 'path',
			limits: { max_items: 100, max_length: 512 },
		}),
		list('languages', 'Languages', 'Optional lowercase language filter.', {
			limits: { max_items: 32, max_length: 64 },
		}),
	];
}

const annotationRevisionField = () =>
	integer(
		'revision',
		'Revision',
		'Optional workspace revision pin; omitted reads the current revision.',
		0,
		2_147_483_647,
	);
const annotationMaxItems = () =>
	integer('max_items', 'Max items', 'Maximum findings/items returned (default 50).', 1, 200, { default: 50 });
const annotationJobId = () =>
	str('job_id', 'Job id', 'Optional job UUID (hunt job for bug_hunt; test/check job for test_failure).', {
		limits: { max_length: 64 },
	});

function evidenceFields(includeJobId: boolean, withInsightType: boolean): Record<string, unknown>[] {
	const fields: Record<string, unknown>[] = [
		str('workspace_id', 'Workspace id', 'Tenant-owned workspace UUID.', {
			required: true,
			limits: { max_length: 64 },
		}),
	];
	if (withInsightType) {
		fields.push(
			choice(
				'insight_type',
				'Insight type',
				'Insight type mapped to deterministic service data.',
				INSIGHT_TYPES,
				{ required: true },
			),
		);
	}
	if (includeJobId) fields.push(annotationJobId());
	fields.push(annotationRevisionField(), ...annotationScopeFields(), annotationMaxItems());
	return fields;
}

function annotationContentFields(): Record<string, unknown>[] {
	return [
		str('title', 'Title', 'Annotation title (1..=200 bytes).', {
			required: true,
			limits: { max_length: 200 },
		}),
		text('body', 'Body', 'Optional annotation body (at most 20,000 bytes).', {
			limits: { max_length: 20_000 },
		}),
		text(
			'content',
			'Content',
			'Optional JSON object content (at most 64 KiB). Proposals must conform to the allowed ArchiMate element and relationship types.',
			{ limits: { max_length: 65_536 } },
		),
		str('author', 'Author', 'Author label (1..=200 bytes).', {
			required: true,
			limits: { max_length: 200 },
		}),
		str('source', 'Source', 'Source label (default api, at most 100 bytes).', {
			limits: { max_length: 100 },
		}),
	];
}

const annotationKindField = () =>
	choice('kind', 'Kind', 'Annotation kind: note, review, proposal or evidence.', ANNOTATION_KINDS, {
		required: true,
	});
const annotationIdField = () =>
	str('id', 'Annotation id', 'Annotation UUID.', { required: true, limits: { max_length: 64 } });

function annotationEntry(
	id: string,
	title: string,
	description: string,
	target: 'workspace' | 'job',
	path: string,
	fields: Record<string, unknown>[],
	destructive = false,
): Record<string, unknown> {
	return entry(id, 'annotations', title, description, target, routeBinding(path), path, fields, {
		requires_repo: true,
		destructive,
	});
}

const annotationEntries: Record<string, unknown>[] = [
	annotationEntry(
		'evidence.insights',
		'Evidence insights bundle',
		'Assemble a bounded, versioned (coding.evidence/1) deterministic evidence bundle for architecture, security, performance, maintainability, quality or testing. Contains no generated prose, model verdict or generated fix; missing signals are reported honestly.',
		'workspace',
		'/api/evidence/insights',
		evidenceFields(false, true),
	),
	annotationEntry(
		'evidence.bug_hunt',
		'Bug-hunt evidence bundle',
		"Read a hunt job's findings (or run deterministic hunt detectors over the pinned workspace revision), with bounded source slices and workspace commit-log evidence. No generated fix or patch is produced.",
		'workspace',
		'/api/evidence/bug_hunt',
		evidenceFields(true, false),
	),
	annotationEntry(
		'evidence.test_failure',
		'Test-failure evidence bundle',
		'Assemble parsed failures, run history, workspace base diff, flaky statistics and graph impact candidates for a test failure; input only, no generated fix.',
		'workspace',
		'/api/evidence/test_failure',
		evidenceFields(true, false),
	),
	annotationEntry(
		'evidence.architecture_classification',
		'Architecture classification evidence',
		'Return structural architecture facts plus the closed ArchiMate 3.2 layer/type schema and recorded proposals. Classification proposals are recorded via the annotation routes, never generated.',
		'workspace',
		'/api/evidence/architecture_classification',
		evidenceFields(false, false),
	),
	annotationEntry(
		'evidence.similarity',
		'Structural similarity evidence',
		'Return structural duplication facts (exact, normalized and near clone clusters) from the deterministic duplication engine; semantic clustering is left to the caller.',
		'workspace',
		'/api/evidence/similarity',
		evidenceFields(false, false),
	),
	annotationEntry(
		'annotations.create',
		'Create annotation',
		'Record an append-only annotation attached to a workspace revision or a job. Proposal content must conform to the allowed ArchiMate element and relationship types; no model call is made.',
		'workspace',
		'/api/annotations/create',
		[
			choice(
				'target_kind',
				'Target kind',
				'Target kind: workspace_revision or job.',
				ANNOTATION_TARGET_KINDS,
				{
					required: true,
				},
			),
			annotationKindField(),
			str(
				'workspace_id',
				'Workspace id',
				'Workspace UUID (required for workspace_revision; optional for job).',
				{
					limits: { max_length: 64 },
				},
			),
			annotationRevisionField(),
			str('job_id', 'Job id', 'Job UUID (required for job; forbidden for workspace_revision).', {
				limits: { max_length: 64 },
			}),
			...annotationContentFields(),
		],
		true,
	),
	annotationEntry(
		'annotations.list',
		'List annotations',
		'List annotations filtered by workspace, revision, job and kind, newest first.',
		'workspace',
		'/api/annotations/list',
		[
			str('workspace_id', 'Workspace id', 'Filter by workspace UUID.', { limits: { max_length: 64 } }),
			annotationRevisionField(),
			str('job_id', 'Job id', 'Filter by job UUID.', { limits: { max_length: 64 } }),
			choice('kind', 'Kind', 'Optional annotation kind filter.', ANNOTATION_KINDS),
			bool('include_superseded', 'Include superseded', 'Include superseded annotations (default false).'),
			bool('include_deleted', 'Include deleted', 'Include soft-deleted annotations (default false).'),
			integer('limit', 'Limit', 'Maximum rows returned (default 50).', 1, 200, { default: 50 }),
		],
	),
	annotationEntry(
		'annotations.get',
		'Get annotation',
		'Read one non-deleted annotation by id.',
		'workspace',
		'/api/annotations/get',
		[annotationIdField()],
	),
	annotationEntry(
		'annotations.delete',
		'Delete annotation',
		'Soft-delete an active annotation; a superseded annotation is refused with 409 rather than overwritten.',
		'workspace',
		'/api/annotations/delete',
		[annotationIdField()],
		true,
	),
	annotationEntry(
		'annotations.supersede',
		'Supersede annotation',
		'Explicitly supersede an active annotation with a new annotation row; the old row is marked superseded and points to the replacement. Proposals must conform to the ArchiMate schema.',
		'workspace',
		'/api/annotations/supersede',
		[annotationIdField(), annotationKindField(), ...annotationContentFields()],
		true,
	),
];

// ── projects: tenant-scoped project grouping routes (projects.rs) ─────────────────────────

const PROJECT_ID_BYTES = 64;
const PROJECT_NAME_BYTES = 200;

const projectIdField = () =>
	str('id', 'Project id', 'Tenant-owned project UUID.', {
		required: true,
		limits: { max_length: PROJECT_ID_BYTES },
	});
const projectWorkspaceIdField = () =>
	str(
		'workspace_id',
		'Workspace id',
		'Tenant-owned workspace UUID to attach to or detach from the project.',
		{ required: true, limits: { max_length: PROJECT_ID_BYTES } },
	);
const projectNameField = (required: boolean) =>
	str(
		'name',
		'Name',
		'Project or repository name, 1..=200 bytes after trimming.',
		required
			? { required: true, limits: { max_length: PROJECT_NAME_BYTES } }
			: { limits: { max_length: PROJECT_NAME_BYTES } },
	);
const projectScopeFields = () => [
	list('include', 'Include globs', 'Keep only paths matching these globs.'),
	list('exclude', 'Exclude globs', 'Skip paths matching these globs.'),
	list('languages', 'Languages', 'Restrict analysis to these language names.'),
];

function projectEntry(
	id: string,
	title: string,
	description: string,
	path: string,
	fields: Record<string, unknown>[],
	destructive = false,
) {
	return entry(id, 'projects', title, description, 'workspace', routeBinding(path), path, fields, {
		destructive,
	});
}

const projectEntries: Record<string, unknown>[] = [
	projectEntry(
		'projects.create',
		'Create project',
		'Create an empty tenant-scoped project grouping. Repositories are attached separately with projects.add_repo.',
		'/api/projects',
		[projectNameField(true)],
		true,
	),
	projectEntry(
		'projects.list',
		'List projects',
		"List the tenant's projects newest first, each with its attached repositories.",
		'/api/projects/list',
		[
			integer('limit', 'Limit', 'Maximum projects returned, 1..=200 (default 50).', 1, 200, {
				default: 50,
			}),
		],
	),
	projectEntry(
		'projects.get',
		'Get project',
		'Read one project and its attached repositories.',
		'/api/projects/get',
		[projectIdField()],
	),
	projectEntry(
		'projects.delete',
		'Delete project',
		'Delete a project grouping. Its workspaces and their files stay intact.',
		'/api/projects/delete',
		[projectIdField()],
		true,
	),
	projectEntry(
		'projects.add_repo',
		'Add repository to project',
		'Attach an existing tenant workspace to a project as a named repository. Duplicate workspaces or names answer 409.',
		'/api/projects/add_repo',
		[projectIdField(), projectWorkspaceIdField(), projectNameField(false)],
		true,
	),
	projectEntry(
		'projects.remove_repo',
		'Remove repository from project',
		'Detach a workspace from a project. The workspace itself is untouched.',
		'/api/projects/remove_repo',
		[projectIdField(), projectWorkspaceIdField()],
		true,
	),
	projectEntry(
		'projects.graph',
		'Project code graph',
		'Build the combined, repo-namespaced code graph for a project within an optional scope, with per-repository status and errors.',
		'/api/projects/graph',
		[
			projectIdField(),
			...projectScopeFields(),
			list(
				'analyses',
				'Graph analyses',
				'Optional graph analyses: cycles, coupling, routes, dead_code or boundaries.',
				{
					item_kind: 'enum',
					enum_values: ANALYSES,
					limits: { max_items: ANALYSES.length },
				},
			),
		],
	),
	projectEntry(
		'projects.stats',
		'Project statistics',
		'Combined file, language and graph statistics for a project and each repository within an optional scope.',
		'/api/projects/stats',
		[projectIdField(), ...projectScopeFields()],
	),
	projectEntry(
		'projects.architecture',
		'Project architecture',
		'Per-repository architecture bundles for a project within an optional scope.',
		'/api/projects/architecture',
		[projectIdField(), ...projectScopeFields()],
	),
];

export const RAW_CATALOG_FIXTURE: { version: string; actions: Record<string, unknown>[] } = {
	version: FIXTURE_VERSION,
	actions: [
		...jobEntries,
		...analyzeEntries,
		...securityEntries,
		...githubLegacyEntries,
		...gatewayEntries,
		...gatewayGitEntries,
		...gitEntries,
		...workspaceEntries,
		...contractEntries,
		...testingEntries,
		...qualityEntries,
		...sessionEntries,
		...packageEntries,
		...annotationEntries,
		...projectEntries,
	],
};
