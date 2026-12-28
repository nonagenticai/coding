// @vitest-environment node
import { describe, expect, it } from 'vitest';
import type { Capabilities } from '../../src/lib/api/types';
import {
	allowedSourceModes,
	analyzeFamilies,
	buildPresets,
	defaultPresetId,
	defaultProfile,
	duplicationExclusions,
	findAnalyzeFamily,
	kindOptions,
	kindRequiresSource,
	languagesForFamily,
	normalizeSources,
	profileOptions,
	scanChecks,
} from '../../src/lib/jobs/capabilities';
import {
	DEFAULT_TIMEOUT_SECONDS,
	buildJobPayload,
	describeSubmitError,
	describeUploadError,
	newIdempotencyKey,
	payloadFingerprint,
	validateComposer,
	type ComposerDraft,
} from '../../src/lib/jobs/request';
import {
	auxiliaryChecks,
	clusterKindVariant,
	eventSummary,
	familyStatusLabel,
	formatSimilarity,
	locationLabel,
	normalizeDuplicationReport,
	resultAnalysis,
	resultChecks,
	resultKind,
	supportedLanguages,
} from '../../src/lib/jobs/results';

const CAPS: Capabilities = {
	service: 'coding',
	profiles: [
		{ name: 'rust', job_kinds: ['test', 'lint', 'build'] },
		{ name: 'js', job_kinds: ['test', 'lint', 'build'] },
	],
	job_kinds: [
		{ name: 'test', execution: 'pod' },
		{ name: 'lint', execution: 'pod' },
		{ name: 'build', execution: 'pod' },
		{
			name: 'analyze',
			execution: 'pod',
			title: 'Static analysis',
			description: 'Run static-analysis families.',
			source_kinds: ['inline', 'upload', 'workspace', 'git'],
			requires_source: true,
		},
		{
			name: 'scan',
			execution: 'pod',
			title: 'Security & dependency scan',
			description: 'Scan for secrets and vulnerable dependencies.',
			source_kinds: ['inline', 'upload', 'workspace', 'git'],
			requires_source: true,
		},
	],
	unsupported_kinds: ['mutate'],
	analyze_families: [
		{
			name: 'duplication',
			description: 'Find duplicate code clusters.',
			result_key: 'duplication',
			supported_ecosystems: ['rust', 'python', 'javascript', 'typescript', 'go', 'c', 'java', 'csharp'],
			thresholds: [
				{ name: 'min_unit_tokens', value: 10, unit: 'tokens', description: 'Minimum tokens.' },
				{ name: 'near_similarity_bp', value: 5000, unit: 'basis_points', description: '50% Jaccard.' },
			],
			caps: [{ name: 'max_clusters', value: 30, unit: 'clusters', description: 'Max clusters.' }],
		},
		{
			name: 'structure',
			description: 'Outline of the tree.',
			result_key: 'structure',
			supported_ecosystems: ['rust', 'python'],
			thresholds: [],
			caps: [],
		},
	],
	scan_checks: [
		{ name: 'secret', description: 'Find committed secrets.' },
		{ name: 'dependencies', description: 'Find vulnerable dependencies.' },
	],
	sources: {
		kinds: ['inline', 'upload', 'workspace', 'git'],
		upload: {
			content_type: 'application/gzip',
			max_compressed_bytes: 256 * 1024 * 1024,
			max_expanded_bytes: 1024 * 1024 * 1024,
			max_entries: 100_000,
			max_file_bytes: 32 * 1024 * 1024,
		},
		inline: { max_bytes: 48 * 1024 },
		git: { enabled: true, host: 'github.com', allowlist_only: true },
	},
	presets: [
		{
			id: 'find_duplicate_code',
			title: 'Find duplicate code',
			description: 'Find exact, normalized and near duplicate code blocks.',
			kind: 'analyze',
			families: ['duplication'],
			profiles: ['rust', 'python', 'js'],
		},
		{
			id: 'full_static_analysis',
			title: 'Full static analysis',
			description: 'Run every static-analysis family.',
			kind: 'analyze',
			families: [],
			profiles: ['rust', 'python', 'js'],
		},
		{
			id: 'security_dependency_scan',
			title: 'Security & dependency scan',
			description: 'Scan for secrets and vulnerable dependencies.',
			kind: 'scan',
			families: [],
			profiles: ['rust', 'python', 'js'],
		},
		{
			id: 'run_tests',
			title: 'Run tests',
			description: 'Run the test suite.',
			kind: 'test',
			families: [],
			profiles: ['rust', 'js'],
		},
		{
			id: 'lint',
			title: 'Lint',
			description: 'Run linters.',
			kind: 'lint',
			families: [],
			profiles: ['rust', 'js'],
		},
	],
};

function draft(overrides: Partial<ComposerDraft> = {}): ComposerDraft {
	return {
		mode: 'preset',
		presetId: 'find_duplicate_code',
		rawKind: '',
		rawFamilies: [],
		profile: '',
		sourceMode: 'upload',
		uploaded: { id: 'src-0001', sha256: 'abc', bytes: 123, files: 4 },
		gitOwnerRepo: '',
		gitRef: '',
		inlineFiles: [{ path: '', text: '' }],
		workspaceId: '',
		timeoutSeconds: DEFAULT_TIMEOUT_SECONDS,
		optionsJson: '',
		...overrides,
	};
}

describe('capabilities normalisation', () => {
	it('reads limits and source kinds from capabilities, with documented defaults when missing', () => {
		const full = normalizeSources(CAPS);
		expect(full.upload.maxCompressedBytes).toBe(256 * 1024 * 1024);
		expect(full.upload.maxExpandedBytes).toBe(1024 * 1024 * 1024);
		expect(full.upload.maxEntries).toBe(100_000);
		expect(full.upload.maxFileBytes).toBe(32 * 1024 * 1024);
		expect(full.inline.maxBytes).toBe(48 * 1024);
		expect(full.git).toEqual({ enabled: true, host: 'github.com', allowlistOnly: true });
		expect(full.kinds).toEqual(['inline', 'upload', 'workspace', 'git']);

		const missing = normalizeSources({});
		expect(missing.upload.maxCompressedBytes).toBe(256 * 1024 * 1024);
		expect(missing.inline.maxBytes).toBe(48 * 1024);
		expect(missing.git.enabled).toBe(false);
		expect(missing.kinds).toEqual(['inline', 'upload', 'workspace']);

		const disabledGit = normalizeSources({
			sources: {
				kinds: ['inline', 'upload', 'workspace', 'git'],
				git: { enabled: false, host: 'github.com', allowlist_only: true },
			},
		});
		expect(disabledGit.kinds).not.toContain('git');
	});

	it('exposes analyze families, thresholds and scan checks defensively', () => {
		expect(analyzeFamilies(CAPS).map((f) => f.name)).toEqual(['duplication', 'structure']);
		expect(findAnalyzeFamily(CAPS, 'duplication')?.thresholds?.map((t) => t.name)).toEqual([
			'min_unit_tokens',
			'near_similarity_bp',
		]);
		expect(languagesForFamily(CAPS, 'duplication')).toContain('rust');
		expect(duplicationExclusions(CAPS)).toContain('*.min.* bundles');
		expect(scanChecks(CAPS).map((c) => c.name)).toEqual(['secret', 'dependencies']);
		expect(analyzeFamilies({})).toEqual([]);
		expect(scanChecks({})).toEqual([]);
		expect(buildPresets(null)).toEqual([]);
	});
});

describe('task presets', () => {
	it('builds available presets from capabilities with plain-language summaries', () => {
		const presets = buildPresets(CAPS);
		expect(presets.map((p) => p.id)).toEqual([
			'find_duplicate_code',
			'full_static_analysis',
			'security_dependency_scan',
			'run_tests',
			'lint',
		]);
		const duplicate = presets[0]!;
		expect(duplicate.available).toBe(true);
		expect(duplicate.kind).toBe('analyze');
		expect(duplicate.families).toEqual(['duplication']);
		expect(duplicate.requiresSource).toBe(true);
		expect(duplicate.scanSummary).toContain('Rust');
		expect(duplicate.scanSummary).toContain('TypeScript');
		expect(duplicate.sourceModes).toContain('git');
		const scan = presets.find((p) => p.id === 'security_dependency_scan')!;
		expect(scan.scanSummary).toContain('secret');
		expect(defaultPresetId(CAPS)).toBe('find_duplicate_code');
	});

	it('falls back to canonical presets when presets are absent and marks unsupported ones', () => {
		const caps: Capabilities = {
			job_kinds: [{ name: 'lint', execution: 'pod' }],
			profiles: [{ name: 'rust' }],
		};
		const presets = buildPresets(caps);
		expect(presets.map((p) => p.id)).toContain('find_duplicate_code');
		const duplicate = presets.find((p) => p.id === 'find_duplicate_code')!;
		expect(duplicate.available).toBe(false);
		expect(duplicate.unavailableReason).toMatch(/analyze/);
		const lint = presets.find((p) => p.id === 'lint')!;
		expect(lint.available).toBe(true);
		expect(defaultPresetId(caps)).toBe('lint');
	});

	it('disables a preset whose analyze family or profile is not offered', () => {
		const caps: Capabilities = {
			...CAPS,
			analyze_families: [{ name: 'structure', description: 'x', supported_ecosystems: ['rust'] }],
		};
		const duplicate = buildPresets(caps).find((p) => p.id === 'find_duplicate_code')!;
		expect(duplicate.available).toBe(false);
		expect(duplicate.unavailableReason).toMatch(/duplication/);

		const noProfiles: Capabilities = {
			...CAPS,
			profiles: [{ name: 'php' }],
		};
		const dup = buildPresets(noProfiles).find((p) => p.id === 'find_duplicate_code')!;
		expect(dup.available).toBe(false);
		expect(dup.unavailableReason).toMatch(/profile/);
	});

	it('lists raw job kinds and flags unsupported ones', () => {
		const options = kindOptions(CAPS);
		expect(options.find((o) => o.name === 'analyze')).toMatchObject({
			title: 'Static analysis',
			unsupported: false,
		});
		expect(
			kindOptions({ ...CAPS, job_kinds: [...(CAPS.job_kinds ?? []), { name: 'mutate' }] }).find(
				(o) => o.name === 'mutate',
			),
		).toMatchObject({
			unsupported: true,
			reason: 'Unsupported by this service.',
		});
		expect(kindRequiresSource('analyze', CAPS)).toBe(true);
		expect(kindRequiresSource('scan', CAPS)).toBe(true);
		expect(kindRequiresSource('lint', CAPS)).toBe(true);
		expect(kindRequiresSource('github', CAPS)).toBe(false);
	});

	it('offers git only when capabilities enable it and respects kind source kinds', () => {
		expect(allowedSourceModes('analyze', CAPS)).toEqual(['upload', 'folder', 'git', 'inline', 'workspace']);
		expect(allowedSourceModes('analyze', normalizeSourcesCaps(false))).toEqual([
			'upload',
			'folder',
			'inline',
			'workspace',
		]);
		const restricted: Capabilities = {
			...CAPS,
			job_kinds: [{ name: 'analyze', requires_source: true, source_kinds: ['upload'] }],
		};
		expect(allowedSourceModes('analyze', restricted)).toEqual(['upload', 'folder']);
	});

	function normalizeSourcesCaps(gitEnabled: boolean): Capabilities {
		return {
			...CAPS,
			sources: { ...CAPS.sources, git: { enabled: gitEnabled, host: 'github.com', allowlist_only: true } },
		};
	}
});

describe('job payloads', () => {
	it('maps duplicate-code analysis to the real analyze request', () => {
		const payload = buildJobPayload(draft(), CAPS, 'key-1');
		expect(payload).toEqual({
			kind: 'analyze',
			input: {
				source: { kind: 'upload', id: 'src-0001' },
				analyze: { families: ['duplication'] },
			},
			timeout_seconds: 900,
			idempotency_key: 'key-1',
		});
		expect(DEFAULT_TIMEOUT_SECONDS).toBe(900);
	});

	it('omits analyze families when the preset runs every family and ignores profile for analyze/scan', () => {
		const payload = buildJobPayload(draft({ presetId: 'full_static_analysis', profile: 'rust' }), CAPS);
		expect(payload).toEqual({
			kind: 'analyze',
			input: { source: { kind: 'upload', id: 'src-0001' } },
			timeout_seconds: 900,
		});
		const scan = buildJobPayload(draft({ presetId: 'security_dependency_scan', profile: 'rust' }), CAPS);
		expect(scan).toEqual({
			kind: 'scan',
			input: { source: { kind: 'upload', id: 'src-0001' } },
			timeout_seconds: 900,
		});
	});

	it('builds raw kind, profile, options, git, inline and workspace inputs', () => {
		const lint = buildJobPayload(
			draft({
				mode: 'raw',
				rawKind: 'lint',
				profile: 'rust',
				optionsJson: '{"coverage":true}',
			}),
			CAPS,
		);
		expect(lint).toEqual({
			kind: 'lint',
			input: {
				profile: 'rust',
				source: { kind: 'upload', id: 'src-0001' },
				options: { coverage: true },
			},
			timeout_seconds: 900,
		});

		const rawAnalyze = buildJobPayload(
			draft({ mode: 'raw', rawKind: 'analyze', rawFamilies: ['duplication', 'structure'] }),
			CAPS,
		);
		expect(rawAnalyze).toEqual({
			kind: 'analyze',
			input: {
				source: { kind: 'upload', id: 'src-0001' },
				analyze: { families: ['duplication', 'structure'] },
			},
			timeout_seconds: 900,
		});

		const git = buildJobPayload(
			draft({
				mode: 'raw',
				rawKind: 'lint',
				sourceMode: 'git',
				gitOwnerRepo: 'nonagenticai/coding',
				gitRef: 'main',
				uploaded: null,
			}),
			CAPS,
		);
		expect(git.input).toEqual({
			profile: 'rust',
			source: { kind: 'git', url: 'https://github.com/nonagenticai/coding', ref: 'main', depth: 1 },
		});

		const inline = buildJobPayload(
			draft({
				mode: 'raw',
				rawKind: 'lint',
				sourceMode: 'inline',
				uploaded: null,
				inlineFiles: [
					{ path: 'src/a.ts', text: 'const a = 1;\n' },
					{ path: '', text: '' },
				],
			}),
			CAPS,
		);
		expect(inline.input).toEqual({
			profile: 'rust',
			source: { kind: 'inline', files: [{ path: 'src/a.ts', text: 'const a = 1;\n' }] },
		});

		const workspace = buildJobPayload(
			draft({
				mode: 'raw',
				rawKind: 'lint',
				sourceMode: 'workspace',
				uploaded: null,
				workspaceId: 'ws-123',
			}),
			CAPS,
		);
		expect(workspace.input).toEqual({ profile: 'rust', source: { kind: 'workspace', id: 'ws-123' } });

		const folder = buildJobPayload(draft({ sourceMode: 'folder' }), CAPS);
		expect(folder.input).toEqual({
			source: { kind: 'upload', id: 'src-0001' },
			analyze: { families: ['duplication'] },
		});
	});

	it('sends the chosen profile for constrained kinds, defaulting to rust or the first offered profile', () => {
		const caps: Capabilities = {
			...CAPS,
			profiles: [
				{ name: 'rust', markers: ['Cargo.toml'] },
				{ name: 'python', markers: ['pyproject.toml'] },
			],
			presets: CAPS.presets!.map((preset) =>
				preset.kind === 'test' ? { ...preset, profiles: ['rust', 'python'] } : preset,
			),
		};
		const python = buildJobPayload(draft({ presetId: 'run_tests', profile: 'python' }), caps);
		expect(python).toEqual({
			kind: 'test',
			input: { profile: 'python', source: { kind: 'upload', id: 'src-0001' } },
			timeout_seconds: 900,
		});
		// No explicit choice: the payload still carries the chosen default instead of an implicit one.
		const defaulted = buildJobPayload(draft({ presetId: 'run_tests' }), caps);
		expect(defaulted.input).toEqual({
			profile: 'rust',
			source: { kind: 'upload', id: 'src-0001' },
		});
		// Analyze and scan still ignore the profile entirely.
		const analyze = buildJobPayload(draft({ presetId: 'full_static_analysis', profile: 'python' }), caps);
		expect(analyze.input).not.toHaveProperty('profile');
		const scan = buildJobPayload(draft({ presetId: 'security_dependency_scan', profile: 'python' }), caps);
		expect(scan.input).not.toHaveProperty('profile');
	});

	it('labels profile choices with capability detection markers and picks rust or the first offered', () => {
		const caps: Capabilities = {
			...CAPS,
			profiles: [
				{ name: 'python', markers: ['pyproject.toml'] },
				{ name: 'rust', markers: ['Cargo.toml'] },
			],
		};
		expect(profileOptions(caps)).toEqual([
			{ name: 'python', label: 'python — pyproject.toml', markers: ['pyproject.toml'] },
			{ name: 'rust', label: 'rust — Cargo.toml', markers: ['Cargo.toml'] },
		]);
		// Markers omitted by an older service fall back to the runner's documented markers.
		expect(profileOptions({ profiles: [{ name: 'js' }] })).toEqual([
			{ name: 'js', label: 'js — package.json / tsconfig.json', markers: ['package.json', 'tsconfig.json'] },
		]);
		expect(defaultProfile(caps)).toBe('rust');
		expect(defaultProfile(caps, ['python'])).toBe('python');
		expect(defaultProfile({ profiles: [{ name: 'python', markers: ['pyproject.toml'] }] })).toBe('python');
		expect(defaultProfile({})).toBe('');
	});

	it('fingerprints the payload without the idempotency key so it rotates only on change', () => {
		const a = payloadFingerprint(draft(), CAPS);
		const b = payloadFingerprint(draft(), CAPS);
		expect(a).toBe(b);
		expect(a).not.toContain('idempotency_key');
		expect(payloadFingerprint(draft({ timeoutSeconds: 901 }), CAPS)).not.toBe(a);
		expect(payloadFingerprint(draft({ presetId: 'security_dependency_scan' }), CAPS)).not.toBe(a);
	});
});

describe('composer validation', () => {
	it('accepts a complete duplicate-code draft and lists explicit reasons when incomplete', () => {
		expect(validateComposer(draft(), CAPS)).toEqual({ valid: true, reasons: [] });

		const noSource = validateComposer(draft({ uploaded: null }), CAPS);
		expect(noSource.valid).toBe(false);
		expect(noSource.reasons).toContain('Upload a source archive (.tar.gz) before submitting.');

		const folder = validateComposer(draft({ sourceMode: 'folder', uploaded: null }), CAPS);
		expect(folder.reasons).toContain('Pack and upload the selected folder before submitting.');

		const uploading = validateComposer(draft(), CAPS, { uploading: true });
		expect(uploading.reasons).toContain('Wait for the source upload to finish before submitting.');
	});

	it('validates timeout boundaries, raw kind, options JSON and inline limits', () => {
		for (const bad of [0, 86_401, 1.5, Number.NaN, undefined, null]) {
			const result = validateComposer(draft({ timeoutSeconds: bad }), CAPS);
			expect(result.valid, String(bad)).toBe(false);
			expect(result.reasons.join(' ')).toMatch(/Timeout must be a whole number/);
		}
		expect(validateComposer(draft({ timeoutSeconds: 1 }), CAPS).valid).toBe(true);
		expect(validateComposer(draft({ timeoutSeconds: 86_400 }), CAPS).valid).toBe(true);

		const raw = validateComposer(draft({ mode: 'raw', rawKind: '' }), CAPS);
		expect(raw.reasons).toContain('Choose a job kind.');
		const unsupported = validateComposer(draft({ mode: 'raw', rawKind: 'mutate' }), CAPS);
		expect(unsupported.reasons).toContain('Job kind "mutate" is not supported by this service.');

		const badOptions = validateComposer(draft({ mode: 'raw', rawKind: 'lint', optionsJson: '{bad' }), CAPS);
		expect(badOptions.reasons).toContain('Advanced options must be a valid JSON object.');
		const arrayOptions = validateComposer(
			draft({ mode: 'raw', rawKind: 'lint', optionsJson: '[1,2]' }),
			CAPS,
		);
		expect(arrayOptions.reasons).toContain('Advanced options must be a valid JSON object.');

		const inlineMissing = validateComposer(
			draft({ sourceMode: 'inline', uploaded: null, inlineFiles: [{ path: '', text: 'x' }] }),
			CAPS,
		);
		expect(inlineMissing.reasons).toContain('Inline file 1 needs a file path.');

		const smallCaps: Capabilities = {
			...CAPS,
			sources: { ...CAPS.sources, inline: { max_bytes: 5 } },
		};
		const tooBig = validateComposer(
			draft({ sourceMode: 'inline', uploaded: null, inlineFiles: [{ path: 'a.ts', text: '123456' }] }),
			smallCaps,
		);
		expect(tooBig.reasons.join(' ')).toMatch(/over the 5 bytes inline limit/);

		const gitBad = validateComposer(
			draft({ sourceMode: 'git', uploaded: null, gitOwnerRepo: 'bad', gitRef: '' }),
			CAPS,
		);
		expect(gitBad.reasons.length).toBeGreaterThanOrEqual(2);

		const duplicateInline = validateComposer(
			draft({
				sourceMode: 'inline',
				uploaded: null,
				inlineFiles: [
					{ path: 'a.ts', text: '1' },
					{ path: 'a.ts', text: '2' },
				],
			}),
			CAPS,
		);
		expect(duplicateInline.reasons).toContain('Inline files repeat path "a.ts".');
	});

	it('blocks submission when capabilities are missing or a preset is unavailable', () => {
		const noCaps = validateComposer(draft(), null);
		expect(noCaps.valid).toBe(false);
		expect(noCaps.reasons[0]).toMatch(/Capabilities are unavailable/);

		const caps: Capabilities = {
			...CAPS,
			analyze_families: [{ name: 'structure', description: 'x', supported_ecosystems: ['rust'] }],
		};
		const unavailable = validateComposer(draft(), caps);
		expect(unavailable.valid).toBe(false);
		expect(unavailable.reasons.join(' ')).toMatch(/Find duplicate code is not available/);

		const gitOff = {
			...CAPS,
			sources: { ...CAPS.sources, git: { enabled: false, host: 'github.com', allowlist_only: true } },
		};
		const noGit = validateComposer(
			draft({ sourceMode: 'git', uploaded: null, gitOwnerRepo: 'a/b', gitRef: 'main' }),
			gitOff,
		);
		expect(noGit.reasons.join(' ')).toMatch(/does not accept a git repository source/);
	});

	it('generates unique idempotency keys', () => {
		const a = newIdempotencyKey();
		const b = newIdempotencyKey();
		expect(a).not.toBe(b);
		expect(a.length).toBeGreaterThanOrEqual(16);
	});
});

describe('error mapping', () => {
	it('maps submit errors 400/402/403/409/413/422 to actionable callouts preserving the draft', () => {
		const codes: Record<number, string> = {
			400: 'invalid_job_input',
			402: 'license_required',
			403: 'realm_owner_mismatch',
			409: 'idempotency_conflict',
			413: 'payload_too_large',
			422: 'invalid_job_input',
		};
		const errors = [400, 402, 403, 409, 413, 422].map((status) =>
			describeSubmitError({ status, code: codes[status], message: 'api message' }),
		);
		for (const mapped of errors) {
			expect(mapped.nextStep).toMatch(/draft is preserved/i);
			expect(mapped.message.length).toBeGreaterThan(0);
		}
		expect(errors[0]).toMatchObject({ status: 400, title: 'Job request rejected', message: 'api message' });
		expect(errors[1]).toMatchObject({
			status: 402,
			title: 'Licence required',
			message: 'Your Keycloak account has no active coding licence (tenant/app not entitled).',
		});
		expect(errors[2]).toMatchObject({
			status: 403,
			title: 'Not authorized',
			message: 'Your account is not authorized for the coding app.',
		});
		expect(errors[3]!.title).toBe('Job conflict');
		expect(errors[4]).toMatchObject({ status: 413, title: 'Source too large' });
		expect(errors[4]!.nextStep).toContain('256 MiB');
		expect(errors[5]!.title).toBe('Invalid job request');

		const mapped403 = describeSubmitError({ status: 403, code: 'app_route_mismatch', message: 'raw' });
		expect(mapped403.message).toBe('Your account is not authorized for the coding app.');
		const retry = describeSubmitError({ status: 503, code: 'licenses_unavailable', message: 'down' });
		expect(retry.retryable).toBe(true);
		expect(retry.message).toBe('Licence service temporarily unavailable.');
		expect(retry.nextStep).toMatch(/idempotency key is reused/);
	});

	it('maps upload errors with actionable next steps', () => {
		const tooLarge = describeUploadError({ status: 413, message: 'too big' });
		expect(tooLarge.title).toBe('Archive too large');
		expect(tooLarge.nextStep).toContain('256 MiB');
		const badType = describeUploadError({ status: 415, message: 'expected gzip' });
		expect(badType.title).toBe('Archive rejected');
		expect(badType.nextStep).toMatch(/tar\.gz/);
		const denied = describeUploadError({ status: 402, code: 'license_required', message: 'x' });
		expect(denied.message).toMatch(/no active coding licence/);
		const down = describeUploadError({ status: 500, message: 'boom' });
		expect(down.retryable).toBe(true);
		expect(down.nextStep).toMatch(/Retry the upload/);
	});
});

describe('result views', () => {
	it('dispatches results by shape', () => {
		expect(resultKind({ analysis: [{ ecosystem: 'rust', families: [] }] })).toBe('analysis');
		expect(resultKind({ checks: [{ name: 'scan:secret', status: 'passed' }] })).toBe('checks');
		expect(resultKind({ passed: 4, failed: 0 })).toBe('generic');
		expect(resultKind(null)).toBe('generic');
		expect(resultAnalysis(null)).toEqual([]);
		expect(resultChecks(undefined)).toEqual([]);
		expect(
			auxiliaryChecks({
				analysis: [{ ecosystem: 'rust', families: [] }],
				checks: [
					{ name: 'analysis:duplication', status: 'passed' },
					{ name: 'scan:secret', status: 'passed', findings: { count: 0, items: [] } },
				],
			}).map((c) => c.name),
		).toEqual(['scan:secret']);
	});

	it('normalises duplication reports defensively and formats clusters', () => {
		const report = normalizeDuplicationReport({
			files: 12,
			loc: 1840,
			clusters: 3,
			duplicated_lines: 96,
			truncated: false,
			items: [
				{
					kind: 'exact',
					language: 'Rust',
					tokens: 48,
					lines: 22,
					similarity: 10_000,
					locations: [
						{ path: 'src/a.rs', start_line: 12, end_line: 33, symbol: 'charge' },
						{ path: 'src/b.rs', start_line: 4, end_line: 25 },
					],
				},
			],
		});
		expect(report).toMatchObject({ files: 12, loc: 1840, clusters: 3, duplicated_lines: 96 });
		expect(locationLabel(report.items[0]!.locations[0]!)).toBe('src/a.rs:12–33');
		expect(report.items[0]!.locations[0]!.symbol).toBe('charge');
		expect(locationLabel(report.items[0]!.locations[1]!)).toBe('src/b.rs:4–25');

		const empty = normalizeDuplicationReport({ items: [{ kind: 'near' }] });
		expect(empty).toMatchObject({ files: 0, loc: 0, clusters: 1, duplicated_lines: 0, truncated: false });
		expect(empty.items[0]).toMatchObject({ kind: 'near', language: '—', tokens: 0, locations: [] });
		expect(normalizeDuplicationReport(null).items).toEqual([]);
	});

	it('formats similarity basis points, languages and event summaries', () => {
		expect(formatSimilarity(10_000)).toBe('100%');
		expect(formatSimilarity(5_000)).toBe('50%');
		expect(formatSimilarity(7_500)).toBe('75%');
		expect(formatSimilarity(3_333)).toBe('33.3%');
		expect(formatSimilarity(undefined)).toBe('—');
		expect(formatSimilarity(12_000)).toBe('100%');
		expect(clusterKindVariant('exact')).toBe('ok');
		expect(clusterKindVariant('normalized')).toBe('accent');
		expect(clusterKindVariant('near')).toBe('warn');
		expect(supportedLanguages(CAPS, 'duplication')).toContain('Rust');
		expect(supportedLanguages(CAPS, 'duplication')).toContain('C#');
		expect(supportedLanguages(CAPS, 'missing')).toEqual([]);
		expect(familyStatusLabel('ran')).toBe('ran');
		expect(familyStatusLabel('unsupported')).toBe('unsupported');
		expect(familyStatusLabel(undefined)).toBe('unknown');
		expect(eventSummary({ kind: 'queued', payload: { input: { kind: 'analyze' } } })).toBe(
			'job kind analyze',
		);
		expect(
			eventSummary({
				kind: 'queued',
				payload: { kind: 'analyze', input: { source: { kind: 'upload', id: 'src-1' } } },
			}),
		).toBe('job kind analyze');
		expect(eventSummary({ kind: 'heartbeat', payload: { polled: true } })).toBe('heartbeat');
		expect(eventSummary({ kind: 'cancelled', payload: { requested: true } })).toBe('cancel requested');
		expect(eventSummary({ kind: 'finished', payload: { status: 'succeeded' } })).toBe('status succeeded');
		expect(eventSummary({ kind: 'queued' })).toBe('');
	});

	it('normalises contract /5 duplication reports: by-kind, gate metrics, coverage, sampling, truncation and flags', () => {
		const report = normalizeDuplicationReport({
			engine: { name: 'coding-duplication', version: '5.0.0', contract: 'coding.duplication/5' },
			files: 10,
			loc: 1000,
			clusters: 4,
			items_returned: 2,
			items_omitted: 2,
			duplicated_lines: 200,
			ratio_bp: 2000,
			removable_lines: 120,
			removable_ratio_bp: 1200,
			exact_normalized_duplicated_lines: 80,
			exact_normalized_ratio_bp: 800,
			by_kind: [
				{
					kind: 'exact',
					clusters: 1,
					locations: 2,
					files: 2,
					duplicated_lines: 50,
					removable_lines: 25,
					ratio_bp: 500,
				},
				{
					kind: 'normalized',
					clusters: 1,
					locations: 2,
					files: 2,
					duplicated_lines: 30,
					removable_lines: 15,
					ratio_bp: 300,
				},
				{
					kind: 'near',
					clusters: 2,
					locations: 4,
					files: 3,
					duplicated_lines: 120,
					removable_lines: 80,
					ratio_bp: 1200,
				},
			],
			by_kind_detail: [
				{
					kind: 'exact',
					granularity: 'symbol',
					role: 'production',
					clusters: 1,
					locations: 2,
					files: 2,
					duplicated_lines: 50,
					removable_lines: 25,
					ratio_bp: 500,
				},
			],
			gate: {
				metric: 'duplicated-lines-union/v1',
				basis: 'union over requested kinds',
				kinds: ['exact', 'normalized', 'near'],
				threshold_bp: 1000,
				threshold_origin: 'repo_config',
				value_bp: 2000,
				passed: false,
				exact_normalized_value_bp: 800,
				exact_normalized_passed: true,
				comparable_to_jscpd: false,
				enforced: false,
				verdict: 'indeterminate',
				indeterminate_reason: 'clustering_truncated',
				metrics: [
					{
						id: 'exact-normalized-duplicated-lines/v1',
						kinds: ['exact', 'normalized'],
						value_bp: 800,
						passed: true,
						verdict: 'pass',
						advisory: false,
					},
					{
						id: 'near-duplicated-lines/v1',
						kinds: ['near'],
						value_bp: 1200,
						passed: false,
						verdict: 'fail',
						advisory: true,
					},
				],
			},
			coverage: {
				files_walked: 20,
				files_eligible: 15,
				files_outside_scope: 5,
				files_analyzed: 12,
				files_skipped: {
					excluded_scope: 1,
					excluded_config: 1,
					excluded_default: 0,
					unsupported_language: 1,
					too_large: 0,
					unreadable: 0,
					cap: 0,
				},
				unsupported_extensions: [{ extension: '.html', files: 166 }],
				complete: false,
			},
			sampling: { exhaustive: false, seeds_total: 100, seeds_attempted: 70, seeds_unattempted: 30 },
			truncation_reasons: ['near_candidate_cap', 'shingle_cap'],
			truncation_details: [
				{ reason: 'near_candidate_cap', cap: 5000, retained: 4096, omitted: 904, seeds: 904 },
				{ reason: 'shingle_cap', cap: 10000, retained: 6000, shingles_dropped: 4000 },
			],
			truncated: true,
			complete: false,
			options: { near_metric: 'ordered-shingle/v2', min_similarity_bp_lowered: true },
			items: [
				{
					cluster_id: 'c1',
					kind: 'exact',
					language: 'Rust',
					tokens: 48,
					lines: 22,
					similarity: 10_000,
					similarity_metric: 'content_identity',
					granularity: 'symbol',
					locations_total: 3,
					locations_omitted: 1,
					min_pairwise_similarity_bp: 9500,
					same_file: false,
					overlap_lines: 0,
					actionable: true,
					locations: [
						{ path: 'src/a.rs', start_line: 1, end_line: 22, role: 'production' },
						{ path: 'src/b.rs', start_line: 2, end_line: 23, role: 'production' },
					],
				},
				{
					kind: 'near',
					language: 'Rust',
					same_file: true,
					overlap_lines: 12,
					actionable: false,
					min_pairwise_similarity_bp: 7000,
					locations: [{ path: 'src/c.rs', start_line: 5, end_line: 20, role: 'test' }],
				},
			],
		});
		expect(report.legacy).toBe(false);
		expect(report.engine).toEqual({
			name: 'coding-duplication',
			version: '5.0.0',
			contract: 'coding.duplication/5',
		});
		expect(report.by_kind.map((row) => row.kind)).toEqual(['exact', 'normalized', 'near']);
		expect(report.by_kind[0]).toMatchObject({
			reported: true,
			clusters: 1,
			locations: 2,
			files: 2,
			duplicated_lines: 50,
			removable_lines: 25,
			ratio_bp: 500,
		});
		expect(report.by_kind_detail[0]).toMatchObject({
			kind: 'exact',
			granularity: 'symbol',
			role: 'production',
			removable_lines: 25,
		});
		expect(report.gate).toMatchObject({
			legacy: false,
			verdict: 'indeterminate',
			indeterminate_reason: 'clustering_truncated',
			threshold_origin: 'repo_config',
			comparable_to_jscpd: false,
			enforced: false,
		});
		expect(report.gate?.metrics).toHaveLength(2);
		expect(report.gate?.metrics[0]).toMatchObject({
			id: 'exact-normalized-duplicated-lines/v1',
			advisory: false,
			verdict: 'pass',
			value_bp: 800,
		});
		expect(report.gate?.metrics[1]).toMatchObject({
			id: 'near-duplicated-lines/v1',
			advisory: true,
			verdict: 'fail',
		});
		expect(report.coverage).toMatchObject({
			legacy: false,
			reported: true,
			files_walked: 20,
			files_eligible: 15,
			files_outside_scope: 5,
			files_analyzed: 12,
			complete: false,
		});
		expect(report.coverage.skipped.map((row) => row.key)).toEqual([
			'excluded_scope',
			'excluded_config',
			'excluded_default',
			'unsupported_language',
			'too_large',
			'unreadable',
			'cap',
		]);
		expect(report.coverage.unsupported_extensions).toEqual([{ extension: '.html', files: 166 }]);
		expect(report.sampling).toMatchObject({
			reported: true,
			legacy: false,
			exhaustive: false,
			seeds_total: 100,
			seeds_attempted: 70,
			seeds_unattempted: 30,
		});
		expect(report.truncation_reasons).toEqual(['near_candidate_cap', 'shingle_cap']);
		expect(report.truncation_details[0]!.fields.map((field) => field.key)).toEqual([
			'cap',
			'retained',
			'omitted',
			'seeds',
		]);
		expect(report.truncation_details[1]!.fields.map((field) => field.key)).toEqual([
			'cap',
			'retained',
			'shingles_dropped',
		]);
		expect(report.options).toEqual({
			near_metric: 'ordered-shingle/v2',
			min_similarity_bp_lowered: true,
		});
		expect(report.same_file_clusters).toBe(1);
		expect(report.overlap_clusters).toBe(1);
		expect(report.actionable_clusters).toBe(1);
		expect(report.cluster_flags_reported).toBe(true);
		expect(report.items[0]!.locations[0]!.role).toBe('production');
		expect(report.items[0]!.min_pairwise_similarity_bp).toBe(9500);
	});

	it('normalises contract /6 reports: mode, discovery stages, budget/cursor, delivery and scoped truncation', () => {
		const report = normalizeDuplicationReport({
			engine: { name: 'coding-duplication', version: '6.0.0', contract: 'coding.duplication/6' },
			mode: 'exhaustive',
			files: 30,
			loc: 3000,
			clusters: 5,
			duplicated_lines: 300,
			ratio_bp: 1000,
			discovery: {
				complete: false,
				budget_exhausted: true,
				cursor: 'pair-cursor-2500',
				enumeration: {
					complete: true,
					units_total: 10_000,
					units_eligible: 9_000,
					units_represented: 8_990,
					units_unrepresentable: 10,
				},
				representation: {
					complete: true,
					units_with_complete_shingles: 8_990,
					shingles_total: 500_000,
				},
				candidates: { complete: true, candidate_pairs: 2_500 },
				verification: { complete: false, pairs_verified: 1_000, pairs_remaining: 1_500 },
				clustering: { complete: false, clusters_derived: 5 },
			},
			delivery: {
				clusters_retained: 5,
				clusters_omitted: 20,
				items_returned: 2,
				items_omitted: 3,
				complete: false,
			},
			sampling: { exhaustive: false, seeds_total: 9_000, seeds_attempted: 8_990, seeds_unattempted: 10 },
			truncation_reasons: ['budget_exhausted', 'delivery_item_cap'],
			truncation_details: [
				{ reason: 'budget_exhausted', scope: 'DISCOVERY', cap: 1_000, retained: 1_000, omitted: 1_500 },
				{ reason: 'delivery_item_cap', scope: 'delivery', cap: 2, retained: 2, omitted: 3 },
			],
			gate: {
				metric: 'duplicated-lines-union/v1',
				kinds: ['exact', 'normalized'],
				threshold_bp: 1000,
				value_bp: 900,
				verdict: 'indeterminate',
				indeterminate_reason: 'discovery_incomplete',
				comparable_to_jscpd: false,
				enforced: false,
			},
			items: [],
		});
		expect(report.legacy).toBe(false);
		expect(report.mode).toBe('exhaustive');
		expect(report.discovery).toEqual({
			complete: false,
			budget_exhausted: true,
			cursor: 'pair-cursor-2500',
			enumeration: {
				complete: true,
				units_total: 10_000,
				units_eligible: 9_000,
				units_represented: 8_990,
				units_unrepresentable: 10,
			},
			representation: {
				complete: true,
				units_with_complete_shingles: 8_990,
				shingles_total: 500_000,
			},
			candidates: { complete: true, candidate_pairs: 2_500 },
			verification: { complete: false, pairs_verified: 1_000, pairs_remaining: 1_500 },
			clustering: { complete: false, clusters_derived: 5 },
		});
		expect(report.delivery).toEqual({
			clusters_retained: 5,
			clusters_omitted: 20,
			items_returned: 2,
			items_omitted: 3,
			complete: false,
		});
		// Nested delivery retention fills the legacy top-level summary fields when absent.
		expect(report).toMatchObject({
			clusters_retained: 5,
			clusters_omitted: 20,
			items_returned: 2,
			items_omitted: 3,
		});
		expect(report.truncation_details[0]).toMatchObject({
			reason: 'budget_exhausted',
			scope: 'discovery',
		});
		expect(report.truncation_details[0]!.fields.map((field) => field.key)).toEqual([
			'cap',
			'retained',
			'omitted',
		]);
		expect(report.truncation_details[1]).toMatchObject({
			reason: 'delivery_item_cap',
			scope: 'delivery',
		});
		expect(report.sampling).toMatchObject({
			exhaustive: false,
			seeds_total: 9_000,
			seeds_attempted: 8_990,
			seeds_unattempted: 10,
		});

		const bounded = normalizeDuplicationReport({
			engine: { name: 'coding-duplication', version: '6.0.0', contract: 'coding.duplication/6' },
			mode: 'bounded',
			discovery: { complete: true, budget_exhausted: false, cursor: null },
			delivery: {
				clusters_retained: 2,
				clusters_omitted: 0,
				items_returned: 2,
				items_omitted: 0,
				complete: true,
			},
		});
		expect(bounded.legacy).toBe(false);
		expect(bounded.mode).toBe('bounded');
		expect(bounded.discovery?.complete).toBe(true);
		expect(bounded.discovery?.cursor).toBeNull();
		expect(bounded.discovery?.enumeration.units_total).toBeNull();
		expect(bounded.delivery?.complete).toBe(true);

		// `/5` payloads keep having no `/6` discovery/delivery objects.
		const v5 = normalizeDuplicationReport({
			engine: { name: 'coding-duplication', version: '5.0.0', contract: 'coding.duplication/5' },
			items: [],
		});
		expect(v5.discovery).toBeNull();
		expect(v5.delivery).toBeNull();
		expect(v5.mode).toBeNull();
	});

	it('degrades gracefully on legacy /4 duplication reports', () => {
		const legacy = normalizeDuplicationReport({
			files: 12,
			loc: 1840,
			clusters: 2,
			duplicated_lines: 96,
			truncated: true,
			gate: {
				metric: 'duplicated-lines-union/v1',
				kinds: ['exact', 'normalized', 'near'],
				threshold_bp: 100,
				threshold_origin: 'request',
				value_bp: 500,
				passed: false,
				exact_normalized_value_bp: 100,
				exact_normalized_passed: true,
				comparable_to_jscpd: false,
				enforced: false,
			},
			coverage: {
				files_walked: 10,
				files_in_scope: 8,
				files_analyzed: 6,
				files_skipped: { outside_scope: 2, excluded_path: 2, too_large: 0 },
				complete: true,
			},
			units: { seeds_total: 100, seeds_unattempted: 30 },
			truncation_details: [{ reason: 'unit_cap', cap: 10, retained: 8, omitted: 2, affected: 4 }],
			items: [
				{
					kind: 'exact',
					language: 'Rust',
					tokens: 48,
					lines: 22,
					similarity: 10_000,
					locations: [
						{ path: 'src/a.rs', start_line: 1, end_line: 22 },
						{ path: 'src/b.rs', start_line: 2, end_line: 23 },
					],
				},
			],
		});
		expect(legacy.legacy).toBe(true);
		expect(legacy.gate).toMatchObject({ legacy: true, verdict: 'fail', passed: false });
		expect(legacy.gate?.metrics.map((metric) => metric.id)).toEqual([
			'duplicated-lines-union/v1',
			'exact-normalized-duplicated-lines/v1',
		]);
		expect(legacy.gate?.metrics[1]).toMatchObject({
			value_bp: 100,
			passed: true,
			verdict: 'pass',
		});
		expect(legacy.coverage).toMatchObject({
			legacy: true,
			reported: true,
			files_eligible: 8,
			files_outside_scope: 2,
			files_analyzed: 6,
		});
		expect(legacy.coverage.skipped).toEqual([
			{ key: 'excluded_path', label: 'excluded (path)', count: 2 },
			{ key: 'too_large', label: 'too large', count: 0 },
		]);
		expect(legacy.sampling).toMatchObject({
			reported: true,
			legacy: true,
			exhaustive: null,
			seeds_total: 100,
			seeds_attempted: 70,
			seeds_unattempted: 30,
		});
		expect(legacy.truncation_details[0]!.fields).toContainEqual({
			key: 'affected',
			label: 'affected (legacy)',
			value: 4,
		});
		expect(legacy.same_file_clusters).toBe(0);
		expect(legacy.cluster_flags_reported).toBe(false);
		expect(legacy.by_kind.every((row) => !row.reported)).toBe(true);
		expect(legacy.by_kind.map((row) => row.kind)).toEqual(['exact', 'normalized', 'near']);

		const bare = normalizeDuplicationReport({ items: [] });
		expect(bare.gate).toBeNull();
		expect(bare.coverage.reported).toBe(false);
		expect(bare.sampling.reported).toBe(false);
	});
});
