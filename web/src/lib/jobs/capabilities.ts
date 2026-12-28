// Normalises the lenient `/api/capabilities` document into composer choices and limits.
// Every field is optional on the wire: missing fields fall back to the documented defaults,
// and presets/kinds are only offered when the capabilities document says they exist.

import type {
	AnalyzeFamilyCapability,
	Capabilities,
	JobKindCapability,
	PresetCapability,
	ProfileCapability,
	ScanCheckCapability,
} from '$lib/api/types';

export type SourceMode = 'upload' | 'folder' | 'git' | 'inline' | 'workspace';

export interface NormalizedUploadLimits {
	contentType: string;
	maxCompressedBytes: number;
	maxExpandedBytes: number;
	maxEntries: number;
	maxFileBytes: number;
}

export interface NormalizedSources {
	kinds: string[];
	upload: NormalizedUploadLimits;
	inline: { maxBytes: number };
	git: { enabled: boolean; host: string; allowlistOnly: boolean };
}

/** Documented shared limits (mirrored in the service's `limits.rs`). */
export const DEFAULT_LIMITS = {
	contentType: 'application/gzip',
	maxCompressedBytes: 256 * 1024 * 1024,
	maxExpandedBytes: 1024 * 1024 * 1024,
	maxEntries: 100_000,
	maxFileBytes: 32 * 1024 * 1024,
	inlineMaxBytes: 48 * 1024,
} as const;

/** Default folder-packing exclusions (visible and editable in the composer). */
export const DEFAULT_FOLDER_EXCLUSIONS = [
	'.git',
	'node_modules',
	'target',
	'dist',
	'build',
	'.venv',
	'vendor',
	'caches',
] as const;

/** Fixed duplication exclusions documented by the service when capabilities omit them. */
export const DEFAULT_DUPLICATION_EXCLUSIONS = [
	'generated, __generated__ directories',
	'snapshots, __snapshots__ directories',
	'locale, locales, i18n, l10n directories',
	'*.min.* bundles',
	'*.generated.* files',
	'*.pb.go',
	'*_pb2.py',
	'*.d.ts',
	'*.g.dart',
] as const;

export const CANONICAL_PRESETS: PresetCapability[] = [
	{
		id: 'find_duplicate_code',
		title: 'Find duplicate code',
		description:
			'Find exact, normalized and near duplicate code blocks across source files in supported languages.',
		kind: 'analyze',
		families: ['duplication'],
		profiles: ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'],
	},
	{
		id: 'full_static_analysis',
		title: 'Full static analysis',
		description:
			'Run every static-analysis family the detected ecosystem supports: structure, complexity, duplication, dependencies, quality and hunts.',
		kind: 'analyze',
		families: [],
		profiles: ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'],
	},
	{
		id: 'security_dependency_scan',
		title: 'Security & dependency scan',
		description:
			'Scan for committed secrets, vulnerable dependencies and infrastructure-as-code misconfiguration.',
		kind: 'scan',
		families: [],
		profiles: ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'],
	},
	{
		id: 'run_tests',
		title: 'Run tests',
		description: "Run the repository's test suite under the selected toolchain profile.",
		kind: 'test',
		families: [],
		profiles: ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'],
	},
	{
		id: 'lint',
		title: 'Lint',
		description: 'Run lint diagnostics under the selected toolchain profile.',
		kind: 'lint',
		families: [],
		profiles: ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'],
	},
	{
		id: 'build',
		title: 'Build',
		description: 'Build the repository under the selected toolchain profile.',
		kind: 'build',
		families: [],
		profiles: ['rust', 'js', 'go', 'c', 'java', 'csharp'],
	},
	{
		id: 'check',
		title: 'Check',
		description: "Run the profile's combined check plan.",
		kind: 'check',
		families: [],
		profiles: ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'],
	},
];

function positiveNumber(value: unknown, fallback: number): number {
	return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : fallback;
}

export function normalizeSources(caps: Capabilities | null | undefined): NormalizedSources {
	const raw = caps?.sources;
	const gitEnabled = raw?.git?.enabled === true;
	const host = typeof raw?.git?.host === 'string' && raw.git.host.trim() ? raw.git.host.trim() : 'github.com';
	const kindsInput = Array.isArray(raw?.kinds)
		? raw.kinds.filter((k): k is string => typeof k === 'string' && k.length > 0)
		: [];
	const kinds = (kindsInput.length > 0 ? kindsInput : ['inline', 'upload', 'workspace', 'git']).filter(
		(kind) => kind !== 'git' || gitEnabled,
	);
	if (gitEnabled && !kinds.includes('git')) kinds.push('git');
	return {
		kinds,
		upload: {
			contentType:
				typeof raw?.upload?.content_type === 'string' && raw.upload.content_type.trim()
					? raw.upload.content_type.trim()
					: DEFAULT_LIMITS.contentType,
			maxCompressedBytes: positiveNumber(
				raw?.upload?.max_compressed_bytes,
				DEFAULT_LIMITS.maxCompressedBytes,
			),
			maxExpandedBytes: positiveNumber(raw?.upload?.max_expanded_bytes, DEFAULT_LIMITS.maxExpandedBytes),
			maxEntries: positiveNumber(raw?.upload?.max_entries, DEFAULT_LIMITS.maxEntries),
			maxFileBytes: positiveNumber(raw?.upload?.max_file_bytes, DEFAULT_LIMITS.maxFileBytes),
		},
		inline: {
			maxBytes: positiveNumber(raw?.inline?.max_bytes, DEFAULT_LIMITS.inlineMaxBytes),
		},
		git: {
			enabled: gitEnabled,
			host,
			allowlistOnly: raw?.git?.allowlist_only !== false,
		},
	};
}

export interface UiPreset {
	id: string;
	title: string;
	description: string;
	kind: string;
	families: string[];
	profiles: string[];
	available: boolean;
	unavailableReason: string | null;
	requiresSource: boolean;
	sourceModes: SourceMode[];
	/** One plain-language line describing what the task will scan or run. */
	scanSummary: string;
}

export interface KindOption {
	name: string;
	title: string | null;
	description: string | null;
	execution: string | null;
	unsupported: boolean;
	reason: string | null;
}

export function analyzeFamilies(caps: Capabilities | null | undefined): AnalyzeFamilyCapability[] {
	if (!Array.isArray(caps?.analyze_families)) return [];
	return caps.analyze_families.filter(
		(f): f is AnalyzeFamilyCapability => !!f && typeof f.name === 'string' && f.name.length > 0,
	);
}

export function scanChecks(caps: Capabilities | null | undefined): ScanCheckCapability[] {
	if (!Array.isArray(caps?.scan_checks)) return [];
	return caps.scan_checks.filter(
		(c): c is ScanCheckCapability => !!c && typeof c.name === 'string' && c.name.length > 0,
	);
}

export function findAnalyzeFamily(
	caps: Capabilities | null | undefined,
	name: string,
): AnalyzeFamilyCapability | null {
	return analyzeFamilies(caps).find((family) => family.name === name) ?? null;
}

/** Fixed exclusions for duplication (capabilities-provided list when present, else documented). */
export function duplicationExclusions(caps: Capabilities | null | undefined): string[] {
	const family = findAnalyzeFamily(caps, 'duplication');
	if (Array.isArray(family?.exclusions) && family.exclusions.length > 0) {
		return family.exclusions.filter((item): item is string => typeof item === 'string');
	}
	return [...DEFAULT_DUPLICATION_EXCLUSIONS];
}

export function languagesForFamily(caps: Capabilities | null | undefined, name: string): string[] {
	const family = findAnalyzeFamily(caps, name);
	if (!Array.isArray(family?.supported_ecosystems)) return [];
	return family.supported_ecosystems.filter(
		(item): item is string => typeof item === 'string' && item.length > 0,
	);
}

function hasKinds(caps: Capabilities | null | undefined): boolean {
	return Array.isArray(caps?.job_kinds) && caps.job_kinds.length > 0;
}

function kindCapability(caps: Capabilities | null | undefined, kind: string): JobKindCapability | undefined {
	return caps?.job_kinds?.find((entry) => entry.name === kind);
}

export function kindUnsupported(caps: Capabilities | null | undefined, kind: string): boolean {
	return Array.isArray(caps?.unsupported_kinds) && caps.unsupported_kinds.includes(kind);
}

export function kindRequiresSource(kind: string, caps: Capabilities | null | undefined): boolean {
	const cap = kindCapability(caps, kind);
	if (typeof cap?.requires_source === 'boolean') return cap.requires_source;
	return ['analyze', 'scan', 'test', 'lint', 'build', 'check'].includes(kind);
}

/** Source modes valid for a kind, constrained by capabilities sources and kind.source_kinds. */
export function allowedSourceModes(
	kind: string,
	caps: Capabilities | null | undefined,
	sources: NormalizedSources = normalizeSources(caps),
): SourceMode[] {
	const cap = kindCapability(caps, kind);
	const declared =
		Array.isArray(cap?.source_kinds) && cap.source_kinds.length > 0
			? new Set(cap.source_kinds)
			: new Set(sources.kinds);
	const modes: SourceMode[] = [];
	if (!kind || declared.has('upload')) modes.push('upload', 'folder');
	if (declared.has('git') && sources.git.enabled) modes.push('git');
	if (declared.has('inline')) modes.push('inline');
	if (declared.has('workspace')) modes.push('workspace');
	// Without capabilities we still offer the archive/folder flow (always accepted when sources exist).
	if (modes.length === 0 && !hasKinds(caps)) modes.push('upload', 'folder', 'inline');
	return modes;
}

export function defaultSourceMode(
	kind: string,
	caps: Capabilities | null | undefined,
	sources: NormalizedSources = normalizeSources(caps),
): SourceMode {
	return allowedSourceModes(kind, caps, sources)[0] ?? 'upload';
}

export function buildPresets(caps: Capabilities | null | undefined): UiPreset[] {
	if (!caps) return [];
	const sources = normalizeSources(caps);
	const rawPresets =
		Array.isArray(caps.presets) && caps.presets.length > 0 ? caps.presets : CANONICAL_PRESETS;
	const kindsKnown = hasKinds(caps);
	const kindNames = new Set((caps.job_kinds ?? []).map((k) => k.name));
	const familyNames = new Set(analyzeFamilies(caps).map((f) => f.name));
	const haveFamilies = familyNames.size > 0;
	const profileNames = new Set((caps.profiles ?? []).map((p) => p.name));

	return rawPresets
		.filter((preset): preset is PresetCapability => !!preset && typeof preset.id === 'string')
		.map((preset) => {
			const families = Array.isArray(preset.families)
				? preset.families.filter((f): f is string => typeof f === 'string')
				: [];
			const profiles = Array.isArray(preset.profiles)
				? preset.profiles.filter((p): p is string => typeof p === 'string')
				: [];
			let unavailableReason: string | null = null;
			if (kindsKnown) {
				if (kindUnsupported(caps, preset.kind)) {
					unavailableReason = 'This job kind is not supported by this service.';
				} else if (!kindNames.has(preset.kind)) {
					unavailableReason = `Job kind "${preset.kind}" is not offered by this service.`;
				}
			}
			if (!unavailableReason && preset.kind === 'analyze' && families.length > 0 && haveFamilies) {
				const missing = families.filter((family) => !familyNames.has(family));
				if (missing.length > 0) {
					unavailableReason = `Analyze family "${missing.join('", "')}" is not offered by this service.`;
				}
			}
			if (
				!unavailableReason &&
				profiles.length > 0 &&
				profileNames.size > 0 &&
				!profiles.some((profile) => profileNames.has(profile))
			) {
				unavailableReason = 'No supported toolchain profile is available for this task.';
			}
			const available = unavailableReason === null;
			const sourceModes = allowedSourceModes(preset.kind, caps, sources);
			return {
				id: preset.id,
				title: typeof preset.title === 'string' && preset.title ? preset.title : preset.id,
				description: typeof preset.description === 'string' ? preset.description : '',
				kind: preset.kind,
				families,
				profiles,
				available,
				unavailableReason,
				requiresSource: kindRequiresSource(preset.kind, caps),
				sourceModes,
				scanSummary: presetScanSummary(preset.kind, families, caps, sources),
			};
		});
}

export function presetScanSummary(
	kind: string,
	families: string[],
	caps: Capabilities | null | undefined,
	_sources: NormalizedSources = normalizeSources(caps),
): string {
	if (kind === 'analyze') {
		if (families.length === 1 && families[0] === 'duplication') {
			const languages = languagesForFamily(caps, 'duplication');
			const langText =
				languages.length > 0
					? languages.map((l) => languageLabel(l)).join(', ')
					: 'Rust, Python, JavaScript/TypeScript, Go, C/C++, Java and C#';
			return `Scans source files in ${langText} for repeated functions and blocks; fixed thresholds and caps.`;
		}
		if (families.length === 0) {
			return 'Runs every static-analysis family the detected ecosystem supports over the source tree.';
		}
		return `Runs analyze families: ${families.join(', ')} over the source tree.`;
	}
	if (kind === 'scan') {
		const checks = scanChecks(caps).map((c) => c.name);
		const checkText = checks.length > 0 ? checks.join(', ') : 'secrets, dependencies and IaC';
		return `Checks the source tree for ${checkText}.`;
	}
	if (['test', 'lint', 'build', 'check'].includes(kind)) {
		return `Runs ${kind} in a sandboxed pod against the source tree with the selected toolchain profile.`;
	}
	return `Runs a ${kind} job against the chosen source.`;
}

export function kindOptions(caps: Capabilities | null | undefined): KindOption[] {
	if (!Array.isArray(caps?.job_kinds)) return [];
	return caps.job_kinds
		.filter((k): k is JobKindCapability => !!k && typeof k.name === 'string' && k.name.length > 0)
		.map((k) => {
			const unsupported = kindUnsupported(caps, k.name);
			return {
				name: k.name,
				title: typeof k.title === 'string' ? k.title : null,
				description: typeof k.description === 'string' ? k.description : null,
				execution: typeof k.execution === 'string' ? k.execution : null,
				unsupported,
				reason: unsupported ? 'Unsupported by this service.' : null,
			};
		});
}

export function defaultPresetId(caps: Capabilities | null | undefined): string {
	const presets = buildPresets(caps);
	return (
		presets.find((p) => p.id === 'find_duplicate_code' && p.available)?.id ??
		presets.find((p) => p.available)?.id ??
		''
	);
}

/** Markers the runner checks when a service omits `profiles[].markers` from capabilities. */
const FALLBACK_PROFILE_MARKERS: Record<string, readonly string[]> = {
	rust: ['Cargo.toml'],
	python: ['pyproject.toml'],
	js: ['package.json', 'tsconfig.json'],
	go: ['go.mod'],
	c: ['CMakeLists.txt', 'Makefile'],
	java: ['pom.xml', 'build.gradle', 'build.gradle.kts'],
	csharp: ['.sln', '.csproj'],
};

export interface UiProfileOption {
	name: string;
	label: string;
	markers: string[];
}

/** Toolchain profile choices labelled with the repository markers the runner checks. */
export function profileOptions(caps: Capabilities | null | undefined): UiProfileOption[] {
	if (!Array.isArray(caps?.profiles)) return [];
	return caps.profiles
		.filter(
			(entry): entry is ProfileCapability =>
				!!entry && typeof entry.name === 'string' && entry.name.length > 0,
		)
		.map((entry) => {
			const declared = Array.isArray(entry.markers)
				? entry.markers.filter((marker): marker is string => typeof marker === 'string' && marker.length > 0)
				: [];
			const markers = declared.length > 0 ? declared : [...(FALLBACK_PROFILE_MARKERS[entry.name] ?? [])];
			return {
				name: entry.name,
				markers,
				label: markers.length > 0 ? `${entry.name} — ${markers.join(' / ')}` : entry.name,
			};
		});
}

/** Sensible default profile: rust when offered (and allowed), else the first available profile. */
export function defaultProfile(caps: Capabilities | null | undefined, allowed: string[] = []): string {
	const options = profileOptions(caps).filter(
		(option) => allowed.length === 0 || allowed.includes(option.name),
	);
	return options.find((option) => option.name === 'rust')?.name ?? options[0]?.name ?? '';
}

export function languageLabel(ecosystem: string): string {
	const map: Record<string, string> = {
		rust: 'Rust',
		python: 'Python',
		javascript: 'JavaScript',
		typescript: 'TypeScript',
		go: 'Go',
		c: 'C/C++',
		java: 'Java',
		csharp: 'C#',
		ruby: 'Ruby',
		php: 'PHP',
		html: 'HTML',
		shell: 'Shell',
	};
	return map[ecosystem.toLowerCase()] ?? ecosystem;
}

export function scanCheckSummary(caps: Capabilities | null | undefined): string {
	const checks = scanChecks(caps);
	if (checks.length === 0) return 'Secret, dependency and infrastructure-as-code checks.';
	return checks.map((c) => `${c.name}${c.description ? ` — ${c.description}` : ''}`).join('\n');
}
