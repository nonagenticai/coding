// Shapes of the coding API responses the console reads (lenient: upstream fields are optional).

export type JobStatus =
	'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'unsupported' | 'timed_out';

export interface JobError {
	code: string;
	message: string;
	details?: Record<string, unknown>;
	retryable?: boolean;
}

export interface JobTimings {
	queued_at?: string;
	started_at?: string;
	finished_at?: string;
	duration_ms?: number;
}

export interface Job {
	id: string;
	kind: string;
	status: JobStatus | string;
	cancel_requested?: boolean;
	workspace_id?: string;
	result?: unknown;
	error?: JobError;
	timings?: JobTimings;
}

export interface JobEvent {
	seq: number;
	kind: string;
	at: string;
	payload?: unknown;
}

export interface JobEventsPage {
	events: JobEvent[];
	next: number;
}

export interface JobsListResponse {
	jobs: Job[];
	next?: string;
}

export interface ProfileCapability {
	name: string;
	markers?: string[];
	job_kinds?: string[];
	tools?: string[];
	test_types?: string[];
	coverage?: boolean;
	coverage_formats?: string[];
	test_discovery?: boolean;
	list_tests?: boolean;
}

export interface JobKindCapability {
	name: string;
	execution?: string;
	title?: string;
	description?: string;
	source_kinds?: string[];
	requires_source?: boolean;
}

/** One fixed threshold or cap published for an analyze family (read-only). */
export interface LimitCapability {
	name: string;
	value: number;
	unit: string;
	description?: string;
}

export interface AnalyzeFamilyCapability {
	name: string;
	description?: string;
	result_key?: string;
	supported_ecosystems?: string[];
	thresholds?: LimitCapability[];
	caps?: LimitCapability[];
	/** Optional fixed exclusions published by newer services; the UI falls back to the documented list. */
	exclusions?: string[];
}

export interface ScanCheckCapability {
	name: string;
	description?: string;
}

export interface UploadSourceCapability {
	content_type?: string;
	max_compressed_bytes?: number;
	max_expanded_bytes?: number;
	max_entries?: number;
	max_file_bytes?: number;
}

export interface InlineSourceCapability {
	max_bytes?: number;
}

export interface GitSourceCapability {
	enabled?: boolean;
	host?: string;
	allowlist_only?: boolean;
}

export interface SourcesCapability {
	kinds?: string[];
	upload?: UploadSourceCapability;
	inline?: InlineSourceCapability;
	git?: GitSourceCapability;
}

/** One task-facing preset: the job kind and family filter the console submits. */
export interface PresetCapability {
	id: string;
	title: string;
	description: string;
	kind: string;
	families?: string[];
	profiles?: string[];
}

export interface Capabilities {
	service?: string;
	profiles?: ProfileCapability[];
	job_kinds?: JobKindCapability[];
	unsupported_kinds?: string[];
	runner_capabilities?: Record<string, unknown>;
	schemas?: unknown[];
	analyze_families?: AnalyzeFamilyCapability[];
	scan_checks?: ScanCheckCapability[];
	sources?: SourcesCapability;
	presets?: PresetCapability[];
}

export interface HealthResponse {
	status?: string;
}

export interface SourceUpload {
	id: string;
	sha256: string;
	bytes: number;
	files: number;
}

// ── Job result shapes (lenient: fields are optional so missing data never crashes the view) ──

export interface FindingItem {
	id?: string;
	title?: string;
	severity?: string;
	path?: string;
	line?: number;
	package?: string;
	version?: string;
	latest_version?: string;
	fixed_version?: string;
}

export interface Findings {
	count?: number;
	truncated?: boolean;
	items?: FindingItem[];
}

export interface StructureSummary {
	files?: number;
	symbols?: number;
	loc?: number;
	languages?: Record<string, number>;
	truncated?: boolean;
}

export interface FunctionComplexity {
	path?: string;
	name?: string;
	kind?: string;
	line?: number;
	lines?: number;
	complexity?: number;
}

export interface ComplexityReport {
	functions?: number;
	top?: FunctionComplexity[];
	truncated?: boolean;
}

export interface DependencyItem {
	name?: string;
	version?: string;
	kind?: string;
	path?: string;
}

export interface DependencyInventory {
	ecosystem?: string;
	sources?: string[];
	count?: number;
	truncated?: boolean;
	items?: DependencyItem[];
}

export interface DuplicationLocation {
	path: string;
	start_line?: number;
	end_line?: number;
	symbol?: string;
}

export interface DuplicationCluster {
	kind?: string;
	language?: string;
	tokens?: number;
	lines?: number;
	/** Similarity in basis points (0..10000; 10000 is identical). */
	similarity?: number;
	locations?: DuplicationLocation[];
}

export interface DuplicationReport {
	files?: number;
	loc?: number;
	clusters?: number;
	duplicated_lines?: number;
	truncated?: boolean;
	items?: DuplicationCluster[];
}

export interface FamilyReport {
	family: string;
	/** `ran`, `failed` or `unsupported`. */
	status?: string;
	reason?: string;
	findings?: Findings;
	structure?: StructureSummary;
	complexity?: ComplexityReport;
	duplication?: DuplicationReport | null;
	dependencies?: DependencyInventory;
	duration_ms?: number;
}

export interface AnalysisReport {
	source?: string;
	ecosystem?: string;
	families?: FamilyReport[];
}

export interface CheckResult {
	source?: string;
	name?: string;
	status?: string;
	exit_code?: number;
	duration_ms?: number;
	output_tail?: string;
	findings?: Findings;
	reason?: string;
}

export interface RunnerResult {
	status?: string;
	summary?: string;
	checks?: CheckResult[];
	analysis?: AnalysisReport[];
	error?: string;
	log?: { truncated?: boolean };
}
