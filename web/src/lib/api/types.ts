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

// ── Projects, project repositories and combined statistics ──

export interface ProjectRepo {
	workspace_id: string;
	name: string;
	position: number;
	revision: number;
	files: number;
	bytes: number;
	base_kind: string;
	base_repo?: string;
	base_ref?: string;
}

export interface ProjectMeta {
	id: string;
	name: string;
	created_at: string;
	updated_at: string;
	repos?: ProjectRepo[];
}

export interface ProjectListResponse {
	projects: ProjectMeta[];
}

export interface ProjectRepoError {
	repo: string;
	error: string;
}

export interface LanguageStat {
	files: number;
	bytes: number;
}

export interface DegreeRank {
	id: string;
	name: string;
	kind: string;
	repo: string;
	degree: number;
}

export interface GraphStats {
	files: number;
	bytes: number;
	languages: Record<string, LanguageStat>;
	nodes: number;
	edges: number;
	nodes_by_kind: Record<string, number>;
	edges_by_kind: Record<string, number>;
	/** Edges divided by `nodes * (nodes - 1)`; zero when fewer than two nodes exist. */
	density: number;
	top_in_degree?: DegreeRank[];
	top_out_degree?: DegreeRank[];
}

export interface RepoStats extends GraphStats {
	repo: string;
}

export interface ProjectStatsResponse {
	schema?: string;
	repos?: RepoStats[];
	combined?: GraphStats;
	errors?: ProjectRepoError[];
	truncated?: boolean;
}

export interface ProjectRepoStatus {
	repo: string;
	files_parsed: number;
	files_skipped: number;
	truncated: boolean;
	digest: string;
}

export interface GraphNode {
	id: string;
	kind: string;
	name: string;
	qualified?: string;
	path?: string;
	language?: string;
	start_line?: number;
	end_line?: number;
	signature?: string;
	attrs?: Record<string, string>;
}

export interface GraphEdge {
	from: string;
	to: string;
	kind: string;
	confidence?: string;
	path?: string;
	line?: number;
}

export interface GraphDocument {
	schema?: string;
	nodes?: GraphNode[];
	edges?: GraphEdge[];
	files_parsed?: number;
	files_skipped?: number;
	truncated?: boolean;
	unsupported?: unknown[];
	digest?: string;
}

export interface ProjectGraphResponse {
	schema?: string;
	graph?: GraphDocument;
	repos?: ProjectRepoStatus[];
	errors?: ProjectRepoError[];
	truncated?: boolean;
}

export interface ProjectArchitectureResponse {
	schema?: string;
	repos?: { repo: string; architecture: unknown }[];
	errors?: ProjectRepoError[];
}

export interface DeleteProjectResponse {
	deleted: boolean;
}

// ── Workspaces (a project repository is an ordinary workspace) ──

export interface WorkspaceMeta {
	id: string;
	name?: string;
	base_kind: string;
	base_repo?: string;
	base_ref?: string;
	base_commit?: string;
	revision: number;
	files: number;
	bytes: number;
	created_at: string;
	updated_at: string;
	roots?: {
		root: string;
		origin_kind: string;
		origin_repo?: string;
		origin_ref?: string;
		origin_commit?: string;
		read_only: boolean;
	}[];
}

export type WorkspaceFrom =
	{ kind: 'empty' } | { kind: 'upload'; id: string } | { kind: 'git'; repo: string; ref?: string };

export interface CreateWorkspaceRequest {
	name?: string;
	from: WorkspaceFrom;
	read_only?: boolean;
}

export interface ProjectScope {
	include?: string[];
	exclude?: string[];
	languages?: string[];
}
