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

export interface DuplicationEngine {
	name?: string;
	version?: string;
	contract?: string;
}

export interface DuplicationLocation {
	path: string;
	start_line?: number;
	end_line?: number;
	symbol?: string;
	/** Path role (`production`, `test` or `generated`); contract `/5`. */
	role?: string;
}

export interface DuplicationCluster {
	cluster_id?: string;
	kind?: string;
	language?: string;
	tokens?: number;
	lines?: number;
	/** Similarity in basis points (0..10000; 10000 is identical). */
	similarity?: number;
	/** Metric behind `similarity` (`content_identity`, `token_sequence_identity`, …). */
	similarity_metric?: string;
	granularity?: string;
	locations_total?: number;
	locations_omitted?: number;
	/** Minimum pairwise similarity inside the cluster in basis points; contract `/5` near. */
	min_pairwise_similarity_bp?: number;
	/** True when every location of the cluster is in one file; contract `/5`. */
	same_file?: boolean;
	/** Lines shared between same-file cluster members; contract `/5`. */
	overlap_lines?: number;
	/** Whether the cluster is actionable (cross-file production etc.); contract `/5`. */
	actionable?: boolean;
	locations?: DuplicationLocation[];
}

export interface DuplicationKindSummary {
	kind: string;
	clusters?: number;
	locations?: number;
	files?: number;
	duplicated_lines?: number;
	removable_lines?: number;
	ratio_bp?: number;
}

export interface DuplicationKindDetail {
	kind: string;
	granularity?: string;
	role?: string;
	clusters?: number;
	locations?: number;
	files?: number;
	duplicated_lines?: number;
	removable_lines?: number;
	ratio_bp?: number;
}

export interface DuplicationGateMetric {
	id?: string;
	kinds?: string[];
	value_bp?: number;
	passed?: boolean;
	verdict?: string;
	advisory?: boolean;
}

export interface DuplicationGate {
	metric?: string;
	basis?: string;
	kinds?: string[];
	threshold_bp?: number;
	threshold_origin?: string;
	value_bp?: number;
	/** Legacy `/4` all-kinds union pass flag; `/5` carries `verdict` + `metrics[]`. */
	passed?: boolean;
	exact_normalized_value_bp?: number;
	exact_normalized_passed?: boolean;
	comparable_to_jscpd?: boolean;
	enforced?: boolean;
	verdict?: string;
	indeterminate_reason?: string | null;
	metrics?: DuplicationGateMetric[];
}

export interface DuplicationSkippedCounts {
	// contract `/5`
	excluded_scope?: number;
	excluded_config?: number;
	excluded_default?: number;
	// legacy `/4` (`outside_scope` was inside files_skipped)
	excluded_path?: number;
	outside_scope?: number;
	unsupported_language?: number;
	too_large?: number;
	unreadable?: number;
	cap?: number;
}

export interface DuplicationUnsupportedExtension {
	extension?: string;
	files?: number;
}

export interface DuplicationCoverage {
	files_walked?: number;
	/** Contract `/5`: `files_walked = files_eligible + files_outside_scope`. */
	files_eligible?: number;
	files_outside_scope?: number;
	/** Legacy `/4` name for files eligible (in scope). */
	files_in_scope?: number;
	files_analyzed?: number;
	files_skipped?: DuplicationSkippedCounts;
	unsupported_extensions?: DuplicationUnsupportedExtension[];
	complete?: boolean;
}

export interface DuplicationSampling {
	exhaustive?: boolean;
	seeds_total?: number;
	seeds_attempted?: number;
	seeds_unattempted?: number;
}

export interface DuplicationUnitStats {
	cap?: number;
	collected?: number;
	block_cap?: number;
	block_collected?: number;
	files_parsed?: number;
	files_unit_skipped?: number;
	loc_parsed?: number;
	loc_unit_skipped?: number;
	seeds_total?: number;
	seeds_unattempted?: number;
}

export interface DuplicationTruncationDetail {
	reason?: string;
	/** Contract `/6`: `discovery` truncation affects completeness; `delivery` is retention only. */
	scope?: 'discovery' | 'delivery' | string;
	cap?: number;
	retained?: number;
	omitted?: number;
	files?: number;
	seeds?: number;
	shingles_dropped?: number;
	/** Legacy `/4` overloaded count; `/5` uses distinct fields. */
	affected?: number;
	[key: string]: unknown;
}

/** Contract `/6` discovery-stage counters. */
export interface DuplicationDiscoveryEnumeration {
	complete?: boolean;
	units_total?: number;
	units_eligible?: number;
	units_represented?: number;
	units_unrepresentable?: number;
}

export interface DuplicationDiscoveryRepresentation {
	complete?: boolean;
	units_with_complete_shingles?: number;
	shingles_total?: number;
}

export interface DuplicationDiscoveryCandidates {
	complete?: boolean;
	candidate_pairs?: number;
}

export interface DuplicationDiscoveryVerification {
	complete?: boolean;
	pairs_verified?: number;
	pairs_remaining?: number;
}

export interface DuplicationDiscoveryClustering {
	complete?: boolean;
	clusters_derived?: number;
}

/** Contract `/6`: census guarantee for exhaustive discovery, independent of delivery retention. */
export interface DuplicationDiscovery {
	complete?: boolean;
	budget_exhausted?: boolean;
	cursor?: string | null;
	enumeration?: DuplicationDiscoveryEnumeration;
	representation?: DuplicationDiscoveryRepresentation;
	candidates?: DuplicationDiscoveryCandidates;
	verification?: DuplicationDiscoveryVerification;
	clustering?: DuplicationDiscoveryClustering;
}

/** Contract `/6`: output retention after a complete (or partial) discovery. */
export interface DuplicationDelivery {
	clusters_retained?: number;
	clusters_omitted?: number;
	items_returned?: number;
	items_omitted?: number;
	complete?: boolean;
}

export interface DuplicationOptionsReport {
	near_metric?: string;
	min_similarity_bp_lowered?: boolean;
	min_similarity_bp?: number;
	[k: string]: unknown;
}

export interface DuplicationArtifactManifest {
	format?: string;
	encoding?: string;
	sha256?: string;
	compressed_bytes?: number;
	uncompressed_bytes?: number;
	clusters?: number;
	locations?: number;
	complete?: boolean;
}

export interface DuplicationReport {
	engine?: DuplicationEngine;
	/** Contract `/6`: `bounded` (default, `/5` behavior) or `exhaustive`. */
	mode?: 'bounded' | 'exhaustive' | string;
	/** Contract `/6`: discovery completeness and per-stage counters. */
	discovery?: DuplicationDiscovery;
	/** Contract `/6`: output/list retention; separate from discovery completeness. */
	delivery?: DuplicationDelivery;
	files?: number;
	loc?: number;
	clusters?: number;
	clusters_retained?: number;
	clusters_omitted?: number;
	items_returned?: number;
	items_omitted?: number;
	duplicated_lines?: number;
	ratio_bp?: number;
	removable_lines?: number;
	removable_ratio_bp?: number;
	exact_normalized_duplicated_lines?: number;
	exact_normalized_ratio_bp?: number;
	files_with_duplicates?: number;
	units?: DuplicationUnitStats;
	by_kind?: DuplicationKindSummary[];
	by_kind_detail?: DuplicationKindDetail[];
	truncation_details?: DuplicationTruncationDetail[];
	truncated?: boolean;
	complete?: boolean;
	truncation_reasons?: string[];
	coverage?: DuplicationCoverage;
	sampling?: DuplicationSampling;
	options?: DuplicationOptionsReport;
	gate?: DuplicationGate | null;
	artifact?: DuplicationArtifactManifest | null;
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
