// Types and defensive accessors for the project Insights page sections. Upstream responses are
// treated leniently: every field is optional and missing arrays/objects render as empty states,
// never as a pass.

import type { ContractJobView } from './contracts';

export interface InsightResult<T> {
	data: T | null;
	error: string | null;
}

export interface RepoRef {
	name: string;
	workspace_id: string;
}

export interface ProjectInsightsData {
	rows: RepoInsights[];
}

/** Honesty metadata for the contract job scan: cap state and workspace-less contract jobs. */
export interface ContractScanInfo {
	truncated: boolean;
	pages: number;
	scanned: number;
	max_pages: number;
	unattached: ContractJobView[];
	unattached_total: number;
}

export interface RepoInsights {
	repo: string;
	workspace_id: string;
	analyses: {
		apiSurface: InsightResult<ApiSurfaceData>;
		entrypoints: InsightResult<EntrypointsData>;
		rules: InsightResult<RulesData>;
		dataModels: InsightResult<DataModelsData>;
		serviceGraph: InsightResult<ServiceGraphData>;
		callGraph: InsightResult<CallGraphData>;
	};
	validation: {
		consistency: InsightResult<ConsistencyData>;
		references: InsightResult<ReferenceData>;
		stats: InsightResult<ValidationStatsData>;
	};
	security: {
		report: InsightResult<SecurityReportData>;
		dependencies: InsightResult<DependencyReportData>;
	};
	contracts: InsightResult<ContractJobView[]>;
	/** Loader-provided scan metadata shared by every row; absent in hand-built fixtures. */
	contractsInfo?: ContractScanInfo;
	testing: {
		discover: InsightResult<DiscoverData>;
		metrics: InsightResult<TestingMetricsData>;
		runs: InsightResult<HistoryListData>;
		flaky: InsightResult<FlakyData>;
		quality: InsightResult<QualityHistoryData>;
	};
	annotations: InsightResult<AnnotationsData>;
}

// ── Shared helpers ─────────────────────────────────────────────────────────────

export function isRecord(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === 'object' && !Array.isArray(value);
}

export function asString(value: unknown, fallback = ''): string {
	return typeof value === 'string' ? value : fallback;
}

export function asNullableString(value: unknown): string | null {
	return typeof value === 'string' && value.length > 0 ? value : null;
}

export function asNumber(value: unknown, fallback = 0): number {
	return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export function asNullableNumber(value: unknown): number | null {
	return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

export function asBool(value: unknown, fallback = false): boolean {
	return typeof value === 'boolean' ? value : fallback;
}

/** A typed array from an already typed optional field. */
export function list<T>(value: readonly T[] | null | undefined): T[] {
	return Array.isArray(value) ? [...value] : [];
}

/** A record array from an untyped value, dropping non-object entries. */
export function records(value: unknown): Record<string, unknown>[] {
	return Array.isArray(value) ? value.filter(isRecord) : [];
}

/** A string array from an untyped value, dropping non-string entries. */
export function textList(value: unknown): string[] {
	return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

export function formatPercent(value: number | null | undefined): string {
	if (value == null || !Number.isFinite(value)) return '—';
	return `${value.toFixed(1)}%`;
}

export function fileLine(file: string | null | undefined, line: number | null | undefined): string {
	const path = file?.trim() ?? '';
	if (!path) return '—';
	return typeof line === 'number' && Number.isFinite(line) && line > 0 ? `${path}:${line}` : path;
}

export type ChipTone = 'ok' | 'warn' | 'err' | 'muted' | 'accent' | 'work' | 'tool' | 'cust' | 'dead';

export function statusTone(status: string | null | undefined): ChipTone {
	const value = (status ?? '').trim().toLowerCase();
	if (
		['pass', 'passed', 'ok', 'success', 'succeeded', 'complete', 'ran', 'available', 'computed'].includes(
			value,
		)
	) {
		return 'ok';
	}
	if (['fail', 'failed', 'error', 'unavailable', 'dead'].includes(value)) return 'err';
	if (
		[
			'not_computed',
			'not computed',
			'degraded',
			'incomplete',
			'truncated',
			'warn',
			'warning',
			'unknown',
			'unsupported',
			'partial',
			'insufficient_data',
			'unverified',
		].includes(value)
	) {
		return 'warn';
	}
	if (['running', 'queued'].includes(value)) return 'accent';
	if (['cancelled', 'skipped', 'muted'].includes(value)) return 'muted';
	return 'muted';
}

export function severityTone(severity: string | null | undefined): ChipTone {
	const value = (severity ?? '').trim().toLowerCase();
	if (['critical', 'high', 'fail'].includes(value)) return 'err';
	if (['medium', 'warn'].includes(value)) return 'warn';
	if (['low'].includes(value)) return 'work';
	if (['info'].includes(value)) return 'muted';
	return 'muted';
}

/** A one-line summary of a result error or empty response, for Unavailable/Callout components. */
export function resultError(result: InsightResult<unknown>, label: string): string {
	return result.error ?? `${label} was not reported for this repository.`;
}

// ── Analyses raw shapes (POST /api/analysis/*, /api/validation/architecture-rules) ──

export interface ApiRouteRow {
	method?: string;
	route?: string;
	framework?: string;
	handler?: string | null;
	handler_id?: string | null;
	file?: string;
	line?: number;
	component?: string | null;
}

export interface ApiSurfaceData {
	schema?: string;
	routes?: ApiRouteRow[];
	routes_total?: number;
	truncated?: boolean;
}

export interface EntrypointRow {
	id?: string;
	kind?: string;
	name?: string;
	method?: string | null;
	route?: string | null;
	handler?: string | null;
	file?: string;
	line?: number;
	component?: string | null;
}

export interface EntrypointsData {
	schema?: string;
	entrypoints?: EntrypointRow[];
	total?: number;
	truncated?: boolean;
}

export interface RuleOffendingEdgeRow {
	from?: string;
	to?: string;
	from_file?: string | null;
	to_file?: string | null;
	path?: string | null;
	line?: number | null;
}

export interface RuleEvaluationRow {
	index?: number;
	name?: string;
	kind?: string;
	status?: string;
	reason?: string | null;
	unit?: string;
	checked_edges?: number;
	offending_total?: number;
	offending_edges?: RuleOffendingEdgeRow[];
	violating_units?: string[];
	cycles?: string[][];
	truncated?: boolean;
}

export interface RulesData {
	schema?: string;
	rules?: RuleEvaluationRow[];
	passed?: number;
	failed?: number;
	not_computed?: number;
	offending_total?: number;
	truncated?: boolean;
	graph_truncated?: boolean;
	config_error?: string | null;
}

export interface DataTableColumnRow {
	name?: string;
	type_hint?: string;
}

export interface DataTableRow {
	id?: string;
	name?: string;
	columns?: DataTableColumnRow[];
	file?: string;
	line?: number;
}

export interface DataModelRow {
	id?: string;
	name?: string;
	qualified?: string | null;
	kind?: string;
	file?: string;
	line?: number;
	signature?: string | null;
	table?: string | null;
	table_match?: string | null;
}

export interface DataModelsData {
	schema?: string;
	tables?: DataTableRow[];
	models?: DataModelRow[];
	tables_total?: number;
	models_total?: number;
	truncated?: boolean;
}

export interface ServiceNodeRow {
	id?: string;
	name?: string;
	kind?: string;
	path?: string;
	languages?: string[];
	files?: number;
	symbols?: number;
	interfaces?: number;
}

export interface ServiceEdgeRow {
	from?: string;
	to?: string;
	kind?: string;
	weight?: number;
}

export interface ServiceGraphData {
	schema?: string;
	nodes?: ServiceNodeRow[];
	edges?: ServiceEdgeRow[];
	nodes_total?: number;
	edges_total?: number;
	truncated?: boolean;
}

export interface CallNodeRow {
	id?: string;
	name?: string;
	qualified?: string | null;
	kind?: string;
	file?: string | null;
	line?: number | null;
}

export interface CallEdgeRow {
	from?: string;
	to?: string;
	confidence?: string;
	file?: string | null;
	line?: number | null;
}

export interface CallGraphData {
	schema?: string;
	nodes?: CallNodeRow[];
	edges?: CallEdgeRow[];
	nodes_total?: number;
	edges_total?: number;
	truncated?: boolean;
}

// ── Validation raw shapes ─────────────────────────────────────────────────────

export interface ConsistencyIssueRow {
	check?: string;
	file?: string | null;
	line?: number | null;
	message?: string;
}

export interface ConsistencyCheckRow {
	id?: string;
	status?: string;
	reason?: string | null;
	issues_total?: number;
	issues?: ConsistencyIssueRow[];
	truncated?: boolean;
}

export interface ConsistencyData {
	schema?: string;
	method?: string;
	checks?: ConsistencyCheckRow[];
	passed?: number;
	failed?: number;
	not_computed?: number;
	files_checked?: number;
	files_unsupported?: number;
	symbols?: number;
	truncated?: boolean;
}

export interface ImportReferenceRow {
	file?: string;
	import?: string;
	resolved?: string | null;
	local?: boolean;
}

export interface UnresolvedCallRow {
	file?: string;
	line?: number;
	name?: string;
}

export interface ReferenceData {
	schema?: string;
	files_checked?: number;
	files_skipped?: number;
	symbols?: number;
	imports_total?: number;
	imports_resolved?: number;
	imports_unresolved?: number;
	imports_external?: number;
	imports?: ImportReferenceRow[];
	calls_total?: number;
	unresolved_calls_total?: number;
	unresolved_calls?: UnresolvedCallRow[];
	truncated?: boolean;
}

export interface DegreeRankRow {
	id?: string;
	name?: string;
	kind?: string;
	fan_in?: number;
	fan_out?: number;
}

export interface PagerankRow {
	id?: string;
	name?: string;
	kind?: string;
	score_micros?: number;
}

export interface ValidationStatsData {
	schema?: string;
	nodes?: number;
	edges?: number;
	nodes_by_kind?: Record<string, number>;
	edges_by_kind?: Record<string, number>;
	top_fan_in?: DegreeRankRow[];
	top_fan_out?: DegreeRankRow[];
	degree_truncated?: boolean;
	pagerank?: PagerankRow[];
	pagerank_approximate?: boolean;
	pagerank_truncated?: boolean;
	pagerank_converged?: boolean;
	truncated?: boolean;
	graph_truncated?: boolean;
	notes?: string[];
}

// ── Security and dependency raw shapes ───────────────────────────────────────

export interface ScanCheckRow {
	name?: string;
	engine?: string;
	status?: string;
	required?: boolean;
	files_examined?: number;
	findings_count?: number;
	reason?: string | null;
}

export interface ScanHotspotRow {
	path?: string;
	finding_count?: number;
	weighted_score?: number;
	max_severity?: string | null;
	top_rules?: string[];
}

export interface ScanRecommendationRow {
	rule_id?: string | null;
	title?: string;
	severity?: string | null;
	recommendation?: string;
	cwe?: string | null;
	affected_paths?: string[];
}

export interface ScanFindingRow {
	rule_id?: string;
	name?: string;
	group?: string;
	category?: string;
	severity?: string;
	confidence?: string;
	cwe?: string;
	owasp?: string | null;
	path?: string;
	line?: number;
	column?: number;
	message?: string;
	remediation?: string;
	engine?: string;
}

export interface SecurityScanResultData {
	schema?: string;
	status?: string;
	message?: string;
	files_scanned?: number;
	files_skipped?: number;
	truncated?: boolean;
	total_findings?: number;
	critical_count?: number;
	high_count?: number;
	medium_count?: number;
	low_count?: number;
	info_count?: number;
	overall_risk_score?: number;
	security_grade?: string;
	finding_grade?: string;
	coverage_complete?: boolean;
	scan_degraded?: boolean;
	degraded_reasons?: string[];
	checks?: ScanCheckRow[];
	findings?: ScanFindingRow[];
	findings_truncated?: boolean;
	hotspots?: ScanHotspotRow[];
	recommendations?: ScanRecommendationRow[];
	does_not_prove?: string[];
}

export interface SecurityReportData {
	schema?: string;
	workspace_id?: string;
	generated_at?: string;
	result_id?: string | null;
	status?: string;
	message?: string;
	security_grade?: string;
	finding_grade?: string;
	overall_risk_score?: number;
	coverage_complete?: boolean;
	scan_degraded?: boolean;
	degraded_reasons?: string[];
	hotspots?: ScanHotspotRow[];
	recommendations?: ScanRecommendationRow[];
	checks?: ScanCheckRow[];
	result?: SecurityScanResultData;
	does_not_prove?: string[];
}

export interface DependencyPackageRow {
	name?: string;
	version?: string | null;
	kind?: string;
	ecosystem?: string;
	path?: string;
}

export interface DependencyInventoryData {
	schema?: string;
	workspace_id?: string;
	status?: string;
	degraded?: boolean;
	degraded_reasons?: string[];
	package_count?: number;
	truncated?: boolean;
	sources?: string[];
	ecosystems?: string[];
	packages?: DependencyPackageRow[];
	notes?: string[];
	does_not_prove?: string[];
}

export interface OutdatedPackageRow {
	name?: string;
	version?: string | null;
	latest_version?: string;
	ecosystem?: string;
	path?: string;
}

export interface DependencyOutdatedData {
	schema?: string;
	status?: string;
	degraded?: boolean;
	degraded_reasons?: string[];
	lookup_available?: boolean;
	inventory_package_count?: number;
	packages?: OutdatedPackageRow[];
	message?: string;
	does_not_prove?: string[];
}

export interface VulnerablePackageRow {
	name?: string;
	version?: string | null;
	ecosystem?: string;
	path?: string;
	vulnerability_ids?: string[];
	severity?: string | null;
	fixed_versions?: string[];
}

export interface DependencyVulnerableData {
	schema?: string;
	status?: string;
	degraded?: boolean;
	degraded_reasons?: string[];
	advisory_lookup_available?: boolean;
	inventory_package_count?: number;
	packages?: VulnerablePackageRow[];
	message?: string;
	does_not_prove?: string[];
}

export interface ScannerStatusRow {
	name?: string;
	status?: string;
	available?: boolean;
	reason?: string | null;
}

export interface DependencyReportData {
	schema?: string;
	workspace_id?: string;
	generated_at?: string;
	status?: string;
	degraded?: boolean;
	degraded_reasons?: string[];
	scanners?: ScannerStatusRow[];
	inventory?: DependencyInventoryData;
	outdated?: DependencyOutdatedData;
	vulnerable?: DependencyVulnerableData;
	does_not_prove?: string[];
}

/** True when a security report is degraded or its coverage is incomplete. */
export function securityReportDegraded(data: SecurityReportData | null | undefined): boolean {
	if (!data) return false;
	const status = data.status ?? data.result?.status ?? '';
	return (
		status === 'degraded' ||
		data.result?.status === 'degraded' ||
		data.scan_degraded === true ||
		data.result?.scan_degraded === true ||
		data.coverage_complete === false ||
		data.result?.coverage_complete === false ||
		list(data.degraded_reasons).length > 0 ||
		list(data.result?.degraded_reasons).length > 0
	);
}

export function securityDegradedReasons(data: SecurityReportData | null | undefined): string[] {
	if (!data) return [];
	const out: string[] = [];
	for (const reason of [...list(data.degraded_reasons), ...list(data.result?.degraded_reasons)]) {
		if (reason && !out.includes(reason)) out.push(reason);
	}
	if (out.length === 0 && (data.coverage_complete === false || data.result?.coverage_complete === false)) {
		out.push('scan coverage is incomplete');
	}
	return out;
}

/** True when a dependency report is degraded in any of its sections. */
export function dependencyReportDegraded(data: DependencyReportData | null | undefined): boolean {
	if (!data) return false;
	return (
		data.degraded === true ||
		data.status === 'degraded' ||
		data.inventory?.degraded === true ||
		data.outdated?.degraded === true ||
		data.vulnerable?.degraded === true ||
		dependencyDegradedReasons(data).length > 0
	);
}

export function dependencyDegradedReasons(data: DependencyReportData | null | undefined): string[] {
	if (!data) return [];
	const out: string[] = [];
	for (const reason of [
		...list(data.degraded_reasons),
		...list(data.inventory?.degraded_reasons),
		...list(data.outdated?.degraded_reasons),
		...list(data.vulnerable?.degraded_reasons),
	]) {
		if (reason && !out.includes(reason)) out.push(reason);
	}
	return out;
}

// ── Testing and quality raw shapes ───────────────────────────────────────────

export interface DetectedProfileRow {
	profile?: string;
	markers?: string[];
	supports_coverage?: boolean;
	supports_list_tests?: boolean;
}

export interface LanguageRow {
	language?: string;
	files?: number;
	bytes?: number;
}

export interface TestTypeRow {
	kind?: string;
	detected?: boolean;
	count?: number;
	evidence?: string[];
}

export interface DiscoverData {
	schema?: string;
	workspace_id?: string;
	revision?: number;
	primary_profile?: string;
	primary_detected?: boolean;
	profiles?: DetectedProfileRow[];
	languages?: LanguageRow[];
	test_types?: TestTypeRow[];
	test_files?: string[];
	test_files_total?: number;
	truncated?: boolean;
	method?: string;
}

export interface TestingMetricsData {
	workspace_id?: string | null;
	runs?: number;
	passed_runs?: number;
	failed_runs?: number;
	cancelled_runs?: number;
	pass_rate?: number | null;
	total_cases?: number;
	passed_cases?: number;
	failed_cases?: number;
	skipped_cases?: number;
	case_pass_rate?: number | null;
	avg_duration_ms?: number | null;
	latest_coverage_percent?: number | null;
	avg_coverage_percent?: number | null;
}

export interface TestRunRow {
	id?: string;
	workspace_id?: string;
	job_id?: string | null;
	source?: string;
	label?: string | null;
	status?: string;
	total?: number;
	passed?: number;
	failed?: number;
	skipped?: number;
	duration_ms?: number | null;
	reported?: boolean;
	cases_complete?: boolean;
	coverage_percent?: number | null;
	partial?: boolean;
	created_at?: string;
}

export interface HistoryListData {
	runs?: TestRunRow[];
}

export interface FlakyTestRow {
	name?: string;
	runs?: number;
	passed?: number;
	failed?: number;
	skipped?: number;
	failure_rate_percent?: number;
	flips?: number;
}

export interface FlakyData {
	schema?: string;
	workspace_id?: string;
	min_runs?: number;
	criteria?: string;
	considered_cases?: number;
	runs_considered?: number;
	tests?: FlakyTestRow[];
	truncated?: boolean;
}

export interface QualitySignalRow {
	signal?: string;
	available?: boolean;
	score?: number | null;
	weight?: number;
	reason?: string | null;
	evidence?: unknown;
}

export interface QualityScoreRow {
	id?: string;
	workspace_id?: string;
	score?: number | null;
	grade?: string;
	available_weight?: number;
	signals?: QualitySignalRow[];
	missing_signals?: string[];
	created_at?: string;
}

export interface QualityHistoryData {
	workspace_id?: string;
	scores?: QualityScoreRow[];
}

// ── Annotations raw shapes ───────────────────────────────────────────────────

export interface AnnotationRow {
	id?: string;
	target_kind?: string;
	workspace_id?: string | null;
	revision?: number | null;
	job_id?: string | null;
	kind?: string;
	title?: string;
	body?: string;
	content?: unknown;
	author?: string;
	source?: string;
	status?: string;
	supersedes?: string | null;
	superseded_by?: string | null;
	created_at?: string;
	updated_at?: string;
	deleted_at?: string | null;
}

export interface AnnotationsData {
	annotations?: AnnotationRow[];
	limit?: number;
}
