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
}

export interface Capabilities {
	service?: string;
	profiles?: ProfileCapability[];
	job_kinds?: JobKindCapability[];
	unsupported_kinds?: string[];
	runner_capabilities?: Record<string, unknown>;
	schemas?: unknown[];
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
