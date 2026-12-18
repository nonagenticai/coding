// Thin same-origin API client. This is the ONLY browser file allowed to call fetch()
// (enforced by tests/unit/guard.test.ts). Requests go through the `/api/*` BFF proxy;
// the session bearer lives in the httpOnly cookie and is never seen by this code.
import { apiErrorFrom } from './errors';
import type {
	CreateWorkspaceRequest,
	DeleteProjectResponse,
	ProjectArchitectureResponse,
	ProjectGraphResponse,
	ProjectListResponse,
	ProjectMeta,
	ProjectScope,
	ProjectStatsResponse,
	SourceUpload,
	WorkspaceMeta,
} from './types';

async function parseBody(res: Response): Promise<unknown> {
	const text = await res.text();
	if (!text) return null;
	try {
		return JSON.parse(text) as unknown;
	} catch {
		return text;
	}
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
	const target = path.startsWith('/api/') ? path : `/api/${path.replace(/^\/+/, '')}`;
	const res = await fetch(target, {
		...init,
		credentials: 'same-origin',
		headers: { accept: 'application/json', ...(init.headers ?? {}) },
	});
	const body = await parseBody(res);
	if (!res.ok) {
		if (res.status === 401 && typeof location !== 'undefined') {
			// The BFF cleared the session; send the user back through Keycloak, returning here.
			const next = location.pathname + location.search;
			location.assign('/login?next=' + encodeURIComponent(next));
		}
		throw apiErrorFrom(res.status, body);
	}
	return body as T;
}

export function apiGet<T>(path: string): Promise<T> {
	return apiRequest<T>(path);
}

export function apiPost<T>(path: string, body?: unknown): Promise<T> {
	if (body === undefined) {
		return apiRequest<T>(path, { method: 'POST' });
	}
	return apiRequest<T>(path, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(body),
	});
}

export function apiPostGzip<T>(path: string, bytes: ArrayBuffer | Uint8Array): Promise<T> {
	return apiRequest<T>(path, {
		method: 'POST',
		headers: { 'content-type': 'application/gzip' },
		body: bytes as unknown as BodyInit,
	});
}

// ── Projects (POST bodies carry the project id; see src/routes/projects.rs) ──

export function createProject(name: string): Promise<ProjectMeta> {
	return apiPost<ProjectMeta>('/api/projects', { name });
}

export function listProjects(limit?: number): Promise<ProjectListResponse> {
	return apiPost<ProjectListResponse>('/api/projects/list', limit === undefined ? {} : { limit });
}

export function getProject(id: string): Promise<ProjectMeta> {
	return apiPost<ProjectMeta>('/api/projects/get', { id });
}

export function deleteProject(id: string): Promise<DeleteProjectResponse> {
	return apiPost<DeleteProjectResponse>('/api/projects/delete', { id });
}

export function addProjectRepo(id: string, workspaceId: string, name?: string): Promise<ProjectMeta> {
	const body: Record<string, unknown> = { id, workspace_id: workspaceId };
	if (name !== undefined && name.trim() !== '') body.name = name.trim();
	return apiPost<ProjectMeta>('/api/projects/add_repo', body);
}

export function removeProjectRepo(id: string, workspaceId: string): Promise<ProjectMeta> {
	return apiPost<ProjectMeta>('/api/projects/remove_repo', { id, workspace_id: workspaceId });
}

export function getProjectStats(id: string, scope: ProjectScope = {}): Promise<ProjectStatsResponse> {
	return apiPost<ProjectStatsResponse>('/api/projects/stats', { id, ...scope });
}

export function getProjectGraph(
	id: string,
	scope: ProjectScope & { analyses?: string[] } = {},
): Promise<ProjectGraphResponse> {
	return apiPost<ProjectGraphResponse>('/api/projects/graph', { id, ...scope });
}

export function getProjectArchitecture(
	id: string,
	scope: ProjectScope = {},
): Promise<ProjectArchitectureResponse> {
	return apiPost<ProjectArchitectureResponse>('/api/projects/architecture', { id, ...scope });
}

// ── Workspaces and source uploads (used to create a repository before add_repo) ──

export function createWorkspace(request: CreateWorkspaceRequest): Promise<WorkspaceMeta> {
	return apiPost<WorkspaceMeta>('/api/workspaces', request);
}

export function uploadSourceArchive(bytes: ArrayBuffer | Uint8Array): Promise<SourceUpload> {
	return apiPostGzip<SourceUpload>('/api/sources', bytes);
}

/** GET /api/actions is optional on this service; callers handle a 404 as an unavailable state. */
export function getActions(): Promise<unknown> {
	return apiGet<unknown>('/api/actions');
}
