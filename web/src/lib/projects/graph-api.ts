// Typed browser calls for project graph and architecture. Uses `$lib/api/client` (the only
// module allowed to call fetch()).

import { apiPost } from '$lib/api/client';
import type { ProjectGraphResponse, ProjectScope } from '$lib/api/types';
import { normalizeArchitectureResponse, type NormalizedArchitecture } from './architecture';

export interface ProjectGraphRequest extends ProjectScope {
	id: string;
	analyses?: string[];
}

/** Build the `POST /api/projects/graph` body, omitting empty scope arrays. */
export function buildProjectGraphRequest(
	id: string,
	scope: ProjectScope = {},
	analyses: string[] = [],
): ProjectGraphRequest {
	const body: ProjectGraphRequest = { id };
	if (scope.include && scope.include.length > 0) body.include = [...scope.include];
	if (scope.exclude && scope.exclude.length > 0) body.exclude = [...scope.exclude];
	if (scope.languages && scope.languages.length > 0) body.languages = [...scope.languages];
	// Accepted by the request schema; the current response does not carry analysis results.
	if (analyses.length > 0) body.analyses = [...analyses];
	return body;
}

export function fetchProjectGraph(id: string, scope: ProjectScope = {}): Promise<ProjectGraphResponse> {
	return apiPost<ProjectGraphResponse>('/api/projects/graph', buildProjectGraphRequest(id, scope));
}

export interface ProjectArchitectureRequest extends ProjectScope {
	id: string;
}

/** Build the `POST /api/projects/architecture` body, omitting empty scope arrays. */
export function buildProjectArchitectureRequest(
	id: string,
	scope: ProjectScope = {},
): ProjectArchitectureRequest {
	const body: ProjectArchitectureRequest = { id };
	if (scope.include && scope.include.length > 0) body.include = [...scope.include];
	if (scope.exclude && scope.exclude.length > 0) body.exclude = [...scope.exclude];
	if (scope.languages && scope.languages.length > 0) body.languages = [...scope.languages];
	return body;
}

export async function fetchProjectArchitecture(
	id: string,
	scope: ProjectScope = {},
): Promise<NormalizedArchitecture> {
	const raw = await apiPost<unknown>(
		'/api/projects/architecture',
		buildProjectArchitectureRequest(id, scope),
	);
	return normalizeArchitectureResponse(raw);
}
