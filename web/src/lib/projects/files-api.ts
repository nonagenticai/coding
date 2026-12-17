// Thin browser-side API wrappers for the workspace routes the Files workbench uses.
// Every request is a static-path POST with the workspace id in the JSON body; all traffic goes
// through apiPost from $lib/api/client (the only module allowed to call fetch()).
// Request/response shapes live in files-model.ts and mirror src/routes/workspaces.rs.

import { apiPost } from '$lib/api/client';
import type { WorkspaceMeta } from '$lib/api/types';
import {
	buildReadRequest,
	buildSymbolsRequest,
	buildTreeRequest,
	type ApplyRequest,
	type ApplyResponse,
	type BlobRequest,
	type BlobResponse,
	type CheckpointWorkspaceRequest,
	type CheckpointWorkspaceResponse,
	type DiffRequest,
	type DiffSummary,
	type Outline,
	type ReadRequest,
	type ReadResponse,
	type RestoreWorkspaceRequest,
	type RestoreWorkspaceResponse,
	type RevisionDiffRequest,
	type RevisionDiffResponse,
	type RevisionsRequest,
	type SearchRequest,
	type SearchResponse,
	type SymbolsRequest,
	type TreeRequest,
	type TreeResponse,
	type WorkspaceRevisionsPage,
} from './files-model';

export function workspaceStatus(id: string): Promise<WorkspaceMeta> {
	return apiPost<WorkspaceMeta>('/api/workspaces/status', { id });
}

export function workspaceTree(request: TreeRequest): Promise<TreeResponse> {
	return apiPost<TreeResponse>('/api/workspaces/tree', request);
}

export function workspaceRead(request: ReadRequest): Promise<ReadResponse> {
	return apiPost<ReadResponse>('/api/workspaces/read', request);
}

export function workspaceReadFile(
	id: string,
	path: string,
	revision?: number,
): Promise<ReadResponse> {
	return workspaceRead(buildReadRequest(id, path, revision));
}

export function workspaceBlob(request: BlobRequest): Promise<BlobResponse> {
	return apiPost<BlobResponse>('/api/workspaces/blob', request);
}

export function workspaceSearch(request: SearchRequest): Promise<SearchResponse> {
	return apiPost<SearchResponse>('/api/workspaces/search', request);
}

export function workspaceSymbols(request: SymbolsRequest): Promise<Outline> {
	return apiPost<Outline>('/api/workspaces/symbols', request);
}

export function workspaceSymbolsForFile(id: string, path: string): Promise<Outline> {
	return workspaceSymbols(buildSymbolsRequest(id, path));
}

export function workspaceApply(request: ApplyRequest): Promise<ApplyResponse> {
	return apiPost<ApplyResponse>('/api/workspaces/apply', request);
}

export function workspaceDiff(request: DiffRequest): Promise<DiffSummary> {
	return apiPost<DiffSummary>('/api/workspaces/diff', request);
}

/**
 * Compare two recorded workspace revisions. `POST /api/workspaces/diff` accepts no revision
 * fields (`id` and `paths` only), so revision-vs-revision comparison uses the read-only
 * `POST /api/git/diff` route with `mode: "revisions"`. It never commits, pushes or writes.
 */
export function workspaceRevisionDiff(request: RevisionDiffRequest): Promise<RevisionDiffResponse> {
	return apiPost<RevisionDiffResponse>('/api/git/diff', request);
}

export function workspaceRevisions(request: RevisionsRequest): Promise<WorkspaceRevisionsPage> {
	return apiPost<WorkspaceRevisionsPage>('/api/workspaces/revisions', request);
}

export function workspaceCheckpoint(
	request: CheckpointWorkspaceRequest,
): Promise<CheckpointWorkspaceResponse> {
	return apiPost<CheckpointWorkspaceResponse>('/api/workspaces/checkpoint', request);
}

export function workspaceRestore(request: RestoreWorkspaceRequest): Promise<RestoreWorkspaceResponse> {
	return apiPost<RestoreWorkspaceResponse>('/api/workspaces/restore', request);
}

/**
 * Read the whole workspace tree, following the `after` cursor. The service pages at 1000
 * entries by default (max 20000); this asks for the max page size and follows `next` until the
 * listing completes or a bounded page count is reached (honestly reporting `truncated`).
 */
export async function loadWorkspaceTree(id: string, maxPages = 10): Promise<TreeResponse> {
	const entries: TreeResponse['entries'] = [];
	let after: string | undefined;
	for (let page = 0; page < maxPages; page += 1) {
		const response = await workspaceTree(buildTreeRequest(id, { limit: 20_000, after }));
		if (Array.isArray(response.entries)) entries.push(...response.entries);
		if (!response.truncated) return { entries, truncated: false };
		if (!response.next) return { entries, truncated: true };
		after = response.next;
	}
	return { entries, truncated: true };
}
