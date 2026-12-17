// Pure project-console helpers: paths, tab matching, name validation and the request bodies
// for adding a repository (upload archive, GitHub clone, empty workspace).

import type { CreateWorkspaceRequest, ProjectMeta, ProjectRepo } from '$lib/api/types';
import { resolveGitSource } from '$lib/jobs/source-pack';

export type ProjectTab = 'overview' | 'repositories' | 'graph' | 'insights' | 'actions' | 'files';

export interface ProjectTabDef {
	id: ProjectTab;
	label: string;
	/** Path segment under `/projects/<id>`; `''` is the project root (Overview). */
	segment: string;
}

export const PROJECT_TABS: readonly ProjectTabDef[] = [
	{ id: 'overview', label: 'Overview', segment: '' },
	{ id: 'repositories', label: 'Repositories', segment: 'repositories' },
	{ id: 'graph', label: 'Graph', segment: 'graph' },
	{ id: 'insights', label: 'Insights', segment: 'insights' },
	{ id: 'actions', label: 'Actions', segment: 'actions' },
	{ id: 'files', label: 'Files', segment: 'files' },
];

/** Maximum repositories one project may hold (mirrors `MAX_PROJECT_REPOS` in src/projects.rs). */
export const MAX_PROJECT_REPOS = 32;

export const REMOVE_REPO_NOTE =
	'Removing a repository only detaches the workspace from this project. The workspace and its files are not deleted.';

export const DELETE_PROJECT_NOTE =
	'Deleting a project removes the grouping only. Its workspaces and their files are not deleted.';

export const ACTIONS_UNAVAILABLE_NOTE =
	'The actions catalogue endpoint (GET /api/actions) is not available on this service yet. Actions are coming in the next wave.';

/** `/projects` or `/projects/<id>` or `/projects/<id>/<tab>`. */
export function projectPath(id: string, tab: ProjectTab = 'overview'): string {
	const base = `/projects/${encodeURIComponent(id)}`;
	const segment = PROJECT_TABS.find((entry) => entry.id === tab)?.segment ?? '';
	return segment ? `${base}/${segment}` : base;
}

function trimTrailingSlash(pathname: string): string {
	return pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
}

/** Which tab the current pathname names for a project, or null when it is not a project tab. */
export function activeProjectTab(pathname: string, id: string): ProjectTab | null {
	const path = trimTrailingSlash(pathname);
	const base = `/projects/${encodeURIComponent(id)}`;
	if (path === base) return 'overview';
	for (const tab of PROJECT_TABS) {
		if (!tab.segment) continue;
		if (path === `${base}/${tab.segment}`) return tab.id;
	}
	return null;
}

/** `null` when the name is acceptable (1..=200 characters after trimming), else a user-facing error. */
export function nameError(raw: string, label = 'Name'): string | null {
	const trimmed = raw.trim();
	if (trimmed.length === 0) return `${label} is required.`;
	if (trimmed.length > 200) return `${label} must be at most 200 characters.`;
	return null;
}

export function projectNameError(raw: string): string | null {
	return nameError(raw, 'Project name');
}

export function repoNameError(raw: string): string | null {
	return nameError(raw, 'Repository name');
}

export function projectRepos(project: ProjectMeta | null | undefined): ProjectRepo[] {
	return Array.isArray(project?.repos) ? project.repos : [];
}

/** A short human label for where a repository's tree came from. */
export function repoSourceLabel(repo: ProjectRepo): string {
	if (repo.base_kind === 'git') {
		if (!repo.base_repo) return 'git workspace';
		return repo.base_ref ? `${repo.base_repo}@${repo.base_ref}` : repo.base_repo;
	}
	if (repo.base_kind === 'upload') return 'uploaded archive';
	if (repo.base_kind === 'empty') return 'empty workspace';
	return repo.base_kind || 'workspace';
}

export function buildUploadWorkspaceRequest(name: string, sourceId: string): CreateWorkspaceRequest {
	const trimmed = name.trim();
	return {
		...(trimmed ? { name: trimmed } : {}),
		from: { kind: 'upload', id: sourceId },
	};
}

export function buildEmptyWorkspaceRequest(name: string): CreateWorkspaceRequest {
	const trimmed = name.trim();
	return {
		...(trimmed ? { name: trimmed } : {}),
		from: { kind: 'empty' },
	};
}

export interface GitWorkspaceBuild {
	request: CreateWorkspaceRequest | null;
	errors: string[];
}

/**
 * Validate `owner/repo` + ref (the same rules the jobs composer uses) and build the
 * `POST /api/workspaces` body for a GitHub clone. A blank ref defaults to `main`.
 */
export function buildGitWorkspaceRequest(
	name: string,
	ownerRepo: string,
	ref: string,
	host = 'github.com',
): GitWorkspaceBuild {
	const gitRef = ref.trim() || 'main';
	const resolved = resolveGitSource(ownerRepo, gitRef, host);
	if (!resolved.source) return { request: null, errors: resolved.errors };
	const trimmed = name.trim();
	return {
		request: {
			...(trimmed ? { name: trimmed } : {}),
			from: { kind: 'git', repo: ownerRepo.trim(), ref: gitRef },
		},
		errors: [],
	};
}

/** The name passed to `POST /api/projects/add_repo` (omitted when blank). */
export function addRepoName(name: string): string | undefined {
	const trimmed = name.trim();
	return trimmed ? trimmed : undefined;
}

/** A user-facing error message from an unknown thrown value. */
export function errorMessage(error: unknown, fallback: string): string {
	if (error && typeof error === 'object' && 'message' in error) {
		const message = (error as { message?: unknown }).message;
		if (typeof message === 'string' && message.trim()) return message.trim();
	}
	if (typeof error === 'string' && error.trim()) return error.trim();
	return fallback;
}
