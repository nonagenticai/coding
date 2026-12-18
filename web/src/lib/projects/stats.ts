// Pure derivations over a `POST /api/projects/stats` response (GraphStats / RepoStats).

import type { GraphStats, ProjectRepoError, ProjectStatsResponse, RepoStats } from '$lib/api/types';

export interface LanguageRow {
	language: string;
	files: number;
	bytes: number;
	/** Fraction of total language bytes in this stat block (0 when there are no bytes). */
	share: number;
}

export interface KindRow {
	kind: string;
	count: number;
}

/** Language rows sorted by bytes (desc), then language name; optional top-N limit. */
export function languageRows(stats: GraphStats | null | undefined, limit?: number): LanguageRow[] {
	const languages = stats?.languages;
	if (!languages || typeof languages !== 'object') return [];
	const entries = Object.entries(languages)
		.filter(([, value]) => !!value && typeof value === 'object')
		.map(([language, value]) => ({
			language,
			files: typeof value.files === 'number' && Number.isFinite(value.files) ? value.files : 0,
			bytes: typeof value.bytes === 'number' && Number.isFinite(value.bytes) ? value.bytes : 0,
		}));
	const total = entries.reduce((sum, entry) => sum + entry.bytes, 0);
	const rows: LanguageRow[] = entries
		.map((entry) => ({ ...entry, share: total > 0 ? entry.bytes / total : 0 }))
		.sort((a, b) => b.bytes - a.bytes || a.language.localeCompare(b.language));
	return typeof limit === 'number' && limit >= 0 ? rows.slice(0, limit) : rows;
}

/** `nodes_by_kind` / `edges_by_kind` sorted by count (desc), then kind name. */
export function kindRows(counts: Record<string, number> | null | undefined): KindRow[] {
	if (!counts || typeof counts !== 'object') return [];
	return Object.entries(counts)
		.filter(([, count]) => typeof count === 'number' && Number.isFinite(count))
		.map(([kind, count]) => ({ kind, count }))
		.sort((a, b) => b.count - a.count || a.kind.localeCompare(b.kind));
}

/** Symbol node count (`nodes_by_kind.symbol`); 0 when the stats do not report it. */
export function symbolCount(stats: GraphStats | null | undefined): number {
	const value = stats?.nodes_by_kind?.symbol;
	return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

/** Graph density formatted for display (`0` or a 4-decimal fraction); `—` when unavailable. */
export function formatDensity(density: number | null | undefined): string {
	if (density == null || !Number.isFinite(density)) return '—';
	return density === 0 ? '0' : density.toFixed(4);
}

export function repoStatsRows(response: ProjectStatsResponse | null | undefined): RepoStats[] {
	return Array.isArray(response?.repos) ? response.repos : [];
}

export function projectErrors(response: ProjectStatsResponse | null | undefined): ProjectRepoError[] {
	if (!Array.isArray(response?.errors)) return [];
	return response.errors.filter(
		(entry): entry is ProjectRepoError =>
			!!entry && typeof entry.repo === 'string' && typeof entry.error === 'string',
	);
}

/** The stats block for one repository, or null when it could not be computed. */
export function repoStatsFor(
	response: ProjectStatsResponse | null | undefined,
	repo: string,
): RepoStats | null {
	return repoStatsRows(response).find((entry) => entry.repo === repo) ?? null;
}

/** The failure reason for one repository, or null when it succeeded. */
export function repoErrorFor(response: ProjectStatsResponse | null | undefined, repo: string): string | null {
	return projectErrors(response).find((entry) => entry.repo === repo)?.error ?? null;
}

/** Compact one-line description of a stats block for cards. */
export function statsSummary(stats: GraphStats | null | undefined): string {
	if (!stats) return 'Statistics unavailable.';
	const parts = [
		`${stats.files.toLocaleString('en-GB')} files`,
		`${stats.nodes.toLocaleString('en-GB')} nodes`,
		`${stats.edges.toLocaleString('en-GB')} edges`,
	];
	const languages = languageRows(stats, 3).map((row) => row.language);
	if (languages.length > 0) parts.push(`languages: ${languages.join(', ')}`);
	return parts.join(' · ');
}
