import { tick } from 'svelte';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../src/lib/api/errors';
import { bytesToBase64 } from '../../src/lib/projects/files-model';
import type { DiffSummary, TreeEntry, WorkspaceRevision } from '../../src/lib/projects/files-model';

const api = vi.hoisted(() => ({
	workspaceRevisions: vi.fn(),
	workspaceRevisionDiff: vi.fn(),
	workspaceBlob: vi.fn(),
	workspaceCheckpoint: vi.fn(),
	workspaceDiff: vi.fn(),
	workspaceRestore: vi.fn(),
}));

vi.mock('$lib/projects/files-api', () => ({
	workspaceRevisions: api.workspaceRevisions,
	workspaceRevisionDiff: api.workspaceRevisionDiff,
	workspaceBlob: api.workspaceBlob,
	workspaceCheckpoint: api.workspaceCheckpoint,
	workspaceDiff: api.workspaceDiff,
	workspaceRestore: api.workspaceRestore,
}));

import FilesRevisionDiff from '../../src/lib/projects/files-revision-diff.svelte';
import FilesBlob from '../../src/lib/projects/files-blob.svelte';
import FilesHistory from '../../src/lib/projects/files-history.svelte';
import RevisionDiffHarness from './fixtures/revision-diff-harness.svelte';

afterEach(cleanup);
beforeEach(() => {
	api.workspaceRevisions.mockReset();
	api.workspaceRevisionDiff.mockReset();
	api.workspaceBlob.mockReset();
	api.workspaceCheckpoint.mockReset();
	api.workspaceDiff.mockReset();
	api.workspaceRestore.mockReset();
});

async function settle() {
	for (let i = 0; i < 40; i += 1) {
		await Promise.resolve();
		await tick();
	}
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

const revisions: WorkspaceRevision[] = [
	{ revision: 0, cause: 'base', files: 1, bytes: 10, created_at: '2026-12-01T00:00:00Z' },
	{
		revision: 2,
		label: 'before refactor',
		cause: 'apply',
		files: 1,
		bytes: 10,
		created_at: '2026-12-01T00:01:00Z',
	},
	{ revision: 5, cause: 'restore', files: 1, bytes: 12, created_at: '2026-12-01T00:02:00Z' },
];

const summary = (overrides: Partial<DiffSummary> = {}): DiffSummary => ({
	files_changed: 0,
	insertions: 0,
	deletions: 0,
	added: [],
	modified: [],
	removed: [],
	diff: '',
	truncated: false,
	...overrides,
});

const entry = (path: string): TreeEntry => ({
	path,
	bytes: 12,
	sha256: 'b'.repeat(64),
	binary: false,
	executable: false,
	symlink: false,
	mode: '100644',
});

const base64 = (text: string) => bytesToBase64(new TextEncoder().encode(text));

describe('FilesRevisionDiff component', () => {
	it('defaults to the previous revision against current and compares via /api/git/diff shape', async () => {
		api.workspaceRevisions.mockResolvedValue({ revisions });
		api.workspaceRevisionDiff.mockResolvedValue({
			workspace_id: 'ws-1',
			branch: 'main',
			mode: 'revisions',
			from_revision: 2,
			to_revision: 5,
			summary: summary({
				files_changed: 1,
				insertions: 1,
				deletions: 1,
				modified: ['src/a.ts'],
				diff: '--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-old line\n+new line\n',
			}),
		});
		render(FilesRevisionDiff, { workspaceId: 'ws-1', currentRevision: 5, refreshKey: 5 });
		await settle();

		const from = screen.getByLabelText('From revision (base side)') as HTMLInputElement;
		const to = screen.getByLabelText('To revision (head side)') as HTMLInputElement;
		expect(from.value).toBe('2');
		expect(to.value).toBe('5');
		expect(document.body.textContent ?? '').toContain('before refactor');
		expect(api.workspaceRevisions).toHaveBeenCalledWith({ id: 'ws-1', limit: 200 });

		await fireEvent.click(screen.getByRole('button', { name: 'Compare revisions' }));
		await settle();
		expect(api.workspaceRevisionDiff).toHaveBeenCalledWith({
			workspace_id: 'ws-1',
			mode: 'revisions',
			from_revision: 2,
			to_revision: 5,
		});
		const result = screen.getByTestId('files-revision-diff');
		expect(result.textContent ?? '').toContain('r2 → r5');
		expect(result.textContent ?? '').toContain('src/a.ts');
		expect(result.textContent ?? '').toContain('-old line');
		expect(result.textContent ?? '').toContain('+new line');
	});

	it('sends path filters, swaps sides and shows revision-not-found errors clearly', async () => {
		api.workspaceRevisions.mockResolvedValue({ revisions });
		api.workspaceRevisionDiff.mockRejectedValue(
			new ApiError(404, 'revision_not_found', 'workspace ws-1 has no revision 9'),
		);
		render(FilesRevisionDiff, { workspaceId: 'ws-1', currentRevision: 5, refreshKey: 5 });
		await settle();

		const from = screen.getByLabelText('From revision (base side)') as HTMLInputElement;
		const to = screen.getByLabelText('To revision (head side)') as HTMLInputElement;
		await fireEvent.input(from, { target: { value: '9' } });
		await fireEvent.input(to, { target: { value: '2' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Swap sides' }));
		await settle();
		expect(from.value).toBe('2');
		expect(to.value).toBe('9');

		const paths = screen.getByLabelText(
			'Exact path filter (optional, comma or newline separated)',
		) as HTMLInputElement;
		await fireEvent.input(paths, { target: { value: 'src/a.ts, README.md' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Compare revisions' }));
		await settle();

		expect(api.workspaceRevisionDiff).toHaveBeenCalledWith({
			workspace_id: 'ws-1',
			mode: 'revisions',
			from_revision: 2,
			to_revision: 9,
			paths: ['src/a.ts', 'README.md'],
		});
		expect(document.body.textContent ?? '').toContain('Revision not found');
		expect(document.body.textContent ?? '').toContain('revision 0');
		expect(screen.queryByTestId('files-revision-diff')).toBeNull();
	});

	it('fetches the latest revisions (tail window) when a workspace has more than 200 revisions', async () => {
		const recent: WorkspaceRevision[] = Array.from({ length: 200 }, (_, index) => ({
			revision: 251 + index,
			cause: 'apply',
			files: 1,
			bytes: 10,
			created_at: '2026-12-01T00:01:00Z',
		}));
		api.workspaceRevisions.mockImplementation(
			async (request: { id: string; limit?: number; after?: number }) => {
				expect(request).toEqual({ id: 'ws-1', limit: 200, after: 250 });
				return { revisions: recent };
			},
		);
		render(FilesRevisionDiff, { workspaceId: 'ws-1', currentRevision: 450, refreshKey: 450 });
		await settle();

		const from = screen.getByLabelText('From revision (base side)') as HTMLInputElement;
		const to = screen.getByLabelText('To revision (head side)') as HTMLInputElement;
		expect(api.workspaceRevisions).toHaveBeenCalledTimes(1);
		expect(from.value).toBe('449');
		expect(to.value).toBe('450');
		expect(document.body.textContent ?? '').not.toContain('not fully loaded');
	});

	it('follows the next cursor from the tail window until the newest revision is read', async () => {
		const firstPage: WorkspaceRevision[] = Array.from({ length: 199 }, (_, index) => ({
			revision: 251 + index,
			cause: 'apply',
			files: 1,
			bytes: 10,
			created_at: '2026-12-01T00:01:00Z',
		}));
		const last = {
			revision: 450,
			label: 'latest',
			cause: 'apply',
			files: 1,
			bytes: 10,
			created_at: '2026-12-01T00:02:00Z',
		};
		api.workspaceRevisions
			.mockResolvedValueOnce({ revisions: firstPage, next: 449 })
			.mockResolvedValueOnce({ revisions: [last] });
		render(FilesRevisionDiff, { workspaceId: 'ws-1', currentRevision: 450, refreshKey: 450 });
		await settle();

		expect(api.workspaceRevisions).toHaveBeenNthCalledWith(1, { id: 'ws-1', limit: 200, after: 250 });
		expect(api.workspaceRevisions).toHaveBeenNthCalledWith(2, { id: 'ws-1', limit: 200, after: 449 });
		const from = screen.getByLabelText('From revision (base side)') as HTMLInputElement;
		const to = screen.getByLabelText('To revision (head side)') as HTMLInputElement;
		expect(from.value).toBe('449');
		expect(to.value).toBe('450');
		expect(document.body.textContent ?? '').toContain('latest');
	});

	it('reports a truncated history and compares to-1 against to instead of a stale listed revision', async () => {
		const oldest: WorkspaceRevision[] = Array.from({ length: 200 }, (_, index) => ({
			revision: index,
			cause: 'base',
			files: 1,
			bytes: 10,
			created_at: '2026-12-01T00:00:00Z',
		}));
		// Simulate a server that keeps returning the oldest page even when a tail cursor was asked:
		// the newest revisions 200..4499 were never loaded.
		api.workspaceRevisions.mockResolvedValue({ revisions: oldest, next: 199 });
		render(FilesRevisionDiff, { workspaceId: 'ws-1', currentRevision: 4500, refreshKey: 4500 });
		await settle();

		const from = screen.getByLabelText('From revision (base side)') as HTMLInputElement;
		const to = screen.getByLabelText('To revision (head side)') as HTMLInputElement;
		expect(from.value).toBe('4499');
		expect(to.value).toBe('4500');
		const text = document.body.textContent ?? '';
		expect(text).toContain('Revision history was not fully loaded');
		expect(text).toContain('newer revisions may be missing');
		expect(text).toContain('r4499 → r4500');
	});

	it('bounds revision paging at the page cap and shows the truncation notice', async () => {
		api.workspaceRevisions.mockImplementation(async (request: { after?: number }) => {
			const start = request.after === undefined ? 0 : request.after + 1;
			const revisions: WorkspaceRevision[] = Array.from({ length: 200 }, (_, index) => ({
				revision: start + index,
				cause: 'apply',
				files: 1,
				bytes: 10,
				created_at: '2026-12-01T00:00:00Z',
			}));
			return { revisions, next: start + 199 };
		});
		render(FilesRevisionDiff, { workspaceId: 'ws-1', currentRevision: null, refreshKey: 0 });
		await settle();

		expect(api.workspaceRevisions).toHaveBeenCalledTimes(10);
		const text = document.body.textContent ?? '';
		expect(text).toContain('Revision history was not fully loaded after 10 pages');
		expect(text).toContain('r1998 → r1999');
	});

	it('blocks malformed revision or path input before calling the service', async () => {
		api.workspaceRevisions.mockResolvedValue({ revisions });
		render(FilesRevisionDiff, { workspaceId: 'ws-1', currentRevision: 5, refreshKey: 5 });
		await settle();
		const paths = screen.getByLabelText(
			'Exact path filter (optional, comma or newline separated)',
		) as HTMLInputElement;
		await fireEvent.input(paths, { target: { value: '../escape' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Compare revisions' }));
		await settle();
		expect(api.workspaceRevisionDiff).not.toHaveBeenCalled();
		expect(document.body.textContent ?? '').toContain('Path filter');
	});

	it('defers the default pair until currentRevision and the anchored revision list are known', async () => {
		const first = deferred<{ revisions: WorkspaceRevision[] }>();
		const second = deferred<{ revisions: WorkspaceRevision[] }>();
		api.workspaceRevisions.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { component } = render(RevisionDiffHarness, {
			workspaceId: 'ws-1',
			initialCurrent: null,
			initialRefresh: 0,
		});
		const harness = component as unknown as {
			setRevision: (next: number | null, nextRefresh?: number) => void;
		};
		await tick();
		expect(api.workspaceRevisions).toHaveBeenCalledTimes(1);
		expect(api.workspaceRevisions).toHaveBeenNthCalledWith(1, { id: 'ws-1', limit: 200 });

		const from = screen.getByLabelText('From revision (base side)') as HTMLInputElement;
		const to = screen.getByLabelText('To revision (head side)') as HTMLInputElement;
		expect(from.value).toBe('');
		expect(to.value).toBe('');

		// currentRevision arrives while the first (null-current) load is still pending.
		harness.setRevision(450, 450);
		await tick();
		expect(api.workspaceRevisions).toHaveBeenCalledTimes(2);
		expect(api.workspaceRevisions).toHaveBeenNthCalledWith(2, { id: 'ws-1', limit: 200, after: 250 });
		expect(from.value).toBe('');
		expect(to.value).toBe('');

		// The stale null-current response resolves first and must be ignored (not r0 -> r450).
		first.resolve({
			revisions: Array.from({ length: 200 }, (_, index) => ({
				revision: index,
				cause: 'base',
				files: 1,
				bytes: 10,
				created_at: '2026-12-01T00:00:00Z',
			})),
		});
		await settle();
		expect(from.value).toBe('');
		expect(to.value).toBe('');

		second.resolve({
			revisions: Array.from({ length: 200 }, (_, index) => ({
				revision: 251 + index,
				cause: 'apply',
				files: 1,
				bytes: 10,
				created_at: '2026-12-01T00:01:00Z',
			})),
		});
		await settle();
		expect(from.value).toBe('449');
		expect(to.value).toBe('450');
	});

	it('reloads revisions and updates defaults when currentRevision advances', async () => {
		api.workspaceRevisions.mockResolvedValueOnce({ revisions }).mockResolvedValueOnce({
			revisions: [
				...revisions,
				{
					revision: 6,
					cause: 'apply',
					files: 1,
					bytes: 10,
					created_at: '2026-12-01T00:03:00Z',
				},
			],
		});
		const { component } = render(RevisionDiffHarness, {
			workspaceId: 'ws-1',
			initialCurrent: 5,
			initialRefresh: 5,
		});
		const harness = component as unknown as {
			setRevision: (next: number | null, nextRefresh?: number) => void;
		};
		await settle();
		const from = screen.getByLabelText('From revision (base side)') as HTMLInputElement;
		const to = screen.getByLabelText('To revision (head side)') as HTMLInputElement;
		expect(from.value).toBe('2');
		expect(to.value).toBe('5');
		expect(api.workspaceRevisions).toHaveBeenCalledTimes(1);

		harness.setRevision(6, 6);
		await settle();
		expect(api.workspaceRevisions).toHaveBeenCalledTimes(2);
		expect(from.value).toBe('5');
		expect(to.value).toBe('6');
		const optionValues = [...document.querySelectorAll('datalist option')].map(
			(option) => (option as HTMLOptionElement).value,
		);
		expect(optionValues).toContain('6');
	});

	it('reloads revisions and clears results on refreshKey change even with the same current revision', async () => {
		const refreshed = [
			...revisions.slice(0, 2),
			{
				revision: 5,
				label: 'after restore',
				cause: 'restore',
				files: 1,
				bytes: 12,
				created_at: '2026-12-01T00:02:00Z',
			},
		];
		api.workspaceRevisions
			.mockResolvedValueOnce({ revisions })
			.mockResolvedValueOnce({ revisions: refreshed });
		api.workspaceRevisionDiff.mockResolvedValue({
			workspace_id: 'ws-1',
			branch: 'main',
			mode: 'revisions',
			from_revision: 2,
			to_revision: 5,
			summary: summary({ files_changed: 1, modified: ['src/a.ts'] }),
		});
		const { component } = render(RevisionDiffHarness, {
			workspaceId: 'ws-1',
			initialCurrent: 5,
			initialRefresh: 5,
		});
		const harness = component as unknown as { setRefresh: (next: number) => void };
		await settle();
		await fireEvent.click(screen.getByRole('button', { name: 'Compare revisions' }));
		await settle();
		expect(screen.getByTestId('files-revision-diff')).toBeTruthy();
		expect(document.body.textContent ?? '').not.toContain('after restore');

		harness.setRefresh(6);
		await settle();
		expect(api.workspaceRevisions).toHaveBeenCalledTimes(2);
		expect(screen.queryByTestId('files-revision-diff')).toBeNull();
		expect(document.body.textContent ?? '').toContain('after restore');
	});
});

describe('FilesHistory component', () => {
	const historyRevisions = (start: number, count: number): WorkspaceRevision[] =>
		Array.from({ length: count }, (_, index) => ({
			revision: start + index,
			cause: 'apply',
			files: 1,
			bytes: 10,
			created_at: '2026-12-01T00:00:00Z',
		}));

	it('anchors the initial revision list at the current revision instead of the oldest page', async () => {
		api.workspaceRevisions
			.mockResolvedValueOnce({ revisions: historyRevisions(401, 50) })
			.mockResolvedValueOnce({ revisions: historyRevisions(351, 50) });
		render(FilesHistory, {
			workspaceId: 'ws-1',
			workspaceLabel: 'api',
			currentRevision: 450,
			refreshKey: 450,
			onRestored: vi.fn(),
		});
		await settle();
		expect(api.workspaceRevisions).toHaveBeenNthCalledWith(1, { id: 'ws-1', limit: 50, after: 400 });
		const text = document.body.textContent ?? '';
		expect(text).toContain('r450');
		expect(text).toContain('r401');
		expect(text).not.toContain('r400');

		await fireEvent.click(screen.getByRole('button', { name: 'Load older revisions' }));
		await settle();
		expect(api.workspaceRevisions).toHaveBeenNthCalledWith(2, { id: 'ws-1', limit: 50, after: 350 });
		const merged = document.body.textContent ?? '';
		expect(merged).toContain('r400');
		expect(merged).toContain('r351');
		expect(screen.getByRole('button', { name: 'Load older revisions' })).toBeTruthy();
	});

	it('waits for the current revision before loading revisions', async () => {
		render(FilesHistory, {
			workspaceId: 'ws-1',
			workspaceLabel: 'api',
			currentRevision: null,
			refreshKey: 0,
			onRestored: vi.fn(),
		});
		await settle();
		expect(api.workspaceRevisions).not.toHaveBeenCalled();
		expect(document.body.textContent ?? '').toContain('Waiting for the current workspace revision');
	});

	it('loads from the base page when all revisions fit in one page', async () => {
		api.workspaceRevisions.mockResolvedValueOnce({
			revisions: historyRevisions(0, 5),
		});
		render(FilesHistory, {
			workspaceId: 'ws-1',
			workspaceLabel: 'api',
			currentRevision: 4,
			refreshKey: 4,
			onRestored: vi.fn(),
		});
		await settle();
		expect(api.workspaceRevisions).toHaveBeenCalledWith({ id: 'ws-1', limit: 50 });
		expect(document.body.textContent ?? '').toContain('r4');
		expect(screen.queryByRole('button', { name: 'Load older revisions' })).toBeNull();
	});
});

describe('FilesBlob component', () => {
	const props = {
		workspaceId: 'ws-1',
		entries: [entry('src/a.ts'), entry('assets/logo.png')],
		currentPath: 'src/a.ts',
		currentRevision: 5,
		refreshKey: 5,
	};

	it('reads bytes at the current revision and previews text', async () => {
		api.workspaceBlob.mockResolvedValue({
			path: 'src/a.ts',
			sha256: 'c'.repeat(64),
			size: 5,
			offset: 0,
			length: 5,
			encoding: 'base64',
			data: base64('hello'),
			truncated: false,
		});
		render(FilesBlob, props);
		await settle();

		const pathInput = screen.getByLabelText('Path') as HTMLInputElement;
		const revisionInput = screen.getByLabelText('Revision') as HTMLInputElement;
		expect(pathInput.value).toBe('src/a.ts');
		expect(revisionInput.value).toBe('5');

		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		expect(api.workspaceBlob).toHaveBeenCalledWith({
			id: 'ws-1',
			path: 'src/a.ts',
			offset: 0,
		});
		expect(api.workspaceRevisionDiff).not.toHaveBeenCalled();
		expect(screen.getByTestId('files-blob-text').textContent).toBe('hello');
		expect(document.body.textContent ?? '').toContain('Read src/a.ts at the current revision r5');
	});

	it('pages through chunks and accumulates the preview', async () => {
		api.workspaceBlob
			.mockResolvedValueOnce({
				path: 'assets/logo.png',
				sha256: 'c'.repeat(64),
				size: 6,
				offset: 0,
				length: 3,
				encoding: 'base64',
				data: base64('abc'),
				truncated: true,
				next_offset: 3,
			})
			.mockResolvedValueOnce({
				path: 'assets/logo.png',
				sha256: 'c'.repeat(64),
				size: 6,
				offset: 3,
				length: 3,
				encoding: 'base64',
				data: base64('def'),
				truncated: false,
			});
		render(FilesBlob, { ...props, currentPath: 'assets/logo.png' });
		await settle();
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		expect(screen.getByTestId('files-blob-text').textContent).toBe('abc');
		await fireEvent.click(screen.getByRole('button', { name: /Load next chunk from byte 3/ }));
		await settle();
		expect(api.workspaceBlob).toHaveBeenLastCalledWith({
			id: 'ws-1',
			path: 'assets/logo.png',
			offset: 3,
		});
		expect(screen.getByTestId('files-blob-text').textContent).toBe('abcdef');
	});

	it('shows binary bytes as a hex preview', async () => {
		api.workspaceBlob.mockResolvedValue({
			path: 'assets/logo.png',
			sha256: 'd'.repeat(64),
			size: 3,
			offset: 0,
			length: 3,
			encoding: 'base64',
			data: bytesToBase64(new Uint8Array([0, 1, 255])),
			truncated: false,
		});
		render(FilesBlob, { ...props, currentPath: 'assets/logo.png' });
		await settle();
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		expect(screen.getByTestId('files-blob-hex').textContent).toBe('00 01 ff');
		expect(document.body.textContent ?? '').toContain('Binary bytes');
	});

	it('reads historical bytes natively with the revision field and no diff round-trip', async () => {
		api.workspaceBlob.mockResolvedValue({
			path: 'src/a.ts',
			sha256: 'e'.repeat(64),
			size: 6,
			offset: 0,
			length: 6,
			encoding: 'base64',
			data: base64('old-v2'),
			truncated: false,
		});
		render(FilesBlob, props);
		await settle();
		const revisionInput = screen.getByLabelText('Revision') as HTMLInputElement;
		await fireEvent.input(revisionInput, { target: { value: '2' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();

		expect(api.workspaceBlob).toHaveBeenCalledWith({
			id: 'ws-1',
			path: 'src/a.ts',
			offset: 0,
			revision: 2,
		});
		expect(api.workspaceRevisionDiff).not.toHaveBeenCalled();
		expect(screen.getByTestId('files-blob-text').textContent).toBe('old-v2');
		expect(screen.queryByTestId('files-blob-diff')).toBeNull();
		const text = document.body.textContent ?? '';
		expect(text).toContain('Read src/a.ts at revision r2.');
		expect(text).toContain('r2');
	});

	it('passes the historical revision on paged chunks and keeps binary hex previews', async () => {
		api.workspaceBlob
			.mockResolvedValueOnce({
				path: 'assets/logo.png',
				sha256: 'd'.repeat(64),
				size: 3,
				offset: 0,
				length: 2,
				encoding: 'base64',
				data: bytesToBase64(new Uint8Array([0, 1])),
				truncated: true,
				next_offset: 2,
			})
			.mockResolvedValueOnce({
				path: 'assets/logo.png',
				sha256: 'd'.repeat(64),
				size: 3,
				offset: 2,
				length: 1,
				encoding: 'base64',
				data: bytesToBase64(new Uint8Array([255])),
				truncated: false,
			});
		render(FilesBlob, { ...props, currentPath: 'assets/logo.png' });
		await settle();
		const revisionInput = screen.getByLabelText('Revision') as HTMLInputElement;
		await fireEvent.input(revisionInput, { target: { value: '3' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		await fireEvent.click(screen.getByRole('button', { name: /Load next chunk from byte 2/ }));
		await settle();

		expect(api.workspaceBlob).toHaveBeenNthCalledWith(1, {
			id: 'ws-1',
			path: 'assets/logo.png',
			offset: 0,
			revision: 3,
		});
		expect(api.workspaceBlob).toHaveBeenNthCalledWith(2, {
			id: 'ws-1',
			path: 'assets/logo.png',
			offset: 2,
			revision: 3,
		});
		expect(api.workspaceRevisionDiff).not.toHaveBeenCalled();
		expect(screen.getByTestId('files-blob-hex').textContent).toBe('00 01 ff');
	});

	it('reports missing historical revisions and files honestly without a diff fallback', async () => {
		render(FilesBlob, props);
		await settle();
		const revisionInput = screen.getByLabelText('Revision') as HTMLInputElement;
		await fireEvent.input(revisionInput, { target: { value: '3' } });
		api.workspaceBlob.mockRejectedValueOnce(
			new ApiError(404, 'revision_not_found', 'workspace ws-1 has no revision 3'),
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		let text = document.body.textContent ?? '';
		expect(text).toContain('Could not load bytes');
		expect(text).toContain('Revision not found');
		expect(text).toContain('revision 0');
		expect(screen.queryByTestId('files-blob-result')).toBeNull();

		api.workspaceBlob.mockRejectedValueOnce(
			new ApiError(404, 'file_not_found', 'later.txt is not in workspace ws-1'),
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		text = document.body.textContent ?? '';
		expect(text).toContain('File not found at the requested revision');
		expect(api.workspaceRevisionDiff).not.toHaveBeenCalled();
		expect(screen.queryByTestId('files-blob-diff')).toBeNull();
	});

	it('rejects a future revision and reports blob errors clearly', async () => {
		render(FilesBlob, props);
		await settle();
		const revisionInput = screen.getByLabelText('Revision') as HTMLInputElement;
		await fireEvent.input(revisionInput, { target: { value: '9' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		expect(document.body.textContent ?? '').toContain('newer than the current workspace revision r5');
		expect(api.workspaceBlob).not.toHaveBeenCalled();

		api.workspaceBlob.mockRejectedValue(new ApiError(404, 'file_not_found', 'missing file'));
		await fireEvent.click(screen.getByRole('button', { name: 'Use current r5' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Load bytes' }));
		await settle();
		expect(document.body.textContent ?? '').toContain('File not found');
		expect(document.body.textContent ?? '').toContain('Could not load bytes');
	});
});
