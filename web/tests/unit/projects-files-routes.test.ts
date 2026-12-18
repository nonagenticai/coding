// @vitest-environment node
import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const read = (path: string) => readFileSync(path, 'utf8');
const stripComments = (src: string) =>
	src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

describe('project Files workbench routes and contracts', () => {
	it('exists and protects the files page server load with requireSession', () => {
		expect(existsSync('src/routes/projects/[id]/files/+page.server.ts')).toBe(true);
		expect(existsSync('src/routes/projects/[id]/files/+page.svelte')).toBe(true);
		const server = read('src/routes/projects/[id]/files/+page.server.ts');
		expect(server).toMatch(/requireSession/);
		expect(server).toMatch(/from '\$lib\/server\/session'/);
		expect(server).toMatch(/searchParams\.get\('workspace'\)/);
		expect(server).toMatch(/searchParams\.get\('path'\)/);
		expect(server).not.toMatch(/ComingSoon/);
	});

	it('wires the tree, viewer, operations and history components into the files page', () => {
		const page = read('src/routes/projects/[id]/files/+page.svelte');
		expect(page).toMatch(/FilesTree/);
		expect(page).toMatch(/FilesViewer/);
		expect(page).toMatch(/FilesOps/);
		expect(page).toMatch(/FilesHistory/);
		expect(page).toMatch(/FilesRevisionDiff/);
		expect(page).toMatch(/FilesBlob/);
		expect(page).toMatch(/replaceState/);
		expect(page).toMatch(/filesUrl/);
		expect(page).toMatch(/projectPath\(data\.project\.id,\s*'actions'\)/);
		expect(page).toMatch(/Saving changes updates this workspace only/);
		expect(page).toMatch(/never write to GitHub/);
		expect(page).toMatch(/selectInitialWorkspace/);
		expect(page).toMatch(/describeApplyError/);
		expect(page).not.toMatch(/\bfetch\s*\(/);
		expect(page).not.toMatch(/ComingSoon/);
	});

	it('calls every workspace route through apiPost with the documented static paths', () => {
		const api = read('src/lib/projects/files-api.ts');
		for (const path of [
			'/api/workspaces/status',
			'/api/workspaces/tree',
			'/api/workspaces/read',
			'/api/workspaces/blob',
			'/api/workspaces/search',
			'/api/workspaces/symbols',
			'/api/workspaces/apply',
			'/api/workspaces/diff',
			'/api/workspaces/revisions',
			'/api/workspaces/checkpoint',
			'/api/workspaces/restore',
			'/api/git/diff',
		]) {
			expect(api, path).toContain(path);
		}
		// Revision-vs-revision comparison goes through the read-only git diff route because
		// /api/workspaces/diff accepts no revision fields.
		expect(api).toMatch(/workspaceRevisionDiff/);
		expect(api).toMatch(/mode/);
		expect(api).toMatch(/from '\$lib\/api\/client'/);
		expect(api).toMatch(/apiPost/);
		expect(stripComments(api)).not.toMatch(/\bfetch\s*\(/);
		// Never calls a remote write: no GitHub source import or upload paths on this page.
		expect(api).not.toMatch(/\/api\/sources/);
		expect(api).not.toMatch(/github/i);
	});

	it('builds line-selection edits with a unified diff preview and expected_revision', () => {
		const viewer = read('src/lib/projects/files-viewer.svelte');
		expect(viewer).toMatch(/buildSelectionEdit/);
		expect(viewer).toMatch(/FilesDiff/);
		expect(viewer).toMatch(/OutlineSymbol/);
		expect(viewer).toMatch(/workspace revision/);
		expect(viewer).toMatch(/It never writes to/);
		const model = read('src/lib/projects/files-model.ts');
		expect(model).toMatch(/export function unifiedDiffFromTexts/);
		expect(model).toMatch(/op: 'edit'/);
		expect(model).toMatch(/op: 'patch'/);
		expect(model).toMatch(/expected_revision/);
		expect(model).toMatch(/NO_NEWLINE_MARKER/);
		expect(model).toMatch(/buildRevisionDiffRequest/);
		expect(model).toMatch(/buildBlobRequest/);
		expect(model).toMatch(/buildMkdirOp/);
		expect(model).toMatch(/op: 'mkdir'/);
	});

	it('confirms destructive whole-file operations and restore, and keeps workspace-only wording', () => {
		const ops = read('src/lib/projects/files-ops.svelte');
		expect(ops).toMatch(/Confirm delete/);
		expect(ops).toMatch(/Confirm move/);
		expect(ops).toMatch(/Confirm overwrite/);
		expect(ops).toMatch(/encodeUploadOp/);
		expect(ops).toMatch(/encodeUploadGzipOp/);
		expect(ops).toMatch(/buildMkdirOp/);
		expect(ops).toMatch(/Create directory/);
		expect(ops).toMatch(/gzip\+base64/);
		expect(ops).toMatch(/MAX_WORKSPACE_FILE_BYTES/);
		expect(ops).toMatch(/Exact target:/);
		expect(ops).toMatch(/nothing is sent to/);

		const history = read('src/lib/projects/files-history.svelte');
		expect(history).toMatch(/workspaceRevisions/);
		expect(history).toMatch(/workspaceCheckpoint/);
		expect(history).toMatch(/workspaceRestore/);
		expect(history).toMatch(/workspaceDiff/);
		expect(history).toMatch(/Confirm restore to r/);
		expect(history).toMatch(/buildCheckpointRequest/);
		expect(history).toMatch(/buildRestoreRequest/);
		expect(history).toMatch(/latestRevisionsAfter/);
		expect(history).toMatch(/olderRevisionsAfter/);
		expect(history).toMatch(/never writes to GitHub/);
		expect(history).toMatch(/no revision parameter/);
	});

	it('documents the revision diff, blob and directory coverage on the page components', () => {
		const revisionDiff = read('src/lib/projects/files-revision-diff.svelte');
		expect(revisionDiff).toMatch(/workspaceRevisionDiff/);
		expect(revisionDiff).toMatch(/mode: 'revisions'|mode “revisions”/);
		expect(revisionDiff).toMatch(/from_revision/);
		expect(revisionDiff).toMatch(/to_revision/);
		expect(revisionDiff).toMatch(/never changes the workspace or writes to GitHub/i);
		expect(revisionDiff).not.toMatch(/'\/api\/workspaces\/diff'/);
		expect(revisionDiff).not.toMatch(/workspaceDiff\(/);
		expect(revisionDiff).toMatch(/workspaces\/diff accepts only|api\/workspaces\/diff.*no revision/s);

		const blob = read('src/lib/projects/files-blob.svelte');
		expect(blob).toMatch(/workspaceBlob/);
		expect(blob).toMatch(/revision/);
		expect(blob).not.toMatch(/workspaceRevisionDiff/);
		expect(blob).not.toMatch(/Historical bytes unavailable/);
		expect(blob).toMatch(/describeBlobError/);
		expect(blob).toMatch(/base64ToBytes/);
		const api = read('src/lib/projects/files-api.ts');
		expect(api).toMatch(/workspaceReadFile[\s\S]*revision/);
		const model = read('src/lib/projects/files-model.ts');
		expect(model).toMatch(/revision\?: number/);
		expect(model).toMatch(/opts\.revision/);
	});

	it('keeps all browser files free of direct fetch() calls', () => {
		for (const path of [
			'src/lib/projects/files-model.ts',
			'src/lib/projects/files-api.ts',
			'src/lib/projects/files-tree.svelte',
			'src/lib/projects/files-viewer.svelte',
			'src/lib/projects/files-ops.svelte',
			'src/lib/projects/files-history.svelte',
			'src/lib/projects/files-diff.svelte',
			'src/lib/projects/files-revision-diff.svelte',
			'src/lib/projects/files-blob.svelte',
		]) {
			expect(existsSync(path), path).toBe(true);
			expect(stripComments(read(path)), path).not.toMatch(/\bfetch\s*\(/);
		}
	});
});
