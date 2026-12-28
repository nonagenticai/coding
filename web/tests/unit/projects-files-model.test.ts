import { describe, expect, it } from 'vitest';
import { ApiError } from '../../src/lib/api/errors';
import type { ProjectRepo } from '../../src/lib/api/types';
import {
	HISTORY_REVISION_PAGE_LIMIT,
	MAX_WORKSPACE_FILE_BYTES,
	base64ToBytes,
	buildApplyRequest,
	buildBlobRequest,
	buildCheckpointRequest,
	buildCopyOp,
	buildDeleteOp,
	buildDiffRequest,
	buildMkdirOp,
	buildMoveOp,
	buildReadRequest,
	buildRestoreRequest,
	buildRevisionDiffRequest,
	buildRevisionsRequest,
	buildSearchRequest,
	buildSelectionEdit,
	buildTreeRequest,
	buildWriteBase64Op,
	buildWriteGzipBase64Op,
	buildWriteTextOp,
	bytesToBase64,
	concatBytes,
	countOccurrences,
	defaultRevisionPair,
	descendantCount,
	describeApplyError,
	describeBlobBytes,
	describeBlobError,
	describeRevisionDiffError,
	diffLineArrays,
	diffPathStatus,
	encodeUploadGzipOp,
	encodeUploadOp,
	filesUrl,
	filterTreeEntries,
	findBlockingFileAncestor,
	isProbablyBinary,
	joinTextLines,
	latestRevisionsAfter,
	lineRangeSegment,
	olderRevisionsAfter,
	parseNonNegativeInt,
	pathKind,
	replaceLineRange,
	replacementSegment,
	selectInitialWorkspace,
	splitPathList,
	splitTextLines,
	treeRows,
	unifiedDiffFromTexts,
	validateCheckpointLabel,
	validateLineRange,
	validateWorkspacePath,
	type TreeEntry,
	type WorkspaceRevision,
} from '../../src/lib/projects/files-model';

const entry = (path: string, overrides: Partial<TreeEntry> = {}): TreeEntry => ({
	path,
	bytes: 12,
	sha256: 'a'.repeat(64),
	binary: false,
	executable: false,
	symlink: false,
	mode: '100644',
	...overrides,
});

const repo = (workspace_id: string, name = workspace_id): ProjectRepo => ({
	workspace_id,
	name,
	position: 0,
	revision: 1,
	files: 1,
	bytes: 10,
	base_kind: 'upload',
});

describe('line model and line-range selection', () => {
	it('splits and joins lines like the backend split_lines/join_lines', () => {
		expect(splitTextLines('')).toEqual({ lines: [], trailingNewline: false });
		expect(splitTextLines('a\nb\n')).toEqual({ lines: ['a', 'b'], trailingNewline: true });
		expect(splitTextLines('a\nb')).toEqual({ lines: ['a', 'b'], trailingNewline: false });
		expect(splitTextLines('\n')).toEqual({ lines: [''], trailingNewline: true });
		expect(joinTextLines(['a', 'b'], true)).toBe('a\nb\n');
		expect(joinTextLines(['a', 'b'], false)).toBe('a\nb');
		expect(joinTextLines([], true)).toBe('');
	});

	it('locates the exact segment of a 1-based inclusive line range', () => {
		expect(lineRangeSegment('a\nb\nc\n', 2, 2)).toBe('b\n');
		expect(lineRangeSegment('a\nb\nc', 2, 2)).toBe('b\n');
		expect(lineRangeSegment('a\nb\nc', 3, 3)).toBe('c');
		expect(lineRangeSegment('a\nb\nc\n', 3, 3)).toBe('c\n');
		expect(lineRangeSegment('a\nb\nc\n', 1, 2)).toBe('a\nb\n');
		expect(lineRangeSegment('a\nb\nc\n', 4, 4)).toBe('');
	});

	it('builds replacement segments that preserve the selected trailing newline', () => {
		expect(replacementSegment('x', 'b\n')).toBe('x\n');
		expect(replacementSegment('x\ny', 'b\n')).toBe('x\ny\n');
		expect(replacementSegment('', 'b\n')).toBe('');
		expect(replacementSegment('x', 'c')).toBe('x');
		expect(replacementSegment('\n', 'b\n')).toBe('\n');
	});

	it('replaces a selected line range and keeps byte offsets consistent', () => {
		expect(replaceLineRange('a\nb\nc\n', 2, 2, 'X')).toBe('a\nX\nc\n');
		expect(replaceLineRange('a\nb\nc\n', 2, 2, '')).toBe('a\nc\n');
		expect(replaceLineRange('a\nb\nc\n', 1, 3, 'only')).toBe('only\n');
		expect(replaceLineRange('a\nb', 2, 2, 'x\ny')).toBe('a\nx\ny');
		// Replacing the unterminated last line leaves the preceding newline intact.
		expect(replaceLineRange('a\nb', 2, 2, '')).toBe('a\n');
	});

	it('validates line ranges with user-facing errors', () => {
		expect(validateLineRange(5, 1, 5)).toBeNull();
		expect(validateLineRange(0, 1, 1)).toContain('file is empty');
		expect(validateLineRange(5, 0, 1)).toContain('start at 1');
		expect(validateLineRange(5, 4, 2)).toContain('start line');
		expect(validateLineRange(5, 1, 6)).toContain('5 lines');
		expect(validateLineRange(5, 1.5, 2)).toContain('whole numbers');
	});

	it('validates workspace paths like validate_path in src/workspace.rs', () => {
		expect(validateWorkspacePath('src/lib.rs')).toBeNull();
		expect(validateWorkspacePath('a b/c.txt')).toBeNull();
		for (const bad of ['', '/abs', 'a/', 'a\\b', 'a//b', 'a/../b', 'a/./b', './a', 'a\0b']) {
			expect(validateWorkspacePath(bad), JSON.stringify(bad)).not.toBeNull();
		}
		expect(validateWorkspacePath('x'.repeat(513))).toContain('512');
		expect(validateWorkspacePath('x'.repeat(512))).toBeNull();
	});
});

describe('tree flattening, filtering and path lookup', () => {
	const entries: TreeEntry[] = [
		entry('README.md'),
		entry('src/lib/api.ts'),
		entry('src/lib/files.ts'),
		entry('src/main.ts'),
		entry('src/assets/logo.png', { binary: true }),
		entry('tests/unit/a.test.ts'),
	];

	it('lists collapsed directories before files at each level', () => {
		const rows = treeRows(entries, new Set());
		expect(rows.map((r) => `${r.kind}:${r.path}`)).toEqual(['dir:src', 'dir:tests', 'file:README.md']);
		expect(rows[0]?.childCount).toBe(4);
		expect(rows[1]?.childCount).toBe(1);
		expect(rows[2]?.depth).toBe(0);
	});

	it('expands only directories in the expanded set', () => {
		const rows = treeRows(entries, new Set(['src']));
		expect(rows.map((r) => r.path)).toEqual([
			'src',
			'src/assets',
			'src/lib',
			'src/main.ts',
			'tests',
			'README.md',
		]);
		expect(rows.find((r) => r.path === 'src/assets')?.depth).toBe(1);
		expect(rows.find((r) => r.path === 'src/lib')?.childCount).toBe(2);

		const deeper = treeRows(entries, new Set(['src', 'src/lib']));
		expect(deeper.map((r) => r.path)).toEqual([
			'src',
			'src/assets',
			'src/lib',
			'src/lib/api.ts',
			'src/lib/files.ts',
			'src/main.ts',
			'tests',
			'README.md',
		]);
		expect(deeper.find((r) => r.path === 'src/lib/files.ts')?.name).toBe('files.ts');
	});

	it('filters paths case-insensitively as a flat list', () => {
		expect(filterTreeEntries(entries, 'LIB').map((e) => e.path)).toEqual([
			'src/lib/api.ts',
			'src/lib/files.ts',
		]);
		expect(filterTreeEntries(entries, '   ').length).toBe(entries.length);
		const rows = treeRows(entries, new Set(), 'lib');
		expect(rows.map((r) => r.kind)).toEqual(['file', 'file']);
		expect(rows.map((r) => r.name)).toEqual(['src/lib/api.ts', 'src/lib/files.ts']);
	});

	it('distinguishes files, directory prefixes and missing paths', () => {
		expect(pathKind(entries, 'src/lib/api.ts')).toBe('file');
		expect(pathKind(entries, 'src/lib')).toBe('dir');
		expect(pathKind(entries, 'src/nope')).toBe('missing');
		expect(descendantCount(entries, 'src')).toBe(4);
		expect(descendantCount(entries, 'src/lib')).toBe(2);
		expect(descendantCount(entries, 'src/main.ts')).toBe(0);
	});
});

describe('diff preview and strict patch generation', () => {
	it('diffs line arrays with prefix/suffix trimming and LCS', () => {
		const ops = diffLineArrays(['a', 'b', 'c'], ['a', 'X', 'c']);
		expect(ops).toEqual([
			{ tag: 'equal', text: 'a' },
			{ tag: 'delete', text: 'b' },
			{ tag: 'insert', text: 'X' },
			{ tag: 'equal', text: 'c' },
		]);
	});

	it('generates a unified diff with headers, hunk header and counts', () => {
		const result = unifiedDiffFromTexts('src/a.ts', 'a\nb\nc\n', 'a\nX\nc\n');
		expect(result.changed).toBe(true);
		expect(result.hunks).toBe(1);
		expect(result.insertions).toBe(1);
		expect(result.deletions).toBe(1);
		expect(result.diff.split('\n').slice(0, 9)).toEqual([
			'--- a/src/a.ts',
			'+++ b/src/a.ts',
			'@@ -1,3 +1,3 @@',
			' a',
			'-b',
			'+X',
			' c',
			'',
		]);
	});

	it('splits distant changes into separate hunks and honours the context radius', () => {
		const before = Array.from({ length: 10 }, (_, i) => `l${i + 1}`).join('\n') + '\n';
		const lines = Array.from({ length: 10 }, (_, i) => `l${i + 1}`);
		lines[1] = 'X';
		lines[8] = 'Y';
		const after = `${lines.join('\n')}\n`;
		const result = unifiedDiffFromTexts('f.txt', before, after, 1);
		expect(result.hunks).toBe(2);
		const hunks = result.diff.split('\n').filter((line) => line.startsWith('@@'));
		expect(hunks).toEqual(['@@ -1,3 +1,3 @@', '@@ -8,3 +8,3 @@']);
	});

	it('returns no diff when the text is unchanged', () => {
		const result = unifiedDiffFromTexts('f.txt', 'a\nb\n', 'a\nb\n');
		expect(result.changed).toBe(false);
		expect(result.diff).toBe('');
		expect(result.hunks).toBe(0);
	});

	it('marks a missing trailing newline on the new side with the backend marker', () => {
		const result = unifiedDiffFromTexts('a.txt', 'a\nb\n', 'a\nb');
		expect(result.changed).toBe(true);
		expect(result.diff).toContain('@@ -1,2 +1,2 @@');
		expect(result.diff).toContain(' b\n\\ No newline at end of file');
	});

	it('marks an old-side last line deletion when the old file lacked a trailing newline', () => {
		const result = unifiedDiffFromTexts('a.txt', 'a\nb', 'a\nx');
		expect(result.diff.split('\n')).toEqual([
			'--- a/a.txt',
			'+++ b/a.txt',
			'@@ -1,2 +1,2 @@',
			' a',
			'-b',
			'\\ No newline at end of file',
			'+x',
			'\\ No newline at end of file',
			'',
		]);
	});

	it('counts non-overlapping occurrences like Rust str::matches', () => {
		expect(countOccurrences('aaaa', 'aa')).toBe(2);
		expect(countOccurrences('abcabc', 'bc')).toBe(2);
		expect(countOccurrences('abc', '')).toBe(0);
		expect(countOccurrences('abc', 'z')).toBe(0);
	});
});

describe('selection edit op construction', () => {
	const source = [
		'function add(a: number, b: number) {',
		'\treturn a + b;',
		'}',
		'',
		'function sub(a: number, b: number) {',
		'\treturn a - b;',
		'}',
		'',
	].join('\n');

	it('builds a unique Edit anchor with exact old and new text in auto mode', () => {
		const build = buildSelectionEdit({
			path: 'src/math.ts',
			originalText: source,
			startLine: 2,
			endLine: 2,
			replacementText: '\treturn a + b + 0;',
		});
		expect(build.ok).toBe(true);
		expect(build.modeUsed).toBe('edit');
		expect(build.op).toEqual({
			op: 'edit',
			path: 'src/math.ts',
			old_text: '\treturn a + b;\n',
			new_text: '\treturn a + b + 0;\n',
			replace_all: false,
		});
		expect(build.newText).toContain('\treturn a + b + 0;\n');
		expect(build.diff).toContain('--- a/src/math.ts');
		expect(build.diff).toContain('+++ b/src/math.ts');
		expect(build.diff).toContain('-\treturn a + b;');
		expect(build.diff).toContain('+\treturn a + b + 0;');
	});

	it('falls back to a Patch when the selected text is not unique, and Edit mode refuses', () => {
		const repeated = 'x = 1\nx = 1\ny = 2\n';
		const auto = buildSelectionEdit({
			path: 'dup.py',
			originalText: repeated,
			startLine: 1,
			endLine: 1,
			replacementText: 'x = 2',
		});
		expect(auto.ok).toBe(true);
		expect(auto.modeUsed).toBe('patch');
		expect(auto.op?.op).toBe('patch');
		if (auto.op?.op === 'patch') {
			expect(auto.op.diff).toContain('--- a/dup.py');
			expect(auto.op.diff).toContain('-x = 1');
			expect(auto.op.diff).toContain('+x = 2');
		}
		const forced = buildSelectionEdit({
			path: 'dup.py',
			originalText: repeated,
			startLine: 1,
			endLine: 1,
			replacementText: 'x = 2',
			mode: 'edit',
		});
		expect(forced.ok).toBe(false);
		expect(forced.errors[0]).toContain('matches 2 times');
		expect(forced.op).toBeNull();
	});

	it('builds a Patch for a symbol line range and supports multi-line replacement', () => {
		const build = buildSelectionEdit({
			path: 'src/math.ts',
			originalText: source,
			startLine: 5,
			endLine: 7,
			replacementText: 'function sub(a: number, b: number) {\n\treturn a - b - 0;\n}',
			mode: 'patch',
		});
		expect(build.ok).toBe(true);
		expect(build.modeUsed).toBe('patch');
		expect(build.op?.op).toBe('patch');
		if (build.op?.op === 'patch') {
			expect(build.op.diff).toContain('@@ -3,5 +3,5 @@');
			expect(build.op.diff).toContain('-\treturn a - b;');
			expect(build.op.diff).toContain('+\treturn a - b - 0;');
		}
		expect(build.newText.endsWith('}\n')).toBe(true);
		expect(build.newText).toContain('function sub(a: number, b: number) {\n\treturn a - b - 0;\n}\n');
	});

	it('emits no-newline markers for a patch over an unterminated last line', () => {
		const build = buildSelectionEdit({
			path: 'a.txt',
			originalText: 'a\nb',
			startLine: 2,
			endLine: 2,
			replacementText: 'x',
		});
		expect(build.ok).toBe(true);
		expect(build.modeUsed).toBe('edit');
		expect(build.newText).toBe('a\nx');
		const patch = buildSelectionEdit({
			path: 'a.txt',
			originalText: 'a\nb',
			startLine: 2,
			endLine: 2,
			replacementText: 'x',
			mode: 'patch',
		});
		expect(patch.ok).toBe(true);
		expect(patch.modeUsed).toBe('patch');
		if (patch.op?.op === 'patch') {
			expect(patch.op.diff).toContain('@@ -1,2 +1,2 @@');
			expect(patch.op.diff.match(/\\ No newline at end of file/g)?.length).toBe(2);
		}
	});

	it('reports no change, bad ranges, empty files and invalid paths', () => {
		const same = buildSelectionEdit({
			path: 'src/math.ts',
			originalText: source,
			startLine: 2,
			endLine: 2,
			replacementText: '\treturn a + b;',
		});
		expect(same.ok).toBe(false);
		expect(same.errors[0]).toContain('No change');

		const badRange = buildSelectionEdit({
			path: 'src/math.ts',
			originalText: source,
			startLine: 4,
			endLine: 2,
			replacementText: 'x',
		});
		expect(badRange.ok).toBe(false);
		expect(badRange.errors[0]).toContain('start line');

		const empty = buildSelectionEdit({
			path: 'empty.txt',
			originalText: '',
			startLine: 1,
			endLine: 1,
			replacementText: 'x',
		});
		expect(empty.ok).toBe(false);
		expect(empty.errors[0]).toContain('empty');

		const badPath = buildSelectionEdit({
			path: '/abs.txt',
			originalText: 'a\n',
			startLine: 1,
			endLine: 1,
			replacementText: 'b',
		});
		expect(badPath.ok).toBe(false);
		expect(badPath.errors[0]).toContain('relative path');
	});
});

describe('whole-file edit ops and upload encoding', () => {
	it('builds write, delete, copy and move ops with exact shapes', () => {
		expect(buildWriteTextOp('src/new.ts', 'hello')).toEqual({
			ok: true,
			errors: [],
			op: { op: 'write', path: 'src/new.ts', text: 'hello' },
		});
		expect(buildWriteBase64Op('assets/a.bin', 'AAECAw==')).toEqual({
			ok: true,
			errors: [],
			op: { op: 'write', path: 'assets/a.bin', base64: 'AAECAw==' },
		});
		expect(buildWriteBase64Op('run.sh', 'aGk=', true)).toEqual({
			ok: true,
			errors: [],
			op: { op: 'write', path: 'run.sh', base64: 'aGk=', executable: true },
		});
		expect(buildDeleteOp('old.ts').op).toEqual({ op: 'delete', path: 'old.ts' });
		expect(buildCopyOp('a.ts', 'b.ts').op).toEqual({ op: 'copy', from: 'a.ts', to: 'b.ts' });
		expect(buildMoveOp('a.ts', 'b.ts').op).toEqual({ op: 'move', from: 'a.ts', to: 'b.ts' });
	});

	it('rejects invalid paths and identical copy/move source and destination', () => {
		expect(buildWriteTextOp('../x', 'x').ok).toBe(false);
		expect(buildDeleteOp('').ok).toBe(false);
		const same = buildCopyOp('a.ts', 'a.ts');
		expect(same.ok).toBe(false);
		expect(same.errors[0]).toContain('same path');
		expect(buildMoveOp('a.ts', '/b.ts').errors[0]).toContain('Destination');
	});

	it('base64-encodes bytes without browser dependencies', () => {
		expect(bytesToBase64(new Uint8Array([]))).toBe('');
		expect(bytesToBase64(new Uint8Array([104, 105]))).toBe('aGk=');
		expect(bytesToBase64(new Uint8Array([0, 1, 2, 3]))).toBe('AAECAw==');
		expect(bytesToBase64(new Uint8Array([255]))).toBe('/w==');
	});

	it('detects binary bytes like is_binary (NUL or invalid UTF-8)', () => {
		expect(isProbablyBinary(new TextEncoder().encode('hello\n'))).toBe(false);
		expect(isProbablyBinary(new Uint8Array([]))).toBe(false);
		expect(isProbablyBinary(new Uint8Array([104, 0, 105]))).toBe(true);
		expect(isProbablyBinary(new Uint8Array([0xff, 0xfe]))).toBe(true);
	});

	it('encodes uploads as text or base64 and enforces the 32 MiB file cap', () => {
		const text = encodeUploadOp('notes.txt', new TextEncoder().encode('hi\n'));
		expect(text.ok).toBe(true);
		expect(text.binary).toBe(false);
		expect(text.op).toEqual({ op: 'write', path: 'notes.txt', text: 'hi\n' });

		const binary = encodeUploadOp('img.bin', new Uint8Array([0, 1, 2, 3]));
		expect(binary.ok).toBe(true);
		expect(binary.binary).toBe(true);
		expect(binary.op).toEqual({ op: 'write', path: 'img.bin', base64: 'AAECAw==' });

		const tooBig = encodeUploadOp('big.bin', new Uint8Array(MAX_WORKSPACE_FILE_BYTES + 1));
		expect(tooBig.ok).toBe(false);
		expect(tooBig.errors[0]).toContain('single-file cap');
		expect(encodeUploadOp('/bad', new Uint8Array([1])).ok).toBe(false);
	});
});

describe('request payload builders for workspace routes', () => {
	it('omits unset optional fields so deny_unknown_fields request structs parse', () => {
		expect(buildTreeRequest('ws-1')).toEqual({ id: 'ws-1' });
		expect(
			buildTreeRequest('ws-1', {
				prefix: 'src',
				include: [],
				exclude: ['*.md'],
				after: 'src/z.ts',
				limit: 500,
			}),
		).toEqual({
			id: 'ws-1',
			prefix: 'src',
			exclude: ['*.md'],
			after: 'src/z.ts',
			limit: 500,
		});
		expect(buildSearchRequest('ws-1', 'foo')).toEqual({ id: 'ws-1', pattern: 'foo' });
		expect(
			buildSearchRequest('ws-1', 'foo', {
				regex: true,
				caseSensitive: false,
				contextLines: 2,
				maxResults: 25,
				include: [],
				pathPrefix: 'src',
			}),
		).toEqual({
			id: 'ws-1',
			pattern: 'foo',
			regex: true,
			case_sensitive: false,
			context_lines: 2,
			max_results: 25,
			path_prefix: 'src',
		});
		expect(buildDiffRequest('ws-1')).toEqual({ id: 'ws-1' });
		expect(buildDiffRequest('ws-1', ['a.ts'])).toEqual({ id: 'ws-1', paths: ['a.ts'] });
	});

	it('builds apply requests with expected_revision only when known', () => {
		const op = { op: 'delete' as const, path: 'a.ts' };
		expect(buildApplyRequest('ws-1', 5, [op])).toEqual({
			id: 'ws-1',
			expected_revision: 5,
			ops: [op],
		});
		expect(buildApplyRequest('ws-1', null, [op])).toEqual({ id: 'ws-1', ops: [op] });
		expect(buildApplyRequest('ws-1', 0, [op])).toEqual({
			id: 'ws-1',
			expected_revision: 0,
			ops: [op],
		});
	});

	it('builds revisions, checkpoint and restore payloads', () => {
		expect(buildRevisionsRequest('ws-1')).toEqual({ id: 'ws-1' });
		expect(buildRevisionsRequest('ws-1', { limit: 50, after: 10 })).toEqual({
			id: 'ws-1',
			limit: 50,
			after: 10,
		});
		expect(buildRevisionsRequest('ws-1', { after: 0 })).toEqual({ id: 'ws-1', after: 0 });

		expect(validateCheckpointLabel('  before refactor  ')).toBeNull();
		expect(validateCheckpointLabel('   ')).toContain('required');
		expect(validateCheckpointLabel('x'.repeat(201))).toContain('200');
		expect(validateCheckpointLabel('bad\u0007label')).toContain('control');
		expect(buildCheckpointRequest('ws-1', '  before refactor  ')).toEqual({
			ok: true,
			errors: [],
			request: { id: 'ws-1', label: 'before refactor' },
		});
		expect(buildCheckpointRequest('ws-1', 'label', 3)).toEqual({
			ok: true,
			errors: [],
			request: { id: 'ws-1', label: 'label', revision: 3 },
		});
		expect(buildCheckpointRequest('ws-1', '   ').ok).toBe(false);

		expect(buildRestoreRequest('ws-1', { revision: 2, expectedRevision: 5, paths: [] })).toEqual({
			ok: true,
			errors: [],
			request: { id: 'ws-1', expected_revision: 5, revision: 2 },
		});
		expect(buildRestoreRequest('ws-1').request).toEqual({ id: 'ws-1' });
		expect(buildRestoreRequest('ws-1', { paths: ['a.ts'] }).request).toEqual({
			id: 'ws-1',
			paths: ['a.ts'],
		});
		expect(buildRestoreRequest('ws-1', { revision: -1 }).ok).toBe(false);
		expect(buildRestoreRequest('ws-1', { paths: ['/abs'] }).ok).toBe(false);
	});
});

describe('deep-link URLs, workspace selection and apply errors', () => {
	it('builds files deep-link URLs with workspace and path query params', () => {
		expect(filesUrl('p-1', 'ws-1', 'src/a b.ts')).toBe(
			'/projects/p-1/files?workspace=ws-1&path=src%2Fa%20b.ts',
		);
		expect(filesUrl('p-1', 'ws-1', null)).toBe('/projects/p-1/files?workspace=ws-1');
		expect(filesUrl('p 1/x', null, 'a.ts')).toBe('/projects/p%201%2Fx/files');
	});

	it('selects the requested workspace when it belongs to the project, else the first repo', () => {
		const repos = [repo('ws-1', 'api'), repo('ws-2', 'web')];
		expect(selectInitialWorkspace(repos, 'ws-2')).toBe('ws-2');
		expect(selectInitialWorkspace(repos, 'ws-unknown')).toBe('ws-1');
		expect(selectInitialWorkspace(repos, null)).toBe('ws-1');
		expect(selectInitialWorkspace([], 'ws-1')).toBeNull();
	});

	it('describes revision conflicts, edit conflicts and patch rejections clearly', () => {
		const conflict = describeApplyError(
			new ApiError(409, 'revision_conflict', 'workspace ws-1 is at revision 7, not the expected 5', false, {
				current_revision: 7,
			}),
			5,
		);
		expect(conflict.conflict).toBe(true);
		expect(conflict.currentRevision).toBe(7);
		expect(conflict.message).toContain('Revision conflict');
		expect(conflict.message).toContain('r7');
		expect(conflict.message).toContain('r5');
		expect(conflict.message).toContain('Nothing was applied');

		const edit = describeApplyError(new ApiError(409, 'edit_conflict', 'old_text matches 2 times'), 5);
		expect(edit.conflict).toBe(false);
		expect(edit.message).toContain('Edit conflict');
		expect(edit.message).toContain('reload the file');

		const patch = describeApplyError(new ApiError(409, 'patch_invalid', 'hunk mismatch'), 5);
		expect(patch.message).toContain('Patch rejected');

		const other = describeApplyError(new ApiError(500, 'database', 'database unavailable'), 5);
		expect(other.message).toBe('database unavailable');

		const thrown = describeApplyError(new Error('network down'), null);
		expect(thrown.message).toBe('network down');
		expect(describeApplyError('weird', null).message).toContain('Could not apply');
	});
});

describe('revision comparison, blob and directory op support', () => {
	const rev = (revision: number, label?: string): WorkspaceRevision => ({
		revision,
		label,
		cause: revision === 0 ? 'base' : 'apply',
		files: 1,
		bytes: 10,
		created_at: '2026-12-01T00:00:00Z',
	});

	it('parses non-negative integers and splits exact path filters', () => {
		expect(parseNonNegativeInt('0')).toBe(0);
		expect(parseNonNegativeInt(' 12 ')).toBe(12);
		expect(parseNonNegativeInt(7)).toBe(7);
		for (const bad of ['', '   ', '-1', '1.5', 'abc', '1e3', null, undefined, Number.NaN, -2]) {
			expect(parseNonNegativeInt(bad), String(bad)).toBeNull();
		}
		expect(splitPathList('a.ts, b.ts\n\n c.ts ,')).toEqual(['a.ts', 'b.ts', 'c.ts']);
		expect(splitPathList('   ')).toEqual([]);
	});

	it('builds the POST /api/git/diff revisions request with exact fields', () => {
		expect(buildRevisionDiffRequest('ws-1', 2, 5)).toEqual({
			ok: true,
			errors: [],
			request: {
				workspace_id: 'ws-1',
				mode: 'revisions',
				from_revision: 2,
				to_revision: 5,
			},
		});
		expect(buildRevisionDiffRequest('ws-1', '0', ' 3 ', ['src/a.ts', 'src/a.ts'])).toEqual({
			ok: true,
			errors: [],
			request: {
				workspace_id: 'ws-1',
				mode: 'revisions',
				from_revision: 0,
				to_revision: 3,
				paths: ['src/a.ts'],
			},
		});
		const bad = buildRevisionDiffRequest('', 'x', -1, ['../escape']);
		expect(bad.ok).toBe(false);
		expect(bad.request).toBeNull();
		expect(bad.errors.join(' ')).toContain('workspace');
		expect(bad.errors.join(' ')).toContain('from side');
		expect(bad.errors.join(' ')).toContain('to side');
		expect(bad.errors.join(' ')).toContain('Path filter');
	});

	it('defaults the comparison pair to the previous revision against current', () => {
		const revisions = [rev(0), rev(2, 'before refactor'), rev(5)];
		expect(defaultRevisionPair(revisions, 5)).toEqual({ from: 2, to: 5 });
		expect(defaultRevisionPair(revisions, 2)).toEqual({ from: 0, to: 2 });
		expect(defaultRevisionPair(revisions, 9)).toEqual({ from: 5, to: 9 });
		expect(defaultRevisionPair(revisions, 0)).toEqual({ from: 0, to: 0 });
		expect(defaultRevisionPair(revisions, null)).toEqual({ from: 2, to: 5 });
		expect(defaultRevisionPair([], 0)).toEqual({ from: 0, to: 0 });
	});

	it('anchors the revision tail window and avoids a stale predecessor when truncated', () => {
		expect(latestRevisionsAfter(450, 200)).toBe(250);
		// At the exact boundary the cursor must be 0 so currentRevision itself is included.
		expect(latestRevisionsAfter(200, 200)).toBe(0);
		expect(latestRevisionsAfter(199, 200)).toBeUndefined();
		expect(latestRevisionsAfter(5, 200)).toBeUndefined();
		expect(latestRevisionsAfter(null, 200)).toBeUndefined();
		expect(latestRevisionsAfter(-1, 200)).toBeUndefined();
		expect(latestRevisionsAfter(450, 0)).toBeUndefined();

		const oldestSlice = Array.from({ length: 200 }, (_, index) => rev(index));
		// Truncated list stops at r199 while the workspace is at r450: compare r449 -> r450, not r199 -> r450.
		expect(defaultRevisionPair(oldestSlice, 450, { truncated: true })).toEqual({ from: 449, to: 450 });
		expect(defaultRevisionPair(oldestSlice, 450)).toEqual({ from: 199, to: 450 });
		expect(defaultRevisionPair([rev(0), rev(1), rev(2)], 5, { truncated: true })).toEqual({
			from: 4,
			to: 5,
		});
	});

	it('computes older-page cursors for the ascending revision API', () => {
		expect(HISTORY_REVISION_PAGE_LIMIT).toBe(50);
		expect(olderRevisionsAfter(401, 50)).toBe(350);
		expect(olderRevisionsAfter(51, 50)).toBe(0);
		expect(olderRevisionsAfter(50, 50)).toBeUndefined();
		expect(olderRevisionsAfter(30, 50)).toBeUndefined();
		expect(olderRevisionsAfter(0, 50)).toBeUndefined();
		expect(olderRevisionsAfter(-1, 50)).toBeUndefined();
		expect(olderRevisionsAfter(100, 0)).toBeUndefined();
	});

	it('builds blob requests and validates path, offset and chunk length', () => {
		expect(buildBlobRequest('ws-1', 'assets/logo.png')).toEqual({
			ok: true,
			errors: [],
			request: { id: 'ws-1', path: 'assets/logo.png' },
		});
		expect(buildBlobRequest('ws-1', 'a.bin', { offset: '512', length: 1024 })).toEqual({
			ok: true,
			errors: [],
			request: { id: 'ws-1', path: 'a.bin', offset: 512, length: 1024 },
		});
		expect(buildBlobRequest('ws-1', 'a.bin', { offset: 0, length: '' }).request).toEqual({
			id: 'ws-1',
			path: 'a.bin',
			offset: 0,
		});
		const bad = buildBlobRequest('ws-1', '../x', { offset: '-1', length: '0' });
		expect(bad.ok).toBe(false);
		expect(bad.request).toBeNull();
		expect(bad.errors.join(' ')).toContain('Path');
		expect(bad.errors.join(' ')).toContain('Offset');
		expect(bad.errors.join(' ')).toContain('Chunk length');
		const tooLong = buildBlobRequest('ws-1', 'a.bin', { length: MAX_WORKSPACE_FILE_BYTES + 1 });
		expect(tooLong.ok).toBe(false);
		expect(tooLong.errors[0]).toContain('at most');
		expect(buildBlobRequest('', 'a.bin').ok).toBe(false);

		expect(buildBlobRequest('ws-1', 'a.bin', { offset: 0, revision: 2 }).request).toEqual({
			id: 'ws-1',
			path: 'a.bin',
			offset: 0,
			revision: 2,
		});
		expect(buildBlobRequest('ws-1', 'a.bin', { revision: '0' }).request).toEqual({
			id: 'ws-1',
			path: 'a.bin',
			revision: 0,
		});
		expect(buildBlobRequest('ws-1', 'a.bin', { revision: '' }).request).toEqual({
			id: 'ws-1',
			path: 'a.bin',
		});
		const badRevision = buildBlobRequest('ws-1', 'a.bin', { revision: '-1' });
		expect(badRevision.ok).toBe(false);
		expect(badRevision.request).toBeNull();
		expect(badRevision.errors.join(' ')).toContain('Revision');

		expect(buildReadRequest('ws-1', 'src/a.ts')).toEqual({ id: 'ws-1', path: 'src/a.ts' });
		expect(buildReadRequest('ws-1', 'src/a.ts', 2)).toEqual({
			id: 'ws-1',
			path: 'src/a.ts',
			revision: 2,
		});
	});

	it('builds mkdir, gzip+base64, executable and ancestor checks', () => {
		expect(buildMkdirOp('src/new')).toEqual({
			ok: true,
			errors: [],
			op: { op: 'mkdir', path: 'src/new' },
		});
		expect(buildMkdirOp('../x').ok).toBe(false);
		expect(buildWriteTextOp('run.sh', '#!/bin/sh\n', true).op).toEqual({
			op: 'write',
			path: 'run.sh',
			text: '#!/bin/sh\n',
			executable: true,
		});
		expect(buildWriteTextOp('run.sh', '#!/bin/sh\n', false).op).toEqual({
			op: 'write',
			path: 'run.sh',
			text: '#!/bin/sh\n',
		});
		expect(buildWriteGzipBase64Op('data.bin', 'H4sI', true)).toEqual({
			ok: true,
			errors: [],
			op: {
				op: 'write',
				path: 'data.bin',
				base64: 'H4sI',
				encoding: 'gzip+base64',
				executable: true,
			},
		});
		const tree: TreeEntry[] = [entry('src/a.ts'), entry('docs/readme.md')];
		expect(findBlockingFileAncestor(tree, 'src/a.ts/sub')).toBe('src/a.ts');
		expect(findBlockingFileAncestor(tree, 'src/b/c.ts')).toBeNull();
		expect(findBlockingFileAncestor(tree, 'src')).toBeNull();
	});

	it('encodes base64 uploads, executable bits and gzip+base64 payloads', async () => {
		const textBytes = new TextEncoder().encode('hi\n');
		expect(encodeUploadOp('a.txt', textBytes, { encoding: 'base64' }).op).toEqual({
			op: 'write',
			path: 'a.txt',
			base64: 'aGkK',
		});
		expect(encodeUploadOp('a.txt', textBytes, { encoding: 'base64', executable: true }).op).toEqual({
			op: 'write',
			path: 'a.txt',
			base64: 'aGkK',
			executable: true,
		});
		expect(encodeUploadOp('a.txt', textBytes, { encoding: 'auto' }).encoding).toBe('utf-8');
		expect(encodeUploadOp('a.bin', new Uint8Array([0, 1])).encoding).toBe('base64');

		const gzip = await encodeUploadGzipOp('a.txt', textBytes, { executable: true });
		if (typeof globalThis.CompressionStream !== 'function') {
			expect(gzip.ok).toBe(false);
			expect(gzip.errors[0]).toContain('CompressionStream');
		} else {
			expect(gzip.ok).toBe(true);
			expect(gzip.encoding).toBe('gzip+base64');
			if (gzip.op?.op === 'write') {
				expect(gzip.op.encoding).toBe('gzip+base64');
				expect(gzip.op.executable).toBe(true);
				const compressed = base64ToBytes(gzip.op.base64 ?? '');
				expect(compressed?.[0]).toBe(0x1f);
				expect(compressed?.[1]).toBe(0x8b);
			}
		}
		const tooBig = await encodeUploadGzipOp('big.bin', new Uint8Array(MAX_WORKSPACE_FILE_BYTES + 1));
		expect(tooBig.ok).toBe(false);
		expect(tooBig.errors[0]).toContain('single-file cap');
		expect((await encodeUploadGzipOp('/bad', textBytes)).ok).toBe(false);
	});

	it('decodes base64 strictly like the backend', () => {
		for (const bytes of [
			new Uint8Array([]),
			new Uint8Array([104, 105]),
			new Uint8Array([0, 1, 2, 3]),
			new Uint8Array([255, 254, 253, 252, 251]),
		]) {
			expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
		}
		expect(base64ToBytes('')).toEqual(new Uint8Array(0));
		expect(base64ToBytes('aGk=')).toEqual(new Uint8Array([104, 105]));
		expect(base64ToBytes('AAECAw==')).toEqual(new Uint8Array([0, 1, 2, 3]));
		for (const bad of ['aGk', 'aGk=x', 'a=lk', '!!!!', 'A===', 'AA=A']) {
			expect(base64ToBytes(bad), bad).toBeNull();
		}
	});

	it('concatenates bytes and previews blob text, binary and empty payloads', () => {
		expect(concatBytes([new Uint8Array([1, 2]), new Uint8Array([3])])).toEqual(new Uint8Array([1, 2, 3]));
		expect(concatBytes([])).toEqual(new Uint8Array(0));

		expect(describeBlobBytes(new Uint8Array(0))).toEqual({
			kind: 'empty',
			text: '',
			hex: '',
			bytes: 0,
			previewTruncated: false,
		});
		const text = describeBlobBytes(new TextEncoder().encode('hello\nworld\n'));
		expect(text.kind).toBe('text');
		expect(text.text).toBe('hello\nworld\n');
		expect(text.hex).toBe('');
		expect(text.previewTruncated).toBe(false);

		const binary = describeBlobBytes(new Uint8Array([0, 1, 255]));
		expect(binary.kind).toBe('binary');
		expect(binary.hex).toBe('00 01 ff');
		expect(binary.text).toBe('');
		expect(binary.previewTruncated).toBe(false);

		const textTruncated = describeBlobBytes(new TextEncoder().encode('abcdefghij'), {
			maxTextChars: 4,
		});
		expect(textTruncated.kind).toBe('text');
		expect(textTruncated.text).toContain('abcd');
		expect(textTruncated.text).toContain('preview truncated');
		expect(textTruncated.previewTruncated).toBe(true);

		const hexTruncated = describeBlobBytes(new Uint8Array([0, 1, 2, 3, 4]), { maxHexBytes: 2 });
		expect(hexTruncated.hex).toBe('00 01 …');
		expect(hexTruncated.previewTruncated).toBe(true);
	});

	it('classifies a path against a revision diff summary', () => {
		const summary = { added: ['new.ts'], modified: ['a.ts'], removed: ['old.ts'] };
		expect(diffPathStatus(summary, 'new.ts')).toBe('added');
		expect(diffPathStatus(summary, 'a.ts')).toBe('modified');
		expect(diffPathStatus(summary, 'old.ts')).toBe('removed');
		expect(diffPathStatus(summary, 'unchanged.ts')).toBe('unchanged');
	});

	it('describes path, limit, blob and revision diff errors clearly', () => {
		const path = describeApplyError(new ApiError(400, 'path_invalid', 'bad path'), 5);
		expect(path.message).toContain('Path rejected');
		const protectedPath = describeApplyError(new ApiError(409, 'path_protected', 'read-only root'), 5);
		expect(protectedPath.message).toContain('read-only');
		const tooLarge = describeApplyError(new ApiError(413, 'workspace_too_large', 'over cap'), 5);
		expect(tooLarge.message).toContain('Too large');
		expect(tooLarge.message).toContain('Nothing was applied');
		const invalid = describeApplyError(new ApiError(400, 'workspace_invalid', 'bad gzip'), 5);
		expect(invalid.message).toContain('Request rejected');
		expect(invalid.message).toContain('bad gzip');
		expect(describeApplyError(new ApiError(404, 'file_not_found', 'gone'), 5).message).toContain(
			'File not found',
		);
		expect(describeApplyError(new ApiError(404, 'workspace_not_found', 'no ws'), 5).message).toContain(
			'Workspace not found',
		);

		expect(describeBlobError(new ApiError(404, 'file_not_found', 'missing')).toString()).toContain(
			'File not found',
		);
		const blobMissingRevision = describeBlobError(
			new ApiError(404, 'revision_not_found', 'workspace ws has no revision 9'),
		);
		expect(blobMissingRevision).toContain('Revision not found');
		expect(blobMissingRevision).toContain('revision 0');
		expect(describeBlobError(new ApiError(400, 'workspace_invalid', 'bad offset'))).toContain('chunk length');
		expect(describeBlobError(new ApiError(400, 'path_invalid', 'bad'))).toContain('Path rejected');
		expect(describeBlobError(new Error('network down'))).toBe('network down');
		expect(describeBlobError('weird')).toContain('Could not read the blob');

		const missingRevision = describeRevisionDiffError(
			new ApiError(404, 'revision_not_found', 'workspace ws has no revision 9'),
		);
		expect(missingRevision).toContain('Revision not found');
		expect(missingRevision).toContain('revision 0');
		expect(describeRevisionDiffError(new ApiError(400, 'git_invalid', 'bad mode'))).toContain(
			'Comparison rejected',
		);
		expect(describeRevisionDiffError(new ApiError(400, 'path_invalid', 'bad path'))).toContain(
			'Path filter rejected',
		);
		expect(describeRevisionDiffError(new Error('timeout'))).toBe('timeout');
		expect(describeRevisionDiffError(123)).toContain('Could not compare');
	});
});
