import { tick } from 'svelte';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import FilesTree from '../../src/lib/projects/files-tree.svelte';
import FilesViewer from '../../src/lib/projects/files-viewer.svelte';
import FilesOps from '../../src/lib/projects/files-ops.svelte';
import type { ProjectRepo } from '../../src/lib/api/types';
import type { OutlineSymbol, ReadFile, TreeEntry } from '../../src/lib/projects/files-model';

afterEach(cleanup);

const repo: ProjectRepo = {
	workspace_id: 'ws-1',
	name: 'api',
	position: 0,
	revision: 2,
	files: 2,
	bytes: 20,
	base_kind: 'upload',
};

const entry = (path: string, overrides: Partial<TreeEntry> = {}): TreeEntry => ({
	path,
	bytes: 4,
	sha256: 'b'.repeat(64),
	binary: false,
	executable: false,
	symlink: false,
	mode: '100644',
	...overrides,
});

const entries: TreeEntry[] = [entry('README.md'), entry('src/a.ts'), entry('src/b.ts')];

const textFile: ReadFile = {
	path: 'src/a.ts',
	sha256: 'c'.repeat(64),
	size: 12,
	binary: false,
	executable: false,
	symlink: false,
	encoding: 'utf-8',
	text: 'const a = 1;\nconst b = 2;\nexport { a, b };\n',
	line_count: 3,
	start_line: 1,
	end_line: 3,
	truncated: false,
};

const symbol: OutlineSymbol = {
	name: 'a',
	kind: 'const',
	path: 'src/a.ts',
	start_line: 1,
	end_line: 1,
	signature: 'const a = 1;',
};

describe('FilesTree component', () => {
	it('renders the repo selector, expands directories and opens files', async () => {
		const onOpenFile = vi.fn();
		render(FilesTree, {
			repos: [repo],
			workspaceId: 'ws-1',
			entries,
			truncated: false,
			loading: false,
			error: null,
			selectedPath: null,
			onSelectWorkspace: vi.fn(),
			onOpenFile,
			onRefresh: vi.fn(),
		});
		const select = screen.getByLabelText('Repository / workspace') as HTMLSelectElement;
		expect(select.value).toBe('ws-1');
		expect(select.textContent).toContain('api');

		const text = document.body.textContent ?? '';
		expect(text).toContain('src/');
		expect(text).toContain('README.md');
		expect(text).not.toContain('a.ts');

		await fireEvent.click(screen.getByRole('button', { name: /src\// }));
		await tick();
		expect(document.body.textContent ?? '').toContain('a.ts');

		await fireEvent.click(screen.getByRole('button', { name: /a\.ts/ }));
		expect(onOpenFile).toHaveBeenCalledWith('src/a.ts');
	});
});

describe('FilesViewer selection edit preview', () => {
	it('selects a line, previews the diff and applies an Edit anchor op', async () => {
		const onApply = vi.fn(async () => true);
		render(FilesViewer, {
			file: textFile,
			path: 'src/a.ts',
			loading: false,
			error: null,
			symbols: [symbol],
			symbolsNotice: null,
			revision: 3,
			applying: false,
			focusLine: null,
			onApply,
			onReload: vi.fn(),
		});
		await tick();
		const lineButtons = [...document.querySelectorAll('button.code-line')];
		expect(lineButtons.length).toBe(3);

		// Click line 2 to select it.
		await fireEvent.click(lineButtons[1] as HTMLButtonElement);
		await tick();
		const replacement = screen.getByLabelText(
			'Replacement text for the selected lines',
		) as HTMLTextAreaElement;
		expect(replacement.value).toBe('const b = 2;');

		await fireEvent.input(replacement, { target: { value: 'const b = 200;' } });
		await tick();
		const diff = screen.getByTestId('unified-diff');
		expect(diff.textContent).toContain('-const b = 2;');
		expect(diff.textContent).toContain('+const b = 200;');
		expect(document.body.textContent ?? '').toContain('edit anchor');

		await fireEvent.click(screen.getByRole('button', { name: 'Apply to workspace' }));
		await tick();
		expect(onApply).toHaveBeenCalledTimes(1);
		const [ops, message] = onApply.mock.calls[0] as unknown as [Array<Record<string, unknown>>, string];
		expect(ops[0]).toEqual({
			op: 'edit',
			path: 'src/a.ts',
			old_text: 'const b = 2;\n',
			new_text: 'const b = 200;\n',
			replace_all: false,
		});
		expect(message).toContain('lines 2–2');
	});

	it('uses a symbol range from the outline', async () => {
		render(FilesViewer, {
			file: textFile,
			path: 'src/a.ts',
			loading: false,
			error: null,
			symbols: [symbol],
			symbolsNotice: null,
			revision: 3,
			applying: false,
			focusLine: null,
			onApply: vi.fn(async () => true),
			onReload: vi.fn(),
		});
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: /const a L1–1/ }));
		await tick();
		const start = screen.getByLabelText('Start line') as HTMLInputElement;
		const end = screen.getByLabelText('End line') as HTMLInputElement;
		expect(start.value).toBe('1');
		expect(end.value).toBe('1');
	});

	it('shows a binary file notice and disables editing', async () => {
		render(FilesViewer, {
			file: { ...textFile, binary: true, encoding: 'base64', text: undefined, data: 'AAAA' },
			path: 'img.png',
			loading: false,
			error: null,
			symbols: [],
			symbolsNotice: null,
			revision: 3,
			applying: false,
			focusLine: null,
			onApply: vi.fn(async () => true),
			onReload: vi.fn(),
		});
		await tick();
		expect(document.body.textContent ?? '').toContain('Binary file');
		expect(document.body.textContent ?? '').not.toContain('Apply to workspace');
	});
});

describe('FilesOps confirmations', () => {
	it('confirms delete with the exact path and applies a delete op', async () => {
		const onApply = vi.fn(async () => true);
		render(FilesOps, {
			workspaceId: 'ws-1',
			entries,
			currentPath: 'src/a.ts',
			pending: false,
			onApply,
		});
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		await tick();
		const pathInput = screen.getByLabelText('Path to delete (file or directory prefix)') as HTMLInputElement;
		expect(pathInput.value).toBe('src/a.ts');
		await fireEvent.click(screen.getByRole('button', { name: 'Delete…' }));
		await tick();
		expect(document.body.textContent ?? '').toContain('Exact target: src/a.ts');
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm delete' }));
		await tick();
		expect(onApply).toHaveBeenCalledWith([{ op: 'delete', path: 'src/a.ts' }], 'Deleted src/a.ts');
	});

	it('asks before overwriting an existing file with write-text', async () => {
		const onApply = vi.fn(async () => true);
		render(FilesOps, {
			workspaceId: 'ws-1',
			entries,
			currentPath: null,
			pending: false,
			onApply,
		});
		await tick();
		const pathInput = screen.getByLabelText('Target path') as HTMLInputElement;
		await fireEvent.input(pathInput, { target: { value: 'src/b.ts' } });
		const textArea = screen.getByLabelText('File text (UTF-8, written as-is)') as HTMLTextAreaElement;
		await fireEvent.input(textArea, { target: { value: 'replaced\n' } });
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Overwrite file…' }));
		await tick();
		expect(document.body.textContent ?? '').toContain('Overwrite src/b.ts?');
		expect(onApply).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm overwrite' }));
		await tick();
		expect(onApply).toHaveBeenCalledWith(
			[{ op: 'write', path: 'src/b.ts', text: 'replaced\n' }],
			'Wrote src/b.ts',
		);
	});
});

describe('FilesOps directory and executable support', () => {
	it('creates a directory through the mkdir tab and refuses existing directories', async () => {
		const onApply = vi.fn(async () => true);
		render(FilesOps, {
			workspaceId: 'ws-1',
			entries,
			currentPath: null,
			pending: false,
			onApply,
		});
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Create directory' }));
		await tick();
		const input = screen.getByLabelText('Directory path') as HTMLInputElement;

		await fireEvent.input(input, { target: { value: 'src' } });
		await tick();
		expect(document.body.textContent ?? '').toContain('already exists');

		await fireEvent.input(input, { target: { value: 'src/a.ts/sub' } });
		await tick();
		expect(document.body.textContent ?? '').toContain('Ancestor src/a.ts is a file');

		await fireEvent.input(input, { target: { value: 'src/newdir' } });
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Create directory…' }));
		await tick();
		expect(onApply).toHaveBeenCalledTimes(1);
		expect(onApply.mock.calls[0]).toEqual([
			[{ op: 'mkdir', path: 'src/newdir' }],
			'Validated directory path src/newdir (stored implicitly when a file is written beneath it)',
		]);
	});

	it('marks a written text file executable when the checkbox is checked', async () => {
		const onApply = vi.fn(async () => true);
		render(FilesOps, {
			workspaceId: 'ws-1',
			entries,
			currentPath: null,
			pending: false,
			onApply,
		});
		await tick();
		const pathInput = screen.getByLabelText('Target path') as HTMLInputElement;
		await fireEvent.input(pathInput, { target: { value: 'scripts/run.sh' } });
		const textArea = screen.getByLabelText('File text (UTF-8, written as-is)') as HTMLTextAreaElement;
		await fireEvent.input(textArea, { target: { value: '#!/bin/sh\necho hi\n' } });
		const exec = screen.getByLabelText('Mark file executable (mode 100755)') as HTMLInputElement;
		await fireEvent.click(exec);
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Write file' }));
		await tick();
		expect(onApply).toHaveBeenCalledWith(
			[
				{
					op: 'write',
					path: 'scripts/run.sh',
					text: '#!/bin/sh\necho hi\n',
					executable: true,
				},
			],
			'Wrote scripts/run.sh',
		);
	});

	it('offers upload encoding choices including gzip+base64', async () => {
		render(FilesOps, {
			workspaceId: 'ws-1',
			entries,
			currentPath: null,
			pending: false,
			onApply: vi.fn(async () => true),
		});
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Upload file' }));
		await tick();
		const select = screen.getByLabelText('Encoding') as HTMLSelectElement;
		expect([...select.options].map((option) => option.value)).toEqual(['auto', 'base64', 'gzip+base64']);
		expect(document.body.textContent ?? '').toContain('gzip+base64');
	});
});
