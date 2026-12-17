// @vitest-environment node
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { DEFAULT_FOLDER_EXCLUSIONS } from '../../src/lib/jobs/capabilities';
import {
	SourceError,
	buildTar,
	folderSelectionSummary,
	gzipStored,
	inlineTotalBytes,
	isExcludedPath,
	packFolder,
	parseExclusions,
	resolveGitSource,
	stripCommonRoot,
	validateArchiveBytes,
	validateArchivePrefix,
	validateArchiveSize,
	validateSourcePath,
	type ByteFile,
} from '../../src/lib/jobs/source-pack';
import type { NormalizedUploadLimits } from '../../src/lib/jobs/capabilities';

const LIMITS: NormalizedUploadLimits = {
	contentType: 'application/gzip',
	maxCompressedBytes: 32 * 1024 * 1024,
	maxExpandedBytes: 128 * 1024 * 1024,
	maxEntries: 100_000,
	maxFileBytes: 8 * 1024 * 1024,
};

function file(path: string, text: string): ByteFile {
	return { path, bytes: new TextEncoder().encode(text) };
}

interface TarEntry {
	name: string;
	content: string;
}

function parseTar(tar: Uint8Array): TarEntry[] {
	const decoder = new TextDecoder();
	const out: TarEntry[] = [];
	let offset = 0;
	while (offset + 512 <= tar.length) {
		const header = tar.subarray(offset, offset + 512);
		if (header.every((byte) => byte === 0)) break;
		const name = decoder.decode(header.subarray(0, 100)).replace(/\0.*$/, '');
		const prefix = decoder.decode(header.subarray(345, 500)).replace(/\0.*$/, '');
		const sizeText = decoder.decode(header.subarray(124, 136)).replace(/\0.*$/, '').trim();
		const size = Number.parseInt(sizeText || '0', 8);
		const type = String.fromCharCode(header[156] ?? 0x30);
		const fullName = prefix ? `${prefix}/${name}` : name;
		if (type === '0') {
			out.push({
				name: fullName,
				content: decoder.decode(tar.subarray(offset + 512, offset + 512 + size)),
			});
		}
		offset += 512 + Math.ceil(size / 512) * 512;
	}
	return out;
}

function unpack(bytes: Uint8Array): TarEntry[] {
	return parseTar(new Uint8Array(gunzipSync(bytes)));
}

async function expectSourceError(promise: Promise<unknown>, code: string) {
	await expect(promise).rejects.toBeInstanceOf(SourceError);
	await promise.then(
		() => {
			throw new Error('expected SourceError');
		},
		(err: SourceError) => {
			expect(err.code).toBe(code);
			expect(err.message.length).toBeGreaterThan(10);
		},
	);
}

describe('folder exclusions', () => {
	it('parses editable exclusion text into unique normalised patterns', () => {
		expect(parseExclusions('.git, node_modules  target\ndist ./build /caches/ .git')).toEqual([
			'.git',
			'node_modules',
			'target',
			'dist',
			'build',
			'caches',
		]);
		expect(parseExclusions('')).toEqual([]);
	});

	it('excludes path segments, leading paths and simple globs', () => {
		const exclusions = parseExclusions('.git, node_modules, *.min.js, src/generated, build');
		expect(isExcludedPath('.git/config', exclusions)).toBe(true);
		expect(isExcludedPath('packages/web/node_modules/x.js', exclusions)).toBe(true);
		expect(isExcludedPath('src/app.min.js', exclusions)).toBe(true);
		expect(isExcludedPath('src/generated/types.ts', exclusions)).toBe(true);
		expect(isExcludedPath('build/out.o', exclusions)).toBe(true);
		expect(isExcludedPath('src/app.ts', exclusions)).toBe(false);
		expect(isExcludedPath('src/rebuild/out.ts', exclusions)).toBe(false);
	});
});

describe('folder packing', () => {
	it('packs a deterministic sorted gzip tar and strips the enclosing folder root', async () => {
		const unsorted = [
			file('project/src/b.ts', 'export const b = 2;\n'),
			file('project/README.md', '# demo\n'),
			file('project/src/a.ts', 'export const a = 1;\n'),
		];
		const sorted = [unsorted[1]!, unsorted[2]!, unsorted[0]!];
		const first = await packFolder(unsorted, { exclusions: [], limits: LIMITS });
		const second = await packFolder(sorted, { exclusions: [], limits: LIMITS });
		expect(first.files).toBe(3);
		expect(first.manifest).toEqual(['README.md', 'src/a.ts', 'src/b.ts']);
		expect([...first.bytes.subarray(0, 3)]).toEqual([0x1f, 0x8b, 0x08]);
		expect([...first.bytes]).toEqual([...second.bytes]);
		const entries = unpack(first.bytes);
		expect(entries.map((entry) => entry.name)).toEqual(['README.md', 'src/a.ts', 'src/b.ts']);
		expect(entries.find((entry) => entry.name === 'src/a.ts')?.content).toBe('export const a = 1;\n');
		expect(first.expandedBytes).toBe(unsorted.reduce((sum, item) => sum + item.bytes.length, 0));
	});

	it('applies the default exclusions visibly and reports what was left out', async () => {
		const files = [
			file('repo/src/main.ts', 'export const main = 1;\n'),
			file('repo/.git/config', '[core]\n'),
			file('repo/node_modules/pkg/index.js', 'module.exports = {};\n'),
			file('repo/target/debug/app', 'bin'),
			file('repo/dist/out.js', 'out'),
			file('repo/build/out.js', 'out'),
			file('repo/.venv/bin/python', 'bin'),
			file('repo/vendor/lib.go', 'package lib'),
			file('repo/caches/cache.bin', 'cache'),
		];
		const exclusions = parseExclusions(DEFAULT_FOLDER_EXCLUSIONS.join(', '));
		const packed = await packFolder(files, { exclusions, limits: LIMITS });
		expect(packed.files).toBe(1);
		expect(packed.manifest).toEqual(['src/main.ts']);
		expect(packed.excluded).toEqual([
			'.git/config',
			'node_modules/pkg/index.js',
			'target/debug/app',
			'dist/out.js',
			'build/out.js',
			'.venv/bin/python',
			'vendor/lib.go',
			'caches/cache.bin',
		]);
	});

	it('supports long paths via ustar prefix/name splitting and utf-8 content', async () => {
		const longPath = `src/${'nested-directory/'.repeat(8)}file.ts`;
		const packed = await packFolder([file(`root/${longPath}`, 'const café = "✓";\n')], {
			exclusions: [],
			limits: LIMITS,
		});
		expect(packed.manifest).toEqual([longPath]);
		const entries = unpack(packed.bytes);
		expect(entries[0]?.name).toBe(longPath);
		expect(entries[0]?.content).toBe('const café = "✓";\n');
	});

	it('enforces entry, per-file, expanded and compressed limits before upload', async () => {
		await expectSourceError(
			packFolder([file('r/a', 'a'), file('r/b', 'b'), file('r/c', 'c')], {
				exclusions: [],
				limits: { ...LIMITS, maxEntries: 2 },
			}),
			'too_many_entries',
		);
		await expectSourceError(
			packFolder([file('r/a.txt', 'x'.repeat(101))], {
				exclusions: [],
				limits: { ...LIMITS, maxFileBytes: 100 },
			}),
			'file_too_large',
		);
		await expectSourceError(
			packFolder([file('r/a.txt', 'x'.repeat(600)), file('r/b.txt', 'y'.repeat(600))], {
				exclusions: [],
				limits: { ...LIMITS, maxExpandedBytes: 1000 },
			}),
			'too_large_expanded',
		);
		await expectSourceError(
			packFolder([file('r/a.txt', 'x'.repeat(200))], {
				exclusions: [],
				limits: { ...LIMITS, maxCompressedBytes: 20 },
			}),
			'too_large_compressed',
		);
		await expectSourceError(
			packFolder([file('r/node_modules/x.js', 'x')], {
				exclusions: ['node_modules'],
				limits: LIMITS,
			}),
			'empty',
		);
	});

	it('rejects unsafe paths and duplicate paths', async () => {
		for (const bad of ['../secret', '/etc/passwd', 'a\\b', 'a//b', './a', 'a/./b']) {
			expect(validateSourcePath(bad), bad).not.toBeNull();
			await expectSourceError(
				packFolder([file(bad, 'x')], { exclusions: [], limits: LIMITS }),
				'invalid_path',
			);
		}
		expect(validateSourcePath('src/main.ts')).toBeNull();
		await expectSourceError(
			packFolder([file('root/a.ts', '1'), file('root/a.ts', '2')], { exclusions: [], limits: LIMITS }),
			'invalid_path',
		);
	});

	it('summarises a folder selection with root stripping and exclusions', () => {
		const summary = folderSelectionSummary(
			[
				{ path: 'repo/src/a.ts', size: 10 },
				{ path: 'repo/node_modules/x.js', size: 50 },
				{ path: 'repo/src/b.ts', size: 20 },
			],
			['node_modules'],
		);
		expect(summary.kept).toBe(2);
		expect(summary.excluded).toBe(1);
		expect(summary.keptBytes).toBe(30);
		expect(summary.excludedPaths).toEqual(['node_modules/x.js']);
		expect(stripCommonRoot(['a/x', 'b/y'])).toEqual(['a/x', 'b/y']);
	});
});

describe('archive validation', () => {
	const validPrefix = new Uint8Array([0x1f, 0x8b, 0x08, 0x00]);
	it('accepts a gzip magic header and enforces the compressed size cap', () => {
		expect(() => validateArchiveBytes(validPrefix, LIMITS)).not.toThrow();
		expect(() => validateArchiveBytes(new Uint8Array(), LIMITS)).toThrow(SourceError);
		expect(() => validateArchiveBytes(new Uint8Array([0x50, 0x4b, 0x03, 0x04]), LIMITS)).toThrow(
			/gzip magic/,
		);
		expect(() => validateArchivePrefix(validPrefix, LIMITS.maxCompressedBytes + 1, LIMITS)).toThrow(
			/over the 32 MiB/,
		);
		expect(() => validateArchiveSize(0, LIMITS)).toThrow(/empty/);
	});

	it('produces a valid gzip stream with the pure-JS fallback', () => {
		const payload = new TextEncoder().encode('hello duplicate world\n');
		const gz = gzipStored(payload);
		expect([...gz.subarray(0, 3)]).toEqual([0x1f, 0x8b, 0x08]);
		expect(new TextDecoder().decode(gunzipSync(gz))).toBe('hello duplicate world\n');
		const empty = gzipStored(new Uint8Array());
		expect(gunzipSync(empty).length).toBe(0);
	});

	it('counts inline bytes as UTF-8 and builds git source payloads', () => {
		expect(inlineTotalBytes([{ path: 'a', text: 'é' }])).toBe(2);
		expect(resolveGitSource('nonagenticai/coding', 'main', 'github.com').source).toEqual({
			kind: 'git',
			url: 'https://github.com/nonagenticai/coding',
			ref: 'main',
			depth: 1,
		});
		expect(resolveGitSource('', 'main').errors[0]).toMatch(/owner\/repo/);
		expect(resolveGitSource('not a repo', 'main').errors[0]).toMatch(/owner\/repo form/);
		expect(resolveGitSource('a/b', '').errors[0]).toMatch(/git ref/);
		expect(resolveGitSource('a/b', '-bad').errors[0]).toMatch(/must not start/);
		expect(resolveGitSource('a/b', 'a..b').errors[0]).toMatch(/must not contain/);
		expect(resolveGitSource('a/b', 'bad ref').errors[0]).toMatch(/may only contain/);
	});

	it('builds a tar directly with deterministic headers', () => {
		const tar = buildTar([file('b.txt', 'b'), file('a.txt', 'a')]);
		const parsed = parseTar(tar);
		expect(parsed.map((entry) => entry.name)).toEqual(['b.txt', 'a.txt']);
		expect(parsed[0]?.content).toBe('b');
		expect(tar.length % 512).toBe(0);
	});
});
