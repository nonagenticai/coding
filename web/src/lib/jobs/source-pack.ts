// Client-side source preparation for the jobs composer:
//  * deterministic, sorted ustar `.tar` packed in pure TypeScript and gzip-compressed with the
//    browser CompressionStream (with a pure-JS stored-deflate fallback);
//  * folder exclusions (visible, editable) and the service's shared upload limits enforced
//    before any bytes leave the browser;
//  * archive magic/size validation, inline source limits and git source validation.

import { formatBytes } from '$lib/helpers';
import type { NormalizedUploadLimits } from './capabilities';

export type SourceErrorCode =
	| 'empty'
	| 'invalid_path'
	| 'invalid_archive'
	| 'too_many_entries'
	| 'file_too_large'
	| 'too_large_expanded'
	| 'too_large_compressed'
	| 'too_large';

export class SourceError extends Error {
	constructor(
		readonly code: SourceErrorCode,
		message: string,
	) {
		super(message);
		this.name = 'SourceError';
	}
}

export interface ByteFile {
	path: string;
	bytes: Uint8Array;
}

export interface FolderSelectionEntry {
	path: string;
	size: number;
}

export interface FolderSelectionSummary {
	kept: number;
	excluded: number;
	keptBytes: number;
	excludedPaths: string[];
}

export interface PackedFolder {
	bytes: Uint8Array;
	files: number;
	expandedBytes: number;
	manifest: string[];
	excluded: string[];
}

export interface PackFolderOptions {
	exclusions?: string[];
	limits: NormalizedUploadLimits;
}

const encoder = new TextEncoder();

function utf8Length(text: string): number {
	return encoder.encode(text).length;
}

function compareUtf8(left: string, right: string): number {
	if (left === right) return 0;
	const a = encoder.encode(left);
	const b = encoder.encode(right);
	const len = Math.min(a.length, b.length);
	for (let i = 0; i < len; i += 1) {
		if (a[i] !== b[i]) return (a[i] ?? 0) - (b[i] ?? 0);
	}
	return a.length - b.length;
}

/**
 * Split the editable exclusion text on commas/whitespace into unique path segments or globs.
 * Leading `./`, leading/trailing slashes and backslashes are normalised away.
 */
export function parseExclusions(text: string): string[] {
	const out: string[] = [];
	const seen = new Set<string>();
	for (const raw of String(text ?? '').split(/[\s,]+/)) {
		const cleaned = raw
			.trim()
			.replace(/\\/g, '/')
			.replace(/^\.\//, '')
			.replace(/^\/+|\/+$/g, '');
		if (!cleaned || seen.has(cleaned)) continue;
		seen.add(cleaned);
		out.push(cleaned);
	}
	return out;
}

function wildcardMatch(name: string, pattern: string): boolean {
	if (!pattern.includes('*') && !pattern.includes('?')) return name === pattern;
	let out = '^';
	for (const ch of pattern) {
		if (ch === '*') out += '.*';
		else if (ch === '?') out += '.';
		else out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
	}
	out += '$';
	return new RegExp(out).test(name);
}

/** Whether a relative path is excluded by a segment or a leading path match. */
export function isExcludedPath(path: string, exclusions: readonly string[]): boolean {
	const segments = path.replace(/\\/g, '/').replace(/^\/+/, '').split('/').filter(Boolean);
	for (const raw of exclusions) {
		const pattern = raw
			.trim()
			.replace(/\\/g, '/')
			.replace(/^\.\//, '')
			.replace(/^\/+|\/+$/g, '');
		if (!pattern) continue;
		if (pattern.includes('/')) {
			const parts = pattern.split('/').filter(Boolean);
			if (parts.length > segments.length) continue;
			let matches = true;
			for (let i = 0; i < parts.length; i += 1) {
				if (!wildcardMatch(segments[i] ?? '', parts[i] ?? '')) {
					matches = false;
					break;
				}
			}
			if (matches) return true;
		} else if (segments.some((segment) => wildcardMatch(segment, pattern))) {
			return true;
		}
	}
	return false;
}

/** A relative source path with no escape components (mirrors the service's archive rules). */
export function validateSourcePath(path: string): string | null {
	if (!path || path.length > 512) return 'Path must be 1..512 characters.';
	if (path.startsWith('/') || path.includes('\\') || path.includes('\0')) {
		return `Path "${path}" must be a relative path without backslashes or NUL characters.`;
	}
	for (const part of path.split('/')) {
		if (part === '' || part === '.' || part === '..') {
			return `Path "${path}" must not contain empty, "." or ".." components.`;
		}
	}
	return null;
}

function commonRoot(paths: readonly string[]): string | null {
	if (paths.length === 0) return null;
	const splits = paths.map((path) => path.split('/'));
	if (splits.some((parts) => parts.length < 2)) return null;
	const first = splits[0]?.[0];
	if (!first) return null;
	return splits.every((parts) => parts[0] === first) ? first : null;
}

/** Strip the enclosing folder name Chromium prefixes to `webkitRelativePath` values. */
export function stripCommonRoot(paths: readonly string[]): string[] {
	const root = commonRoot(paths);
	if (!root) return [...paths];
	const prefix = `${root}/`;
	return paths.map((path) => (path.startsWith(prefix) ? path.slice(prefix.length) : path));
}

/** Live preview for the folder picker: how many files will be packed and how many excluded. */
export function folderSelectionSummary(
	files: readonly FolderSelectionEntry[],
	exclusions: readonly string[],
): FolderSelectionSummary {
	const paths = stripCommonRoot(files.map((file) => file.path));
	let kept = 0;
	let excluded = 0;
	let keptBytes = 0;
	const excludedPaths: string[] = [];
	files.forEach((file, index) => {
		const path = paths[index] ?? file.path;
		if (isExcludedPath(path, exclusions)) {
			excluded += 1;
			excludedPaths.push(path);
		} else {
			kept += 1;
			keptBytes += file.size;
		}
	});
	return { kept, excluded, keptBytes, excludedPaths };
}

/** Size check before reading an archive into memory. */
export function validateArchiveSize(
	size: number,
	limits: Pick<NormalizedUploadLimits, 'maxCompressedBytes'>,
): void {
	if (size === 0) {
		throw new SourceError('empty', 'The archive is empty. Choose a non-empty .tar.gz file.');
	}
	if (size > limits.maxCompressedBytes) {
		throw new SourceError(
			'too_large',
			`The archive is ${formatBytes(size)}, over the ${formatBytes(limits.maxCompressedBytes)} compressed limit. Exclude build directories or split the tree before uploading.`,
		);
	}
}

/** Check the gzip header bytes (magic 1f 8b and deflate method 08) plus the total size. */
export function validateArchivePrefix(
	prefix: Uint8Array,
	totalSize: number,
	limits: Pick<NormalizedUploadLimits, 'maxCompressedBytes'>,
): void {
	validateArchiveSize(totalSize, limits);
	if (prefix.length < 2 || prefix[0] !== 0x1f || prefix[1] !== 0x8b) {
		const got =
			prefix.length >= 2
				? `0x${(prefix[0] ?? 0).toString(16).padStart(2, '0')} 0x${(prefix[1] ?? 0).toString(16).padStart(2, '0')}`
				: 'fewer than 2 bytes';
		throw new SourceError(
			'invalid_archive',
			`Not a gzip archive: a .tar.gz file starts with the gzip magic bytes 1f 8b (got ${got}). Pack the folder here or create the archive with tar -czf.`,
		);
	}
	if (prefix.length >= 3 && prefix[2] !== 0x08) {
		throw new SourceError(
			'invalid_archive',
			'Unsupported gzip header: the compression method is not deflate (08).',
		);
	}
}

/** Validate a complete archive's size and gzip magic bytes before uploading it. */
export function validateArchiveBytes(
	bytes: Uint8Array,
	limits: Pick<NormalizedUploadLimits, 'maxCompressedBytes'>,
): void {
	validateArchivePrefix(bytes, bytes.length, limits);
}

function writeGnuHeader(header: Uint8Array, path: string, size: number): void {
	let name = path;
	let prefix = '';
	if (utf8Length(path) > 100) {
		const parts = path.split('/');
		let split = -1;
		for (let i = parts.length - 1; i > 0; i -= 1) {
			const suffix = parts.slice(i).join('/');
			const head = parts.slice(0, i).join('/');
			if (utf8Length(suffix) <= 100 && utf8Length(head) <= 155) {
				split = i;
				break;
			}
		}
		if (split < 0) {
			throw new SourceError('invalid_path', `Path "${path}" is too long for a tar header (over 255 bytes).`);
		}
		name = parts.slice(split).join('/');
		prefix = parts.slice(0, split).join('/');
	}
	const nameBytes = encoder.encode(name);
	header.set(nameBytes.subarray(0, 100), 0);
	if (prefix) header.set(encoder.encode(prefix).subarray(0, 155), 345);

	const put = (offset: number, text: string) => {
		for (let i = 0; i < text.length; i += 1) header[offset + i] = text.charCodeAt(i);
	};
	put(100, '0000644\0');
	put(108, '0000000\0');
	put(116, '0000000\0');
	const sizeOctal = size.toString(8).padStart(11, '0');
	if (sizeOctal.length > 11) {
		throw new SourceError('file_too_large', 'File is too large for a tar header.');
	}
	put(124, `${sizeOctal}\0`);
	put(136, '00000000000\0');
	// checksum field spaces while summing
	put(148, '        ');
	header[156] = 0x30; // regular file
	// ustar magic + version
	header.set([0x75, 0x73, 0x74, 0x61, 0x72, 0x00, 0x30, 0x30], 257);
	let sum = 0;
	for (let i = 0; i < 512; i += 1) sum += header[i] ?? 0;
	put(148, `${sum.toString(8).padStart(6, '0')}\0 `);
}

/** Build a deterministic ustar tar stream from sorted files (mtime/uid/gid zeroed). */
export function buildTar(files: readonly ByteFile[]): Uint8Array {
	const total = files.reduce((sum, file) => sum + 512 + Math.ceil(file.bytes.length / 512) * 512, 0) + 1024;
	const out = new Uint8Array(total);
	let offset = 0;
	for (const file of files) {
		const header = new Uint8Array(512);
		writeGnuHeader(header, file.path, file.bytes.length);
		out.set(header, offset);
		offset += 512;
		out.set(file.bytes, offset);
		offset += Math.ceil(file.bytes.length / 512) * 512;
	}
	// trailing 1024 zero bytes are already allocated as zeros
	return out;
}

const CRC_TABLE = (() => {
	const table = new Uint32Array(256);
	for (let n = 0; n < 256; n += 1) {
		let c = n;
		for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
		table[n] = c >>> 0;
	}
	return table;
})();

function crc32(data: Uint8Array): number {
	let crc = 0xffffffff;
	for (let i = 0; i < data.length; i += 1) {
		crc = (CRC_TABLE[(crc ^ (data[i] ?? 0)) & 0xff] ?? 0) ^ (crc >>> 8);
	}
	return (crc ^ 0xffffffff) >>> 0;
}

/** Pure-JS gzip using stored deflate blocks (deterministic fallback when CompressionStream is absent). */
export function gzipStored(data: Uint8Array): Uint8Array {
	const blocks: Uint8Array[] = [];
	const MAX = 0xffff;
	if (data.length === 0) {
		blocks.push(new Uint8Array([0x01, 0x00, 0x00, 0xff, 0xff]));
	} else {
		for (let offset = 0; offset < data.length; offset += MAX) {
			const chunk = data.subarray(offset, Math.min(offset + MAX, data.length));
			const final = offset + chunk.length >= data.length;
			const len = chunk.length;
			const nlen = ~len & 0xffff;
			const block = new Uint8Array(5 + len);
			block[0] = final ? 0x01 : 0x00;
			block[1] = len & 0xff;
			block[2] = (len >>> 8) & 0xff;
			block[3] = nlen & 0xff;
			block[4] = (nlen >>> 8) & 0xff;
			block.set(chunk, 5);
			blocks.push(block);
		}
	}
	const out = new Uint8Array(10 + blocks.reduce((sum, b) => sum + b.length, 0) + 8);
	out.set([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff], 0);
	let offset = 10;
	for (const block of blocks) {
		out.set(block, offset);
		offset += block.length;
	}
	const crc = crc32(data);
	const isize = data.length >>> 0;
	out[offset] = crc & 0xff;
	out[offset + 1] = (crc >>> 8) & 0xff;
	out[offset + 2] = (crc >>> 16) & 0xff;
	out[offset + 3] = (crc >>> 24) & 0xff;
	out[offset + 4] = isize & 0xff;
	out[offset + 5] = (isize >>> 8) & 0xff;
	out[offset + 6] = (isize >>> 16) & 0xff;
	out[offset + 7] = (isize >>> 24) & 0xff;
	return out;
}

async function gzipBytes(data: Uint8Array): Promise<Uint8Array> {
	if (
		typeof CompressionStream === 'function' &&
		typeof Blob !== 'undefined' &&
		typeof Response !== 'undefined'
	) {
		try {
			const stream = new Blob([data as unknown as BlobPart])
				.stream()
				.pipeThrough(new CompressionStream('gzip'));
			const buffer = await new Response(stream).arrayBuffer();
			return new Uint8Array(buffer);
		} catch {
			// fall through to the deterministic pure-JS gzip
		}
	}
	return gzipStored(data);
}

/**
 * Pack selected folder files into a deterministic sorted `.tar.gz`.
 * The enclosing folder root is stripped, exclusions are applied, and every upload limit is
 * enforced before returning the archive bytes.
 */
export async function packFolder(
	files: readonly ByteFile[],
	options: PackFolderOptions,
): Promise<PackedFolder> {
	const { limits } = options;
	const exclusions = options.exclusions ?? [];
	for (const file of files) {
		const problem = validateSourcePath(file.path);
		if (problem) throw new SourceError('invalid_path', problem);
	}
	const stripped = stripCommonRoot(files.map((file) => file.path));
	const kept: ByteFile[] = [];
	const excluded: string[] = [];
	files.forEach((file, index) => {
		const path = stripped[index] ?? file.path;
		if (isExcludedPath(path, exclusions)) {
			excluded.push(path);
		} else {
			kept.push({ path, bytes: file.bytes });
		}
	});
	if (kept.length === 0) {
		throw new SourceError(
			'empty',
			'No files remain after applying exclusions. Remove an exclusion or choose another folder.',
		);
	}
	if (kept.length > limits.maxEntries) {
		throw new SourceError(
			'too_many_entries',
			`Folder has ${kept.length.toLocaleString('en-GB')} files, over the ${limits.maxEntries.toLocaleString('en-GB')}-entry limit. Exclude more directories or split the folder.`,
		);
	}
	let expandedBytes = 0;
	for (const file of kept) {
		if (file.bytes.length > limits.maxFileBytes) {
			throw new SourceError(
				'file_too_large',
				`File "${file.path}" is ${formatBytes(file.bytes.length)}, over the ${formatBytes(limits.maxFileBytes)} per-file limit. Exclude it and pack again.`,
			);
		}
		expandedBytes += file.bytes.length;
		if (expandedBytes > limits.maxExpandedBytes) {
			throw new SourceError(
				'too_large_expanded',
				`Folder expanded size exceeds the ${formatBytes(limits.maxExpandedBytes)} limit (${formatBytes(expandedBytes)} so far). Exclude more directories before packing.`,
			);
		}
	}
	kept.sort((a, b) => compareUtf8(a.path, b.path));
	for (let i = 1; i < kept.length; i += 1) {
		if (kept[i]?.path === kept[i - 1]?.path) {
			throw new SourceError('invalid_path', `Folder contains duplicate path "${kept[i]?.path}".`);
		}
	}
	const tar = buildTar(kept);
	const bytes = await gzipBytes(tar);
	if (bytes.length > limits.maxCompressedBytes) {
		throw new SourceError(
			'too_large_compressed',
			`Packed archive is ${formatBytes(bytes.length)}, over the ${formatBytes(limits.maxCompressedBytes)} compressed limit. Exclude more directories or split the folder.`,
		);
	}
	return {
		bytes,
		files: kept.length,
		expandedBytes,
		manifest: kept.map((file) => file.path),
		excluded,
	};
}

export function inlineTotalBytes(files: readonly { path: string; text: string }[]): number {
	let total = 0;
	for (const file of files) total += utf8Length(file.text);
	return total;
}

export interface GitSourcePayload {
	kind: 'git';
	url: string;
	ref: string;
	depth: 1;
}

export interface GitResolution {
	source: GitSourcePayload | null;
	errors: string[];
}

/** Validate `owner/repo` + ref and build the `{kind:"git", url, ref, depth:1}` source object. */
export function resolveGitSource(ownerRepo: string, ref: string, host = 'github.com'): GitResolution {
	const errors: string[] = [];
	const repo = ownerRepo.trim();
	const gitRef = ref.trim();
	const safeHost = /^[A-Za-z0-9.-]+(?::\d+)?$/.test(host) ? host : 'github.com';
	if (!repo) {
		errors.push('Enter a repository as owner/repo.');
	} else {
		const parts = repo.split('/');
		const validShape =
			parts.length === 2 &&
			parts.every(
				(part) =>
					part.length > 0 &&
					part.length <= 200 &&
					part !== '.' &&
					part !== '..' &&
					!part.startsWith('-') &&
					/^[A-Za-z0-9_.-]+$/.test(part),
			);
		if (!validShape) {
			errors.push(
				'Repository must be in owner/repo form using letters, digits, dots, underscores or hyphens (for example nonagenticai/coding).',
			);
		}
	}
	if (!gitRef) {
		errors.push('Enter a git ref (branch, tag or commit).');
	} else if (gitRef.length > 200) {
		errors.push('Git ref must be 1..200 characters.');
	} else if (gitRef.startsWith('-') || gitRef.startsWith('/')) {
		errors.push('Git ref must not start with "-" or "/".');
	} else if (gitRef.includes('..')) {
		errors.push('Git ref must not contain "..".');
	} else if (!/^[A-Za-z0-9._/-]+$/.test(gitRef)) {
		errors.push('Git ref may only contain letters, digits, ".", "_", "/" and "-".');
	}
	if (errors.length > 0) return { source: null, errors };
	return {
		source: { kind: 'git', url: `https://${safeHost}/${repo}`, ref: gitRef, depth: 1 },
		errors: [],
	};
}
