// Pure composer model: seal the draft into the real `POST /api/jobs` payload, list every reason
// submission is blocked, and map API errors (400/402/403/409/413/422/5xx) to actionable callouts.

import { formatBytes } from '$lib/helpers';
import { authFailureMessage } from '$lib/helpers';
import type { Capabilities, SourceUpload } from '$lib/api/types';
import {
	allowedSourceModes,
	analyzeFamilies,
	buildPresets,
	DEFAULT_LIMITS,
	defaultProfile,
	kindRequiresSource,
	kindUnsupported,
	normalizeSources,
	type SourceMode,
	type UiPreset,
} from './capabilities';
import { inlineTotalBytes, resolveGitSource, validateSourcePath, type GitSourcePayload } from './source-pack';

export const DEFAULT_TIMEOUT_SECONDS = 900;
export const MIN_TIMEOUT_SECONDS = 1;
export const MAX_TIMEOUT_SECONDS = 86_400;

export interface InlineFileDraft {
	path: string;
	text: string;
}

export interface ComposerDraft {
	mode: 'preset' | 'raw';
	presetId: string;
	rawKind: string;
	rawFamilies: string[];
	profile: string;
	sourceMode: SourceMode;
	uploaded: SourceUpload | null;
	gitOwnerRepo: string;
	gitRef: string;
	inlineFiles: InlineFileDraft[];
	workspaceId: string;
	timeoutSeconds: number | null | undefined;
	optionsJson: string;
}

export interface Selection {
	kind: string;
	families: string[];
	preset: UiPreset | null;
	unavailableReason: string | null;
}

export interface ComposerValidation {
	valid: boolean;
	reasons: string[];
}

export function sourceModeLabel(mode: SourceMode): string {
	const labels: Record<SourceMode, string> = {
		upload: 'archive upload',
		folder: 'packed folder',
		git: 'git repository',
		inline: 'inline file',
		workspace: 'workspace',
	};
	return labels[mode];
}

export function resolveSelection(draft: ComposerDraft, caps: Capabilities | null | undefined): Selection {
	if (draft.mode === 'preset') {
		const preset = buildPresets(caps).find((p) => p.id === draft.presetId) ?? null;
		if (!preset) {
			return {
				kind: '',
				families: [],
				preset: null,
				unavailableReason: 'Choose a task.',
			};
		}
		return {
			kind: preset.available ? preset.kind : '',
			families: preset.families,
			preset,
			unavailableReason: preset.available ? null : preset.unavailableReason,
		};
	}
	const kind = draft.rawKind.trim();
	const families =
		kind === 'analyze'
			? draft.rawFamilies.filter((family) => typeof family === 'string' && family.length > 0)
			: [];
	return { kind, families, preset: null, unavailableReason: null };
}

export function timeoutSecondsValid(value: number | null | undefined): value is number {
	return (
		typeof value === 'number' &&
		Number.isFinite(value) &&
		Number.isInteger(value) &&
		value >= MIN_TIMEOUT_SECONDS &&
		value <= MAX_TIMEOUT_SECONDS
	);
}

function parseOptionsObject(text: string): { ok: true; value: Record<string, unknown> } | { ok: false } {
	if (!text.trim()) return { ok: true, value: {} };
	try {
		const parsed: unknown = JSON.parse(text);
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { ok: false };
		return { ok: true, value: parsed as Record<string, unknown> };
	} catch {
		return { ok: false };
	}
}

function sourceForDraft(draft: ComposerDraft, caps: Capabilities | null | undefined): unknown {
	const sources = normalizeSources(caps);
	switch (draft.sourceMode) {
		case 'upload':
		case 'folder': {
			const id = draft.uploaded?.id;
			return id ? { kind: 'upload', id } : null;
		}
		case 'git': {
			const resolved = resolveGitSource(draft.gitOwnerRepo, draft.gitRef, sources.git.host);
			return resolved.source;
		}
		case 'inline': {
			const rows = draft.inlineFiles
				.map((row) => ({ path: row.path.trim(), text: row.text }))
				.filter((row) => row.path !== '' || row.text !== '');
			if (rows.length === 0 || rows.some((row) => row.path === '')) return null;
			return { kind: 'inline', files: rows };
		}
		case 'workspace': {
			const id = draft.workspaceId.trim();
			return id ? { kind: 'workspace', id } : null;
		}
		default:
			return null;
	}
}

/** Build the exact `POST /api/jobs` body. `idempotencyKey` is omitted when undefined. */
export function buildJobPayload(
	draft: ComposerDraft,
	caps: Capabilities | null | undefined,
	idempotencyKey?: string,
): Record<string, unknown> {
	const selection = resolveSelection(draft, caps);
	const input: Record<string, unknown> = {};
	const kind = selection.kind;
	if (kind && kind !== 'analyze' && kind !== 'scan') {
		// Profile-constrained kinds always carry the chosen profile; when none is chosen use the
		// sensible default (rust or first offered for the preset) instead of an implicit backend default.
		const chosen = draft.profile.trim() || defaultProfile(caps, selection.preset?.profiles ?? []);
		if (chosen) input.profile = chosen;
	}
	const source = sourceForDraft(draft, caps);
	if (source) input.source = source;
	if (kind === 'analyze' && selection.families.length > 0) {
		input.analyze = { families: [...selection.families] };
	}
	if (draft.mode === 'raw' && draft.optionsJson.trim()) {
		const parsed = parseOptionsObject(draft.optionsJson);
		if (parsed.ok && Object.keys(parsed.value).length > 0) input.options = parsed.value;
	}
	const payload: Record<string, unknown> = { kind, input };
	if (timeoutSecondsValid(draft.timeoutSeconds)) {
		payload.timeout_seconds = draft.timeoutSeconds;
	}
	if (idempotencyKey) payload.idempotency_key = idempotencyKey;
	return payload;
}

/** Fingerprint of the request without the idempotency key, for rotating it on payload change. */
export function payloadFingerprint(draft: ComposerDraft, caps: Capabilities | null | undefined): string {
	return JSON.stringify(buildJobPayload(draft, caps));
}

function validateInline(
	draft: ComposerDraft,
	caps: Capabilities | null | undefined,
	reasons: string[],
): void {
	const sources = normalizeSources(caps);
	const rows = draft.inlineFiles
		.map((row) => ({ path: row.path.trim(), text: row.text }))
		.filter((row) => row.path !== '' || row.text !== '');
	if (rows.length === 0) {
		reasons.push('Add an inline file path and text before submitting.');
		return;
	}
	const seen = new Set<string>();
	rows.forEach((row, index) => {
		if (!row.path) {
			reasons.push(`Inline file ${index + 1} needs a file path.`);
			return;
		}
		const problem = validateSourcePath(row.path);
		if (problem) reasons.push(`Inline file ${index + 1}: ${problem}`);
		if (seen.has(row.path)) reasons.push(`Inline files repeat path "${row.path}".`);
		seen.add(row.path);
	});
	const total = inlineTotalBytes(rows);
	if (total > sources.inline.maxBytes) {
		reasons.push(
			`Inline files total ${formatBytes(total)}, over the ${formatBytes(sources.inline.maxBytes)} inline limit. Use an uploaded archive for larger code.`,
		);
	}
}

/** Every reason the submit button is blocked, in the order a user would fill the form. */
export function validateComposer(
	draft: ComposerDraft,
	caps: Capabilities | null | undefined,
	opts: { uploading?: boolean } = {},
): ComposerValidation {
	const reasons: string[] = [];
	if (!caps) {
		reasons.push('Capabilities are unavailable, so no job can be submitted. Reload the page to try again.');
		return { valid: false, reasons };
	}
	const sources = normalizeSources(caps);
	const selection = resolveSelection(draft, caps);

	if (draft.mode === 'preset') {
		if (!selection.preset) {
			reasons.push('Choose a task.');
		} else if (!selection.preset.available) {
			reasons.push(
				`${selection.preset.title} is not available: ${selection.unavailableReason ?? 'not supported by this service.'}`,
			);
		}
	} else {
		const kind = draft.rawKind.trim();
		if (!kind) {
			reasons.push('Choose a job kind.');
		} else if (kindUnsupported(caps, kind)) {
			reasons.push(`Job kind "${kind}" is not supported by this service.`);
		} else if (
			Array.isArray(caps.job_kinds) &&
			caps.job_kinds.length > 0 &&
			!caps.job_kinds.some((entry) => entry.name === kind)
		) {
			reasons.push(`Job kind "${kind}" is not offered by this service.`);
		}
		if (kind === 'analyze' && draft.rawFamilies.length > 0) {
			const offered = new Set(analyzeFamilies(caps).map((family) => family.name));
			if (offered.size > 0) {
				const missing = draft.rawFamilies.filter((family) => !offered.has(family));
				if (missing.length > 0) {
					reasons.push(`Analyze family "${missing.join('", "')}" is not offered by this service.`);
				}
			}
		}
	}

	const kind = selection.kind;
	const requiresSource = !!kind && kindRequiresSource(kind, caps);
	if (kind) {
		const modes = allowedSourceModes(kind, caps, sources);
		if (!modes.includes(draft.sourceMode)) {
			reasons.push(
				`The chosen job kind does not accept a ${sourceModeLabel(draft.sourceMode)} source. Choose one of: ${modes.join(', ')}.`,
			);
		} else if (requiresSource) {
			if (opts.uploading) {
				reasons.push('Wait for the source upload to finish before submitting.');
			}
			if (draft.sourceMode === 'upload') {
				if (!draft.uploaded?.id) {
					reasons.push('Upload a source archive (.tar.gz) before submitting.');
				}
			} else if (draft.sourceMode === 'folder') {
				if (!draft.uploaded?.id) {
					reasons.push('Pack and upload the selected folder before submitting.');
				}
			} else if (draft.sourceMode === 'git') {
				const resolved = resolveGitSource(draft.gitOwnerRepo, draft.gitRef, sources.git.host);
				reasons.push(...resolved.errors);
			} else if (draft.sourceMode === 'inline') {
				validateInline(draft, caps, reasons);
			} else if (draft.sourceMode === 'workspace') {
				const id = draft.workspaceId.trim();
				if (!id) reasons.push('Enter a workspace id.');
				else if (!/^[A-Za-z0-9._:-]+$/.test(id)) {
					reasons.push('Workspace id must not contain spaces or special characters.');
				}
			}
		}
	}

	if (!timeoutSecondsValid(draft.timeoutSeconds)) {
		reasons.push(
			`Timeout must be a whole number of seconds between ${MIN_TIMEOUT_SECONDS} and ${MAX_TIMEOUT_SECONDS} (default ${DEFAULT_TIMEOUT_SECONDS}).`,
		);
	}

	if (
		kind &&
		kind !== 'analyze' &&
		kind !== 'scan' &&
		draft.profile.trim() &&
		Array.isArray(caps.profiles) &&
		caps.profiles.length > 0 &&
		!caps.profiles.some((profile) => profile.name === draft.profile.trim())
	) {
		reasons.push(`Profile "${draft.profile.trim()}" is not offered by this service.`);
	} else if (
		kind &&
		kind !== 'analyze' &&
		kind !== 'scan' &&
		!draft.profile.trim() &&
		Array.isArray(caps.profiles) &&
		caps.profiles.length > 0 &&
		!defaultProfile(caps, selection.preset?.profiles ?? [])
	) {
		reasons.push('Choose a toolchain profile that this service offers for the selected task.');
	}

	if (draft.mode === 'raw' && draft.optionsJson.trim()) {
		const parsed = parseOptionsObject(draft.optionsJson);
		if (!parsed.ok) reasons.push('Advanced options must be a valid JSON object.');
	}

	const unique = [...new Set(reasons)];
	return { valid: unique.length === 0, reasons: unique };
}

export interface MappedError {
	status: number;
	code: string;
	title: string;
	message: string;
	nextStep: string;
	retryable: boolean;
}

interface ErrorLike {
	status?: number;
	code?: string;
	message?: string;
	details?: Record<string, unknown>;
}

const LICENCE_CODES = new Set(['realm_owner_mismatch', 'app_route_mismatch', 'app_host_mismatch']);

function licenceOrAuthError(status: number, code: string): string | null {
	if (status === 402) {
		return authFailureMessage(402, code || 'license_required') ?? authFailureMessage(402, null);
	}
	return authFailureMessage(status, code || null);
}

/** Map a failed `POST /api/jobs` into an actionable callout that keeps the draft alive. */
export function describeSubmitError(error: ErrorLike, sources = normalizeSources(null)): MappedError {
	const status = typeof error.status === 'number' ? error.status : 0;
	const code = error.code ?? '';
	const rawMessage = error.message?.trim() || `Request failed (${status || 'network error'})`;
	const mapped = licenceOrAuthError(status, code);
	const message = mapped ?? rawMessage;
	const limit = formatBytes(sources.upload.maxCompressedBytes);

	if (status === 402) {
		return {
			status,
			code,
			title: 'Licence required',
			message,
			nextStep:
				'Your draft is preserved. Ask the licence owner to attach an active coding licence to your tenant, or sign in with an entitled account, then submit again.',
			retryable: false,
		};
	}
	if (status === 403) {
		return {
			status,
			code,
			title: 'Not authorized',
			message,
			nextStep:
				'Your draft is preserved. Your account is not authorized for the coding app; contact the licence owner or sign in with an authorized account.',
			retryable: false,
		};
	}
	if (status === 400) {
		return {
			status,
			code,
			title: 'Job request rejected',
			message,
			nextStep:
				'Your draft is preserved. Check the request preview and the message above, adjust the fields, then submit again.',
			retryable: false,
		};
	}
	if (status === 422) {
		return {
			status,
			code,
			title: 'Invalid job request',
			message,
			nextStep:
				'Your draft is preserved. Fix the highlighted request fields — check the job kind, source and families — then submit again.',
			retryable: false,
		};
	}
	if (status === 409) {
		return {
			status,
			code,
			title: 'Job conflict',
			message,
			nextStep:
				'Your draft is preserved. Retry the same request (the idempotency key is reused) or change the request to start a new one.',
			retryable: true,
		};
	}
	if (status === 413) {
		return {
			status,
			code,
			title: 'Source too large',
			message,
			nextStep: `Your draft is preserved. Upload a source under ${limit} compressed, or exclude more folders in the folder pack and upload again.`,
			retryable: false,
		};
	}
	if (status === 404) {
		return {
			status,
			code,
			title: 'Source not found',
			message,
			nextStep:
				'Your draft is preserved. Upload the source again (it may have expired), then submit the same request.',
			retryable: false,
		};
	}
	if (status === 401) {
		return {
			status,
			code,
			title: 'Session expired',
			message,
			nextStep: 'Sign in again to continue. Your draft is preserved in this tab.',
			retryable: false,
		};
	}
	if (status === 429 || status >= 500) {
		return {
			status,
			code,
			title: 'Service temporarily unavailable',
			message,
			nextStep:
				'Your draft is preserved. Retry the same request — the idempotency key is reused so a retry cannot create a duplicate job.',
			retryable: true,
		};
	}
	return {
		status,
		code,
		title: 'Job not accepted',
		message,
		nextStep: 'Your draft is preserved. Review the request preview and the message above, then try again.',
		retryable: true,
	};
}

/** Map a failed `POST /api/sources` upload into an actionable callout. */
export function describeUploadError(error: ErrorLike, sources = normalizeSources(null)): MappedError {
	const status = typeof error.status === 'number' ? error.status : 0;
	const code = error.code ?? '';
	const rawMessage = error.message?.trim() || `Upload failed (${status || 'network error'})`;
	const mapped = licenceOrAuthError(status, code);
	const message = mapped ?? rawMessage;
	const limit = formatBytes(sources.upload.maxCompressedBytes);
	if (status === 402) {
		return {
			status,
			code,
			title: 'Licence required',
			message,
			nextStep:
				'Your selected source is kept. Ask the licence owner to attach an active coding licence to your tenant, then upload again.',
			retryable: false,
		};
	}
	if (status === 403) {
		return {
			status,
			code,
			title: 'Not authorized',
			message,
			nextStep:
				'Your selected source is kept. Your account is not authorized for the coding app; contact the licence owner.',
			retryable: false,
		};
	}
	if (status === 413) {
		return {
			status,
			code,
			title: 'Archive too large',
			message,
			nextStep: `Choose an archive under ${limit} compressed, or pack the folder with more exclusions. Your selection is kept.`,
			retryable: false,
		};
	}
	if (status === 400 || status === 415) {
		return {
			status,
			code,
			title: 'Archive rejected',
			message,
			nextStep: `Upload a valid .tar.gz archive (gzip magic 1f 8b) under ${limit}. Your selection is kept.`,
			retryable: false,
		};
	}
	if (status === 401) {
		return {
			status,
			code,
			title: 'Session expired',
			message,
			nextStep: 'Sign in again to continue; your selected source is kept in this tab.',
			retryable: false,
		};
	}
	if (status === 429 || status >= 500) {
		return {
			status,
			code,
			title: 'Upload service temporarily unavailable',
			message,
			nextStep: 'Your selection is kept. Retry the upload in a moment.',
			retryable: true,
		};
	}
	return {
		status,
		code,
		title: 'Upload failed',
		message,
		nextStep: 'Your selection is kept. Check the message above and try again.',
		retryable: true,
	};
}

/** A random idempotency key; rotates when the request payload changes, never on retry. */
export function newIdempotencyKey(): string {
	const cryptoObj = globalThis.crypto as Crypto | undefined;
	if (cryptoObj?.randomUUID) return cryptoObj.randomUUID();
	if (cryptoObj?.getRandomValues) {
		const bytes = new Uint8Array(16);
		cryptoObj.getRandomValues(bytes);
		bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
		bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
		return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
	}
	return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

export type { GitSourcePayload };
export { DEFAULT_LIMITS };
