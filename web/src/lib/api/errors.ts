import { authFailureMessage } from '../helpers';

/**
 * Error type for the coding API envelopes:
 * `{"error":{"code","message","details"?,"retryable"}}`.
 */
export class ApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly retryable = false,
		readonly details: Record<string, unknown> = {},
	) {
		super(message);
		this.name = 'ApiError';
	}
}

export function isErrorEnvelope(value: unknown): value is {
	error: { code: string; message: string; retryable?: boolean; details?: Record<string, unknown> };
} {
	if (!value || typeof value !== 'object') return false;
	const err = (value as { error?: unknown }).error;
	if (!err || typeof err !== 'object') return false;
	const e = err as Record<string, unknown>;
	return typeof e.code === 'string' && typeof e.message === 'string';
}

export function apiErrorFrom(status: number, body: unknown): ApiError {
	if (isErrorEnvelope(body)) {
		const { code, message, retryable, details } = body.error;
		return new ApiError(
			status,
			code,
			authFailureMessage(status, code) ?? message,
			typeof retryable === 'boolean' ? retryable : status >= 500 || status === 429,
			details && typeof details === 'object' ? details : {},
		);
	}
	const mapped = authFailureMessage(status, null);
	const message = mapped ?? (status === 401 ? 'Sign in to continue' : `Request failed (${status})`);
	return new ApiError(
		status,
		status === 401 ? 'unauthorized' : 'http_error',
		message,
		status >= 500 || status === 429,
	);
}
