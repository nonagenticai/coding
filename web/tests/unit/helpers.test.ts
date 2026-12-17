// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	authFailureMessage,
	errorEnvelope,
	errorResponse,
	formatDurationMs,
	formatTime,
	isTerminalStatus,
	jobsHref,
	jsonResponse,
	parseTrail,
	resolveUpstreamUrl,
	safeNext,
	shortId,
} from '../../src/lib/helpers';
import { apiErrorFrom } from '../../src/lib/api/errors';

describe('safeNext', () => {
	it('accepts same-origin relative paths with query strings', () => {
		expect(safeNext('/')).toBe('/');
		expect(safeNext('/jobs?kind=lint&after=abc')).toBe('/jobs?kind=lint&after=abc');
		expect(safeNext('/jobs/job-1')).toBe('/jobs/job-1');
		expect(safeNext(' /access ')).toBe('/access');
	});

	it('rejects protocol-relative, absolute, backslash and control-character values', () => {
		for (const bad of [
			'//evil.example/x',
			'https://evil.example/x',
			'javascript:alert(1)',
			'/\\evil.example',
			'jobs',
			'',
			'/ok\nInjected: 1',
			'/ok\u0000x',
		]) {
			expect(safeNext(bad), bad).toBe('/');
		}
		expect(safeNext(null)).toBe('/');
		expect(safeNext(undefined)).toBe('/');
		expect(safeNext(42)).toBe('/');
	});
});

describe('error envelopes', () => {
	it('builds the coding API error envelope', () => {
		expect(errorEnvelope('unauthorized', 'Sign in to continue')).toEqual({
			error: { code: 'unauthorized', message: 'Sign in to continue', retryable: false },
		});
		expect(errorEnvelope('x', 'y', true, { field: 'kind' })).toEqual({
			error: { code: 'x', message: 'y', retryable: true, details: { field: 'kind' } },
		});
	});

	it('jsonResponse/errorResponse set content-type and status', async () => {
		const res = errorResponse(403, 'forbidden', 'Cross-origin request refused');
		expect(res.status).toBe(403);
		expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
		expect(await res.json()).toEqual(errorEnvelope('forbidden', 'Cross-origin request refused'));

		const ok = jsonResponse(201, { id: 'src-1' });
		expect(ok.status).toBe(201);
		expect(await ok.json()).toEqual({ id: 'src-1' });
	});
});

describe('resolveUpstreamUrl', () => {
	it('maps /api/<rest> onto the upstream base and preserves the query', () => {
		expect(resolveUpstreamUrl('https://api.example/coding/', 'jobs/list', '?x=1')?.toString()).toBe(
			'https://api.example/coding/api/jobs/list?x=1',
		);
		expect(
			resolveUpstreamUrl('https://api.example/coding', 'jobs/job%201/events', '?after=7')?.toString(),
		).toBe('https://api.example/coding/api/jobs/job%201/events?after=7');
		expect(resolveUpstreamUrl('http://127.0.0.1:3411', 'health')?.toString()).toBe(
			'http://127.0.0.1:3411/api/health',
		);
	});

	it('rejects traversal, encoded traversal, backslashes, NUL, leading slashes and empty paths', () => {
		const base = 'https://api.example/coding';
		for (const bad of [
			'../admin',
			'jobs/../../admin',
			'jobs/%2e%2e/admin',
			'jobs/%2E%2E/x',
			'jobs\\x',
			'\\x',
			'jobs\0x',
			'/jobs',
			'',
			undefined,
		]) {
			expect(resolveUpstreamUrl(base, bad), String(bad)).toBeNull();
		}
	});

	it('rejects non-http(s) or malformed bases', () => {
		expect(resolveUpstreamUrl('', 'health')).toBeNull();
		expect(resolveUpstreamUrl('ftp://api.example/coding', 'health')).toBeNull();
		expect(resolveUpstreamUrl('not a url', 'health')).toBeNull();
	});
});

describe('licence denial message mapping', () => {
	it('maps 402 license_required, the 403 codes and 503 licenses_unavailable', () => {
		expect(authFailureMessage(402, 'license_required')).toBe(
			'Your Keycloak account has no active coding licence (tenant/app not entitled).',
		);
		expect(authFailureMessage(402, null)).toBe(
			'Your Keycloak account has no active coding licence (tenant/app not entitled).',
		);
		for (const code of ['realm_owner_mismatch', 'app_route_mismatch', 'app_host_mismatch']) {
			expect(authFailureMessage(403, code)).toBe('Your account is not authorized for the coding app.');
		}
		expect(authFailureMessage(503, 'licenses_unavailable')).toBe('Licence service temporarily unavailable.');
	});

	it('returns null for unrelated statuses and codes', () => {
		expect(authFailureMessage(401, 'unauthorized')).toBeNull();
		expect(authFailureMessage(403, 'forbidden')).toBeNull();
		expect(authFailureMessage(402, 'other_code')).toBeNull();
		expect(authFailureMessage(503, 'other_code')).toBeNull();
		expect(authFailureMessage(400, 'invalid_json')).toBeNull();
	});

	it('substitutes the actionable message in apiErrorFrom while keeping code/status', () => {
		const denied = apiErrorFrom(402, {
			error: { code: 'license_required', message: 'upstream wording', retryable: false },
		});
		expect(denied.status).toBe(402);
		expect(denied.code).toBe('license_required');
		expect(denied.message).toBe(
			'Your Keycloak account has no active coding licence (tenant/app not entitled).',
		);
		const unauthz = apiErrorFrom(403, {
			error: { code: 'realm_owner_mismatch', message: 'raw', retryable: false },
		});
		expect(unauthz.message).toBe('Your account is not authorized for the coding app.');
		const unavailable = apiErrorFrom(503, {
			error: { code: 'licenses_unavailable', message: 'raw', retryable: true },
		});
		expect(unavailable.message).toBe('Licence service temporarily unavailable.');
		const bare402 = apiErrorFrom(402, 'not-json');
		expect(bare402.message).toBe(
			'Your Keycloak account has no active coding licence (tenant/app not entitled).',
		);
		// Unrelated envelopes keep their upstream message.
		const other = apiErrorFrom(409, {
			error: { code: 'conflict', message: 'Resource exists', retryable: false },
		});
		expect(other.message).toBe('Resource exists');
	});
});

describe('job helpers', () => {
	it('knows terminal job statuses', () => {
		for (const s of ['succeeded', 'failed', 'cancelled', 'unsupported', 'timed_out']) {
			expect(isTerminalStatus(s)).toBe(true);
		}
		for (const s of ['queued', 'running', '', null, undefined]) {
			expect(isTerminalStatus(s)).toBe(false);
		}
	});

	it('formats ids, timestamps and durations', () => {
		expect(shortId('0123456789abcdef', 8)).toBe('01234567');
		expect(shortId('abc')).toBe('abc');
		expect(shortId(null)).toBe('—');
		expect(formatTime('2026-12-17T10:20:30Z')).toBe('2026-12-17 10:20:30 UTC');
		expect(formatTime(null)).toBe('—');
		expect(formatDurationMs(250)).toBe('250 ms');
		expect(formatDurationMs(1500)).toBe('1.5 s');
		expect(formatDurationMs(65_000)).toBe('1 min 5 s');
		expect(formatDurationMs(null)).toBe('—');
	});

	it('builds job list hrefs and parses the cursor trail', () => {
		expect(jobsHref({})).toBe('/jobs');
		expect(jobsHref({ kind: 'lint', after: 'abc', trail: [''] })).toBe(
			'/jobs?kind=lint&after=abc&trail=%5B%22%22%5D',
		);
		expect(parseTrail('["","cursor-1"]')).toEqual(['', 'cursor-1']);
		expect(parseTrail('not json')).toEqual([]);
		expect(parseTrail('{"a":1}')).toEqual([]);
		expect(parseTrail(null)).toEqual([]);
	});
});
