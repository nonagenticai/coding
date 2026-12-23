import { describe, expect, it } from 'vitest';
import { assertSafeRedirectLocation } from '../e2e/redirect-location.ts';

describe('mock-keycloak redirect location', () => {
	it('accepts single-slash relative paths', () => {
		expect(assertSafeRedirectLocation('/login')).toBe('/login');
		expect(assertSafeRedirectLocation('/auth/callback?code=a&state=b')).toBe('/auth/callback?code=a&state=b');
	});

	it('rejects protocol-relative, absolute and header-injecting targets', () => {
		const bad = [
			'',
			'login',
			'//evil.example/login',
			'http://evil.example/login',
			'https://evil.example',
			'javascript:alert(1)',
			'/ok\\evil',
			'/ok\r\nSet-Cookie: x=1',
			'/ok\n',
			'/ok\u0000',
		];
		for (const location of bad) {
			expect(() => assertSafeRedirectLocation(location), location).toThrow();
		}
	});
});
