import adapter from '@sveltejs/adapter-node';
import { sveltekit } from '@sveltejs/kit/vite';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vitest/config';
import { CSP_DIRECTIVES } from './csp-directives.ts';

export default defineConfig({
	plugins: [
		// SvelteKit configuration lives in vite.config.ts since Kit 3. `svelte.config.js` is
		// no longer supported, and Kit 3 removed the built-in `$lib` alias; the explicit alias
		// below is Kit's documented compatibility path.
		sveltekit({
			alias: { $lib: 'src/lib' },
			preprocess: vitePreprocess(),
			adapter: adapter({ out: 'build' }),
			csp: {
				mode: 'auto',
				directives: CSP_DIRECTIVES,
			},
		}),
	],
	test: {
		environment: 'jsdom',
		include: ['tests/unit/**/*.test.ts'],
		setupFiles: [],
	},
	resolve: process.env.VITEST ? { conditions: ['browser'] } : undefined,
});
