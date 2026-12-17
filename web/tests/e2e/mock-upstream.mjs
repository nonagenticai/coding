// In-memory mock of the coding upstream API for Playwright e2e tests.
// Listens on 127.0.0.1:${PORT||3411}; enforces the licence Bearer token on every
// tenant-gated route (health and capabilities are unauthenticated, like the real service).
import { createHash } from 'node:crypto';
import http from 'node:http';

const PORT = Number(process.env.PORT || 3411);
const E2E_TOKEN = process.env.E2E_TOKEN || 'good-token';
const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;

/** @type {Map<string, any>} */
const jobs = new Map();
/** @type {Map<string, any[]>} */
const events = new Map();
/** @type {Set<string>} */
const heartbeatSent = new Set();
/** @type {Map<string, { id: string, sha256: string, bytes: number, files: number }>} */
const sources = new Map();
let jobCounter = 0;
let sourceCounter = 0;
let hits = 0;

function send(res, status, body, headers = {}) {
	const text = JSON.stringify(body);
	res.writeHead(status, {
		'content-type': 'application/json; charset=utf-8',
		'content-length': Buffer.byteLength(text),
		...headers,
	});
	res.end(text);
}

function errorBody(code, message, retryable = false) {
	return { error: { code, message, retryable } };
}

function readBody(req) {
	return new Promise((resolve, reject) => {
		const chunks = [];
		let total = 0;
		req.on('data', (chunk) => {
			total += chunk.length;
			if (total > MAX_ARCHIVE_BYTES + 1024 * 1024) {
				reject(Object.assign(new Error('too large'), { code: 'TOO_LARGE' }));
				req.destroy();
				return;
			}
			chunks.push(chunk);
		});
		req.on('end', () => resolve(Buffer.concat(chunks)));
		req.on('error', reject);
	});
}

async function readJson(req) {
	const buf = await readBody(req);
	if (buf.length === 0) return {};
	try {
		return JSON.parse(buf.toString('utf8'));
	} catch {
		return null;
	}
}

function authorized(req) {
	const header = req.headers.authorization;
	return typeof header === 'string' && header === `Bearer ${E2E_TOKEN}`;
}

function requireAuth(req, res) {
	if (authorized(req)) return true;
	send(res, 401, errorBody('unauthorized', 'invalid or missing licence token'));
	return false;
}

function createJob(kind, input) {
	jobCounter += 1;
	const id = `job-${String(jobCounter).padStart(4, '0')}`;
	const now = new Date().toISOString();
	const job = {
		id,
		kind,
		status: 'running',
		cancel_requested: false,
		timings: { queued_at: now, started_at: now },
	};
	jobs.set(id, job);
	events.set(id, [{ seq: 1, kind: 'queued', at: now, payload: { kind, input: input ?? {} } }]);
	return job;
}

const CAPABILITIES = {
	service: 'coding',
	profiles: [
		{ name: 'rust', markers: ['Cargo.toml'], job_kinds: ['lint', 'test', 'build'], tools: ['cargo'] },
		{ name: 'javascript', markers: ['package.json'], job_kinds: ['lint', 'test'], tools: ['node'] },
	],
	job_kinds: [
		{ name: 'lint', execution: 'pod' },
		{ name: 'test', execution: 'pod' },
		{ name: 'build', execution: 'pod' },
		{ name: 'scan', execution: 'worker' },
	],
	unsupported_kinds: ['mutate'],
	runner_capabilities: {
		profiles: ['rust', 'javascript'],
		multi_source: true,
		nextest: true,
		scan: true,
		analyze: true,
		crate_map: true,
		dependency_upgrade: true,
		sbom: true,
		sbom_vulns: true,
		image_scan: true,
		mutate: false,
		command: false,
	},
	schemas: [],
};

const server = http.createServer(async (req, res) => {
	try {
		const url = new URL(req.url ?? '/', `http://127.0.0.1:${PORT}`);
		const pathname = url.pathname;
		const method = (req.method ?? 'GET').toUpperCase();

		if (pathname === '/__stats' && method === 'GET') {
			send(res, 200, { hits });
			return;
		}
		if (!pathname.startsWith('/api/')) {
			send(res, 404, errorBody('not_found', 'not found'));
			return;
		}
		hits += 1;

		// Health and capabilities are unauthenticated/static on the real service.
		if (pathname === '/api/health' && method === 'GET') {
			send(res, 200, { status: 'ok' });
			return;
		}
		if (pathname === '/api/capabilities' && method === 'GET') {
			send(res, 200, CAPABILITIES);
			return;
		}

		if (pathname === '/api/jobs/list' && method === 'POST') {
			if (!requireAuth(req, res)) return;
			const body = await readJson(req);
			if (body === null) {
				send(res, 400, errorBody('invalid_job_input', 'invalid JSON'));
				return;
			}
			const limit = Math.min(Math.max(Number(body.limit) || 50, 1), 200);
			const after = Math.max(0, Number.parseInt(String(body.after ?? '0'), 10) || 0);
			let list = [...jobs.values()].sort((a, b) => (a.id < b.id ? 1 : a.id > b.id ? -1 : 0));
			if (body.kind) list = list.filter((j) => j.kind === body.kind);
			if (body.status) list = list.filter((j) => j.status === body.status);
			const page = list.slice(after, after + limit);
			const next = after + limit < list.length ? String(after + limit) : undefined;
			send(res, 200, next ? { jobs: page, next } : { jobs: page });
			return;
		}

		if (pathname === '/api/jobs' && method === 'POST') {
			if (!requireAuth(req, res)) return;
			const body = await readJson(req);
			if (!body || typeof body.kind !== 'string' || body.kind.length === 0) {
				send(res, 400, errorBody('invalid_job_input', 'kind is required'));
				return;
			}
			const source = body.input?.source;
			if (source?.kind === 'upload' && !sources.has(source.id)) {
				send(res, 404, errorBody('source_not_found', `unknown source ${source.id}`));
				return;
			}
			const job = createJob(body.kind, body.input);
			send(res, 202, job);
			return;
		}

		if (pathname === '/api/sources' && method === 'POST') {
			if (!requireAuth(req, res)) return;
			const contentType = String(req.headers['content-type'] ?? '');
			if (!contentType.toLowerCase().startsWith('application/gzip')) {
				send(res, 415, errorBody('unsupported_media_type', 'expected application/gzip'));
				return;
			}
			let buf;
			try {
				buf = await readBody(req);
			} catch (err) {
				if (err?.code === 'TOO_LARGE') {
					send(res, 413, errorBody('payload_too_large', 'archive exceeds 32 MiB'));
					return;
				}
				throw err;
			}
			if (buf.length > MAX_ARCHIVE_BYTES) {
				send(res, 413, errorBody('payload_too_large', 'archive exceeds 32 MiB'));
				return;
			}
			if (buf.length === 0) {
				send(res, 400, errorBody('invalid_source', 'empty archive'));
				return;
			}
			sourceCounter += 1;
			const id = `src-${String(sourceCounter).padStart(4, '0')}`;
			const sha256 = createHash('sha256').update(buf).digest('hex');
			const source = { id, sha256, bytes: buf.length, files: 1 };
			sources.set(id, source);
			send(res, 201, source);
			return;
		}

		const eventsMatch = /^\/api\/jobs\/([^/]+)\/events$/.exec(pathname);
		if (eventsMatch && method === 'GET') {
			if (!requireAuth(req, res)) return;
			const id = decodeURIComponent(eventsMatch[1] ?? '');
			const job = jobs.get(id);
			if (!job) {
				send(res, 404, errorBody('job_not_found', `unknown job ${id}`));
				return;
			}
			const after = Math.max(0, Number.parseInt(url.searchParams.get('after') ?? '0', 10) || 0);
			const list = events.get(id) ?? [];
			if (job.status === 'running' && after >= 1 && !heartbeatSent.has(id)) {
				heartbeatSent.add(id);
				const seq = (list[list.length - 1]?.seq ?? 0) + 1;
				list.push({ seq, kind: 'heartbeat', at: new Date().toISOString(), payload: { polled: true } });
			}
			const page = list.filter((e) => e.seq > after).slice(0, 500);
			const next = page.length > 0 ? Math.max(...page.map((e) => e.seq)) : after;
			send(res, 200, { events: page, next });
			return;
		}

		const cancelMatch = /^\/api\/jobs\/([^/]+)\/cancel$/.exec(pathname);
		if (cancelMatch && method === 'POST') {
			if (!requireAuth(req, res)) return;
			const id = decodeURIComponent(cancelMatch[1] ?? '');
			const job = jobs.get(id);
			if (!job) {
				send(res, 404, errorBody('job_not_found', `unknown job ${id}`));
				return;
			}
			const now = new Date().toISOString();
			if (!['succeeded', 'failed', 'cancelled', 'unsupported', 'timed_out'].includes(job.status)) {
				job.status = 'cancelled';
				job.cancel_requested = true;
				job.timings = { ...job.timings, finished_at: now, duration_ms: 1500 };
				const list = events.get(id) ?? [];
				const seq = (list[list.length - 1]?.seq ?? 0) + 1;
				list.push({ seq, kind: 'cancelled', at: now, payload: { requested: true } });
				events.set(id, list);
			}
			send(res, 200, job);
			return;
		}

		const jobMatch = /^\/api\/jobs\/([^/]+)$/.exec(pathname);
		if (jobMatch && method === 'GET') {
			if (!requireAuth(req, res)) return;
			const id = decodeURIComponent(jobMatch[1] ?? '');
			const job = jobs.get(id);
			if (!job) {
				send(res, 404, errorBody('job_not_found', `unknown job ${id}`));
				return;
			}
			send(res, 200, job);
			return;
		}

		if (!requireAuth(req, res)) return;
		send(res, 404, errorBody('not_found', `no route for ${method} ${pathname}`));
	} catch (err) {
		console.error('mock-upstream error', err);
		if (!res.headersSent) send(res, 500, errorBody('internal_error', 'mock upstream failed'));
	}
});

server.listen(PORT, '127.0.0.1', () => {
	console.log(`mock-upstream listening on http://127.0.0.1:${PORT}`);
});

for (const signal of ['SIGTERM', 'SIGINT']) {
	process.on(signal, () => {
		server.close(() => process.exit(0));
		setTimeout(() => process.exit(0), 500).unref();
	});
}
