// In-memory mock of the coding upstream API for Playwright e2e tests.
// Listens on 127.0.0.1:${PORT||3411}; verifies mock-Keycloak RS256 access tokens on every
// tenant-gated route (health and capabilities are unauthenticated, like the real service).
// Test controls: POST /__control { reset, force401Times, licenceDenial }; GET /__stats.
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';

const PORT = Number(process.env.PORT || 3411);
const KEYCLOAK_URL = (process.env.KEYCLOAK_URL || 'http://127.0.0.1:3412').replace(/\/+$/, '');
const ISSUER = `${KEYCLOAK_URL}/realms/portal`;
const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;

/** @type {Map<string, any>} */
let jobs = new Map();
/** @type {Map<string, any[]>} */
let events = new Map();
/** @type {Set<string>} */
let heartbeatSent = new Set();
/** @type {Map<string, { id: string, sha256: string, bytes: number, files: number }>} */
let sources = new Map();
let jobCounter = 0;
let sourceCounter = 0;
let hits = 0;
let authRequests = 0;
let authFailures = 0;
let lastAuthorization = null;
let lastRejectedAuthorization = null;
let lastPayload = null;
/** @type {any} */
let lastJobPayload = null;
/** @type {any[]} */
let jobPayloads = [];
/** @type {any[]} */
let sourceUploads = [];
/** @type {string[]} */
let authorizationHistory = [];
let force401Times = 0;
/** @type {string | null} */
let licenceDenial = null;

function resetAll() {
	jobs = new Map();
	events = new Map();
	heartbeatSent = new Set();
	sources = new Map();
	jobCounter = 0;
	sourceCounter = 0;
	hits = 0;
	authRequests = 0;
	authFailures = 0;
	lastAuthorization = null;
	lastRejectedAuthorization = null;
	lastPayload = null;
	lastJobPayload = null;
	jobPayloads = [];
	sourceUploads = [];
	authorizationHistory = [];
	force401Times = 0;
	licenceDenial = null;
}

function stats() {
	return {
		hits,
		authRequests,
		authFailures,
		lastAuthorization,
		lastRejectedAuthorization,
		authorizationHistory,
		lastPayload,
		lastJobPayload,
		jobPayloads,
		sourceUploads,
		force401Times,
		licenceDenial,
		jobCount: jobs.size,
		sourceCount: sources.size,
	};
}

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

// ── Mock-Keycloak bearer verification ─────────────────────────────────────────────────────

/** @type {import('node:crypto').KeyObject | null} */
let publicKey = null;

async function ensureKey(force = false) {
	if (publicKey && !force) return publicKey;
	try {
		const res = await fetch(`${KEYCLOAK_URL}/__key`);
		if (!res.ok) return publicKey;
		const data = await res.json();
		publicKey = createPublicKey(data.publicKeyPem);
		return publicKey;
	} catch {
		return publicKey;
	}
}

function verifyJwt(token, key) {
	const parts = token.split('.');
	if (parts.length !== 3) return null;
	let header;
	let payload;
	try {
		header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
		payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
	} catch {
		return null;
	}
	if (!header || header.alg !== 'RS256') return null;
	let ok = false;
	try {
		ok = cryptoVerify(
			'RSA-SHA256',
			Buffer.from(`${parts[0]}.${parts[1]}`),
			key,
			Buffer.from(parts[2], 'base64url'),
		);
	} catch {
		ok = false;
	}
	if (!ok) return null;
	if (payload.iss !== ISSUER) return null;
	if (typeof payload.exp !== 'number' || payload.exp * 1000 <= Date.now()) return null;
	return payload;
}

async function verifyBearer(token) {
	const key = await ensureKey(false);
	let payload = key ? verifyJwt(token, key) : null;
	if (!payload) {
		const refreshed = await ensureKey(true);
		payload = refreshed ? verifyJwt(token, refreshed) : null;
	}
	return payload;
}

function denialFor(code) {
	if (code === 'license_required') {
		return { status: 402, body: errorBody('license_required', 'no active coding licence for tenant') };
	}
	if (code === 'realm_owner_mismatch') {
		return { status: 403, body: errorBody('realm_owner_mismatch', 'tenant realm owner mismatch') };
	}
	if (code === 'app_route_mismatch') {
		return { status: 403, body: errorBody('app_route_mismatch', 'app route mismatch') };
	}
	if (code === 'licenses_unavailable') {
		return {
			status: 503,
			body: errorBody('licenses_unavailable', 'licence service temporarily unavailable', true),
		};
	}
	return null;
}

async function requireAuth(req, res) {
	authRequests += 1;
	const header = req.headers.authorization;
	if (typeof header !== 'string' || !header.startsWith('Bearer ')) {
		authFailures += 1;
		send(res, 401, errorBody('unauthorized', 'missing bearer token'));
		return null;
	}
	lastAuthorization = header;
	authorizationHistory.push(header);
	if (authorizationHistory.length > 20) authorizationHistory.shift();
	const payload = await verifyBearer(header.slice(7));
	if (!payload) {
		authFailures += 1;
		lastRejectedAuthorization = header;
		send(res, 401, errorBody('unauthorized', 'invalid or expired bearer token'));
		return null;
	}
	lastPayload = payload;
	if (force401Times > 0) {
		force401Times -= 1;
		lastRejectedAuthorization = header;
		send(res, 401, errorBody('unauthorized', 'forced 401 for refresh test'));
		return null;
	}
	if (licenceDenial) {
		const denial = denialFor(licenceDenial);
		if (denial) {
			send(res, denial.status, denial.body);
			return null;
		}
	}
	return payload;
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

const DUPLICATION_REPORT = {
	files: 12,
	loc: 1840,
	clusters: 3,
	duplicated_lines: 96,
	truncated: false,
	items: [
		{
			kind: 'exact',
			language: 'Rust',
			tokens: 48,
			lines: 22,
			similarity: 10000,
			locations: [
				{ path: 'src/billing/charge.rs', start_line: 12, end_line: 33, symbol: 'charge_invoice' },
				{ path: 'src/legacy/charge.rs', start_line: 40, end_line: 61, symbol: 'charge_invoice_v1' },
			],
		},
		{
			kind: 'near',
			language: 'Rust',
			tokens: 64,
			lines: 30,
			similarity: 7500,
			locations: [
				{ path: 'src/api/handler.rs', start_line: 100, end_line: 129, symbol: 'handle_request' },
				{ path: 'src/api/legacy_handler.rs', start_line: 15, end_line: 44 },
			],
		},
	],
};

function clone(value) {
	return JSON.parse(JSON.stringify(value));
}

function buildAnalyzeResult(input) {
	const requested = Array.isArray(input?.analyze?.families) ? input.analyze.families : [];
	const families = [];
	if (requested.length === 0 || requested.includes('duplication')) {
		families.push({
			family: 'duplication',
			status: 'ran',
			duration_ms: 42,
			duplication: clone(DUPLICATION_REPORT),
		});
	}
	for (const name of requested) {
		if (name === 'duplication') continue;
		if (name === 'quality' || name === 'hunts') {
			families.push({
				family: name,
				status: 'unsupported',
				reason: `no ${name} tool is available for html trees in the mock`,
				duration_ms: 2,
			});
		} else if (name === 'structure') {
			families.push({
				family: 'structure',
				status: 'ran',
				duration_ms: 5,
				structure: {
					files: 12,
					symbols: 40,
					loc: 1840,
					languages: { Rust: 12 },
					truncated: false,
				},
			});
		} else {
			families.push({ family: name, status: 'ran', duration_ms: 5 });
		}
	}
	if (requested.length === 0) {
		families.push({
			family: 'quality',
			status: 'unsupported',
			reason: 'no quality linter is available for html trees',
			duration_ms: 2,
		});
	}
	const checks = families.map((family) => ({
		name: `analysis:${family.family}`,
		status: family.status === 'ran' ? 'passed' : family.status === 'failed' ? 'failed' : 'unavailable',
		duration_ms: family.duration_ms,
		...(family.reason ? { reason: family.reason } : {}),
	}));
	return {
		status: 'succeeded',
		summary: 'analysis completed',
		checks,
		analysis: [{ ecosystem: 'rust', families }],
		log: { truncated: false },
	};
}

function buildScanResult() {
	return {
		status: 'succeeded',
		summary: 'scan completed',
		checks: [
			{
				name: 'scan:secret',
				status: 'passed',
				duration_ms: 12,
				findings: {
					count: 1,
					truncated: false,
					items: [
						{
							id: 'secret.aws-access-key',
							title: 'AWS access key committed',
							severity: 'high',
							path: 'src/config.ts',
							line: 4,
						},
					],
				},
			},
			{
				name: 'scan:dependencies',
				status: 'passed',
				duration_ms: 20,
				findings: { count: 0, truncated: false, items: [] },
			},
		],
		log: { truncated: false },
	};
}

function finishJob(job, result) {
	const now = new Date().toISOString();
	job.status = 'succeeded';
	job.timings = { ...job.timings, finished_at: now, duration_ms: 42 };
	job.result = result;
	const list = events.get(job.id) ?? [];
	const seq = (list[list.length - 1]?.seq ?? 0) + 1;
	list.push({ seq, kind: 'finished', at: now, payload: { status: 'succeeded' } });
	events.set(job.id, list);
	return job;
}

function countTarEntries(buf) {
	try {
		const tar = gunzipSync(buf);
		let offset = 0;
		let count = 0;
		while (offset + 512 <= tar.length) {
			const block = tar.subarray(offset, offset + 512);
			if (block.every((byte) => byte === 0)) break;
			const sizeText = block.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
			const size = Number.parseInt(sizeText || '0', 8) || 0;
			const type = String.fromCharCode(block[156] || 0x30);
			if (type === '0' || type === '\0') count += 1;
			offset += 512 + Math.ceil(size / 512) * 512;
		}
		return count;
	} catch {
		return 1;
	}
}

const PARSED_ECOSYSTEMS = ['rust', 'python', 'javascript', 'typescript', 'go', 'c', 'java', 'csharp'];
const INVENTORY_ECOSYSTEMS = ['rust', 'python', 'javascript', 'typescript', 'go', 'java', 'csharp'];
const ALL_PROFILES = ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'];
const BUILD_PROFILES = ['rust', 'js', 'go', 'c', 'java', 'csharp'];
const SOURCE_KINDS = ['inline', 'upload', 'workspace', 'git'];

const CAPABILITIES = {
	service: 'coding',
	profiles: [
		{
			name: 'rust',
			markers: ['Cargo.toml'],
			job_kinds: ['test', 'lint', 'build', 'check'],
			tools: ['cargo'],
		},
		{ name: 'js', markers: ['package.json'], job_kinds: ['test', 'lint', 'build', 'check'], tools: ['node'] },
	],
	job_kinds: [
		{ name: 'test', execution: 'pod' },
		{ name: 'lint', execution: 'pod' },
		{ name: 'build', execution: 'pod' },
		{ name: 'check', execution: 'pod' },
		{
			name: 'analyze',
			execution: 'pod',
			title: 'Static analysis',
			description:
				'Run static-analysis families over a source tree: structure, complexity, duplication, dependency inventory, quality linters and security hunts.',
			source_kinds: SOURCE_KINDS,
			requires_source: true,
		},
		{
			name: 'scan',
			execution: 'pod',
			title: 'Security & dependency scan',
			description:
				'Scan a source tree for committed secrets, vulnerable dependencies and infrastructure-as-code misconfiguration.',
			source_kinds: SOURCE_KINDS,
			requires_source: true,
		},
	],
	unsupported_kinds: ['mutate'],
	runner_capabilities: {
		profiles: ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'],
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
	analyze_families: [
		{
			name: 'structure',
			description: 'Files, symbols and lines of code from the tree-sitter outline of the tree.',
			result_key: 'structure',
			supported_ecosystems: PARSED_ECOSYSTEMS,
			thresholds: [],
			caps: [
				{
					name: 'max_files',
					value: 1000,
					unit: 'files',
					description: 'Maximum source files read from one tree.',
				},
				{
					name: 'max_file_bytes',
					value: 524288,
					unit: 'bytes',
					description: 'Maximum size of one source file read (512 KiB).',
				},
				{
					name: 'max_languages',
					value: 32,
					unit: 'languages',
					description: 'Maximum distinct languages named in the summary.',
				},
			],
		},
		{
			name: 'complexity',
			description: 'Per-function cyclomatic complexity and line span, highest complexity first.',
			result_key: 'complexity',
			supported_ecosystems: PARSED_ECOSYSTEMS,
			thresholds: [],
			caps: [
				{
					name: 'max_files',
					value: 1000,
					unit: 'files',
					description: 'Maximum source files read from one tree.',
				},
				{
					name: 'max_file_bytes',
					value: 524288,
					unit: 'bytes',
					description: 'Maximum size of one source file read (512 KiB).',
				},
				{
					name: 'max_functions',
					value: 2000,
					unit: 'functions',
					description: 'Maximum functions analyzed before the report is marked truncated.',
				},
				{
					name: 'top_functions',
					value: 20,
					unit: 'functions',
					description: 'Maximum highest-complexity functions returned in the report.',
				},
			],
		},
		{
			name: 'duplication',
			description:
				'Deterministic exact, normalized and near duplicate code clusters across functions, methods and files.',
			result_key: 'duplication',
			supported_ecosystems: PARSED_ECOSYSTEMS,
			thresholds: [
				{
					name: 'min_unit_tokens',
					value: 10,
					unit: 'tokens',
					description: 'Minimum normalized tokens for a function or file unit to be compared.',
				},
				{
					name: 'min_near_shared',
					value: 2,
					unit: 'shingles',
					description: 'Minimum shared winnowed shingles for a near-duplicate candidate pair.',
				},
				{
					name: 'shingle_tokens',
					value: 4,
					unit: 'tokens',
					description: 'Token width of each fingerprint shingle.',
				},
				{
					name: 'winnow_window',
					value: 4,
					unit: 'shingles',
					description: "Winnowing window over each unit's shingle sequence.",
				},
				{
					name: 'near_similarity_bp',
					value: 5000,
					unit: 'basis_points',
					description: 'Minimum full shingle-set Jaccard similarity for a near cluster (50%).',
				},
			],
			caps: [
				{
					name: 'max_files',
					value: 1000,
					unit: 'files',
					description: 'Maximum source files read from one tree.',
				},
				{
					name: 'max_file_bytes',
					value: 524288,
					unit: 'bytes',
					description: 'Maximum size of one source file read (512 KiB).',
				},
				{
					name: 'max_units',
					value: 5000,
					unit: 'units',
					description: 'Maximum code units collected for clustering.',
				},
				{
					name: 'max_shingles',
					value: 500000,
					unit: 'shingles',
					description: 'Maximum fingerprint shingles built across the tree.',
				},
				{
					name: 'max_near_candidates',
					value: 256,
					unit: 'candidates',
					description: 'Maximum near-duplicate candidate pairs scored with full similarity.',
				},
				{
					name: 'max_unit_tokens_for_shingles',
					value: 8000,
					unit: 'tokens',
					description: 'Units longer than this are excluded from near-shingle fingerprinting.',
				},
				{
					name: 'max_clusters',
					value: 30,
					unit: 'clusters',
					description: 'Maximum duplication clusters returned in the report.',
				},
				{
					name: 'max_locations',
					value: 10,
					unit: 'locations',
					description: 'Maximum locations returned per duplication cluster.',
				},
			],
		},
		{
			name: 'quality',
			description:
				'Existing linter diagnostics from clippy, ruff, eslint, go vet, google-java-format and dotnet format.',
			result_key: 'findings',
			supported_ecosystems: INVENTORY_ECOSYSTEMS,
			thresholds: [],
			caps: [
				{
					name: 'max_finding_items',
					value: 100,
					unit: 'items',
					description: 'Maximum finding items returned in the result line.',
				},
			],
		},
		{
			name: 'hunts',
			description: 'Security rules from clippy security lints, ruff S rules and semgrep community rules.',
			result_key: 'findings',
			supported_ecosystems: [...INVENTORY_ECOSYSTEMS, 'c', 'ruby', 'php'],
			thresholds: [],
			caps: [
				{
					name: 'max_finding_items',
					value: 100,
					unit: 'items',
					description: 'Maximum finding items returned in the result line.',
				},
			],
		},
	],
	scan_checks: [
		{
			name: 'secret',
			description: 'Scans the tree for committed secrets with Betterleaks; matched secrets are redacted.',
		},
		{ name: 'dependencies', description: 'Scans lockfiles and manifests for vulnerable dependencies.' },
		{
			name: 'iac',
			description: 'Scans infrastructure-as-code files for misconfiguration with trivy config.',
		},
	],
	sources: {
		kinds: SOURCE_KINDS,
		upload: {
			content_type: 'application/gzip',
			max_compressed_bytes: 32 * 1024 * 1024,
			max_expanded_bytes: 128 * 1024 * 1024,
			max_entries: 100000,
			max_file_bytes: 8 * 1024 * 1024,
		},
		inline: { max_bytes: 48 * 1024 },
		git: { enabled: true, host: 'github.com', allowlist_only: true },
	},
	presets: [
		{
			id: 'find_duplicate_code',
			title: 'Find duplicate code',
			description:
				'Find exact, normalized and near duplicate code blocks across source files in supported languages.',
			kind: 'analyze',
			families: ['duplication'],
			profiles: ALL_PROFILES,
		},
		{
			id: 'full_static_analysis',
			title: 'Full static analysis',
			description:
				'Run every static-analysis family the detected ecosystem supports: structure, complexity, duplication, dependencies, quality and hunts.',
			kind: 'analyze',
			families: [],
			profiles: ALL_PROFILES,
		},
		{
			id: 'security_dependency_scan',
			title: 'Security & dependency scan',
			description:
				'Scan for committed secrets, vulnerable dependencies and infrastructure-as-code misconfiguration.',
			kind: 'scan',
			families: [],
			profiles: ALL_PROFILES,
		},
		{
			id: 'run_tests',
			title: 'Run tests',
			description: "Run the repository's test suite under the selected toolchain profile.",
			kind: 'test',
			families: [],
			profiles: ALL_PROFILES,
		},
		{
			id: 'lint',
			title: 'Lint',
			description: 'Run lint diagnostics under the selected toolchain profile.',
			kind: 'lint',
			families: [],
			profiles: ALL_PROFILES,
		},
		{
			id: 'build',
			title: 'Build',
			description: 'Build the repository under the selected toolchain profile.',
			kind: 'build',
			families: [],
			profiles: BUILD_PROFILES,
		},
		{
			id: 'check',
			title: 'Check',
			description: "Run the profile's combined check plan.",
			kind: 'check',
			families: [],
			profiles: ALL_PROFILES,
		},
	],
};

const server = http.createServer(async (req, res) => {
	try {
		const url = new URL(req.url ?? '/', `http://127.0.0.1:${PORT}`);
		const pathname = url.pathname;
		const method = (req.method ?? 'GET').toUpperCase();

		if (pathname === '/__stats' && method === 'GET') {
			send(res, 200, stats());
			return;
		}
		if (pathname === '/__control' && method === 'POST') {
			const body = await readJson(req);
			if (!body) {
				send(res, 400, errorBody('invalid_json', 'invalid JSON'));
				return;
			}
			if (body.reset) {
				resetAll();
			} else {
				if (typeof body.force401Times === 'number') force401Times = Math.max(0, body.force401Times);
				if ('licenceDenial' in body) {
					licenceDenial = body.licenceDenial === null ? null : String(body.licenceDenial);
				}
			}
			send(res, 200, { ok: true, ...stats() });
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
			if (!(await requireAuth(req, res))) return;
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
			if (!(await requireAuth(req, res))) return;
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
			lastJobPayload = body;
			jobPayloads.push(body);
			if (jobPayloads.length > 20) jobPayloads.shift();
			const job = createJob(body.kind, body.input);
			if (body.kind === 'analyze') {
				finishJob(job, buildAnalyzeResult(body.input));
			} else if (body.kind === 'scan') {
				finishJob(job, buildScanResult());
			}
			send(res, 202, job);
			return;
		}

		if (pathname === '/api/sources' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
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
			const files = countTarEntries(buf);
			const source = { id, sha256, bytes: buf.length, files };
			sources.set(id, source);
			sourceUploads.push(source);
			send(res, 201, source);
			return;
		}

		const eventsMatch = /^\/api\/jobs\/([^/]+)\/events$/.exec(pathname);
		if (eventsMatch && method === 'GET') {
			if (!(await requireAuth(req, res))) return;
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
			if (!(await requireAuth(req, res))) return;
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
			if (!(await requireAuth(req, res))) return;
			const id = decodeURIComponent(jobMatch[1] ?? '');
			const job = jobs.get(id);
			if (!job) {
				send(res, 404, errorBody('job_not_found', `unknown job ${id}`));
				return;
			}
			send(res, 200, job);
			return;
		}

		if (!(await requireAuth(req, res))) return;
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
