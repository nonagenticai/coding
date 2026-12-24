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
/** @type {Map<string, any>} */
let sources = new Map();
/** @type {Map<string, any>} */
let projects = new Map();
/** @type {string[]} */
let projectOrder = [];
/** @type {Map<string, any>} */
let workspaces = new Map();
/** @type {Map<string, any>} */
let jobInputs = new Map();
let jobCounter = 0;
let sourceCounter = 0;
let projectCounter = 0;
let workspaceCounter = 0;
/** @type {any} */
let lastBuildRequest = null;
/** @type {any[]} */
let buildRequests = [];
/** @type {any[]} */
let workspaceApplyRequests = [];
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
	projects = new Map();
	projectOrder = [];
	workspaces = new Map();
	jobInputs = new Map();
	jobCounter = 0;
	sourceCounter = 0;
	projectCounter = 0;
	workspaceCounter = 0;
	lastBuildRequest = null;
	buildRequests = [];
	workspaceApplyRequests = [];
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
		projectsCount: projects.size,
		workspacesCount: workspaces.size,
		lastBuildRequest,
		buildRequests,
		workspaceApplyRequests,
	};
}

function fail(status, code, message, details = undefined) {
	const err = new Error(message);
	// @ts-ignore
	err.status = status;
	// @ts-ignore
	err.code = code;
	// @ts-ignore
	if (details !== undefined) err.details = details;
	throw err;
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

function errorBody(code, message, retryable = false, details = undefined) {
	return { error: { code, message, retryable, ...(details !== undefined ? { details } : {}) } };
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

function createJob(kind, input, context = null) {
	jobCounter += 1;
	const id = `job-${String(jobCounter).padStart(4, '0')}`;
	const now = new Date().toISOString();
	const job = {
		id,
		kind,
		status: 'running',
		cancel_requested: false,
		timings: { queued_at: now, started_at: now },
		...(context && typeof context === 'object' && !Array.isArray(context) ? { context } : {}),
	};
	jobs.set(id, job);
	jobInputs.set(id, input ?? {});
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

const DUPLICATION_ARTIFACT_BYTES = Buffer.from(JSON.stringify(DUPLICATION_REPORT), 'utf8');
const DUPLICATION_ARTIFACT_SHA = createHash('sha256').update(DUPLICATION_ARTIFACT_BYTES).digest('hex');

function duplicationWithArtifact() {
	return {
		...clone(DUPLICATION_REPORT),
		artifact: {
			kind: 'duplication_report',
			format: 'json',
			encoding: 'utf-8',
			sha256: DUPLICATION_ARTIFACT_SHA,
			compressed_bytes: DUPLICATION_ARTIFACT_BYTES.length,
			uncompressed_bytes: DUPLICATION_ARTIFACT_BYTES.length,
			clusters: DUPLICATION_REPORT.clusters,
			locations: 4,
			complete: true,
		},
	};
}

const CONTRACT_RESULT = {
	status: 'succeeded',
	summary: 'contract check completed with findings',
	checks: [
		{
			name: 'contract.check',
			status: 'failed',
			exit_code: 1,
			duration_ms: 33,
			reason: '1 FAIL finding, 1 warning and 1 parse error',
		},
	],
	contracts: [
		{
			schema: 'coding.contracts/1',
			source: 'mock-repo',
			mode: 'check',
			status: 'failed',
			complete: true,
			notes: ['Scanned 42 source files; 1 file skipped.'],
			summary: {
				files_scanned: 42,
				files_skipped: 1,
				client_files: 12,
				client_calls: 30,
				route_files: 8,
				service_routes: 20,
				schema_models: 6,
				opaque_calls: 1,
				violations: 1,
				warnings: 1,
				parse_errors: 1,
				truncated: false,
			},
			violations: [
				{
					severity: 'FAIL',
					kind: 'unknown_route',
					root_cause: 'missing_route',
					message: 'Client calls GET /api/v1/missing but no matching server route exists',
					method: 'GET',
					normalized_path: '/api/missing',
					client: { file: 'src/api.ts', line: 12, symbol: 'fetchMissing' },
					server: null,
					closest_route: 'GET /api/present',
					suggestion: 'Add the server route or fix the client path.',
					evidence: 'client: fetch("/api/v1/missing")',
				},
			],
			warnings: [
				{
					severity: 'WARN',
					kind: 'opaque_call',
					message: 'Dynamic client path cannot be resolved statically',
					method: 'POST',
					normalized_path: '/api/<dynamic>',
					client: { file: 'src/api.ts', line: 30 },
					server: null,
					suggestion: '',
					evidence: '',
				},
			],
			parse_errors: [
				{
					file: 'src/weird.ts',
					line: 7,
					kind: 'parse_error',
					message: 'Unexpected token while parsing client HTTP call',
				},
			],
			routes: [
				{
					service: 'coding',
					method: 'GET',
					path: '/api/projects/list',
					normalized: '/api/projects/list',
					name: 'list_projects',
					classification: 'consumed',
					supergraph_only: false,
					consumers: [{ file: 'src/api.ts', line: 4 }],
				},
			],
			orphans: [],
			flows: [],
			allowlist: null,
			ratchet: null,
		},
	],
};

function buildContractResult(input) {
	const result = clone(CONTRACT_RESULT);
	const mode = typeof input?.mode === 'string' && input.mode ? input.mode : 'check';
	result.contracts[0].mode = mode;
	result.contracts[0].source =
		Array.isArray(input?.paths) && input.paths.length > 0 ? input.paths[0] : 'mock-repo';
	result.checks[0].name = `contract.${mode}`;
	return result;
}

function buildGateResult(kind) {
	return {
		status: 'succeeded',
		summary: `${kind} completed`,
		checks: [{ name: `${kind}:run`, status: 'passed', duration_ms: 12 }],
		log: { truncated: false },
	};
}

function resultForJob(job) {
	const input = jobInputs.get(job.id) ?? {};
	switch (job.kind) {
		case 'analyze':
			return buildAnalyzeResult(input);
		case 'scan':
			return buildScanResult();
		case 'contract':
			return buildContractResult(input);
		case 'test':
		case 'lint':
		case 'build':
		case 'check':
			return buildGateResult(job.kind);
		default:
			return { status: 'succeeded', summary: `${job.kind} completed` };
	}
}

function buildAnalyzeResult(input) {
	const requested = Array.isArray(input?.analyze?.families) ? input.analyze.families : [];
	const families = [];
	if (requested.length === 0 || requested.includes('duplication')) {
		families.push({
			family: 'duplication',
			status: 'ran',
			duration_ms: 42,
			duplication: duplicationWithArtifact(),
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

function parseTarEntries(buf) {
	try {
		const tar = gunzipSync(buf);
		const entries = [];
		let offset = 0;
		while (offset + 512 <= tar.length) {
			const block = tar.subarray(offset, offset + 512);
			if (block.every((byte) => byte === 0)) break;
			const nameRaw = block.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
			const prefixRaw = block.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
			const full = prefixRaw ? `${prefixRaw}/${nameRaw}` : nameRaw;
			const sizeText = block.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
			const size = Number.parseInt(sizeText || '0', 8) || 0;
			const type = String.fromCharCode(block[156] || 0x30);
			const start = offset + 512;
			const data = tar.subarray(start, start + size);
			if ((type === '0' || type === '\0') && full) {
				const path = full.replace(/^\.\//, '').replace(/^\/+/, '');
				if (path && !path.endsWith('/')) entries.push({ path, data: Buffer.from(data) });
			}
			offset += 512 + Math.ceil(size / 512) * 512;
		}
		return entries;
	} catch {
		return [];
	}
}

function countTarEntries(buf) {
	const entries = parseTarEntries(buf);
	return entries.length > 0 ? entries.length : 1;
}

// ── Workspace / project state helpers ──────────────────────────────────────────────────────

function sha256Hex(buf) {
	return createHash('sha256').update(buf).digest('hex');
}

function isBinaryBuffer(buf) {
	const head = buf.subarray(0, Math.min(buf.length, 8192));
	for (const byte of head) if (byte === 0) return true;
	try {
		new TextDecoder('utf-8', { fatal: true }).decode(buf);
		return false;
	} catch {
		return true;
	}
}

function languageForPath(path) {
	const lower = path.toLowerCase();
	const base = lower.slice(lower.lastIndexOf('/') + 1);
	if (base === 'dockerfile') return 'Dockerfile';
	const ext = base.includes('.') ? base.slice(base.lastIndexOf('.') + 1) : '';
	const map = {
		py: 'Python',
		pyi: 'Python',
		ts: 'TypeScript',
		tsx: 'TypeScript',
		js: 'JavaScript',
		jsx: 'JavaScript',
		mjs: 'JavaScript',
		cjs: 'JavaScript',
		rs: 'Rust',
		go: 'Go',
		java: 'Java',
		c: 'C',
		h: 'C',
		cpp: 'C++',
		cc: 'C++',
		hpp: 'C++',
		cs: 'C#',
		rb: 'Ruby',
		php: 'PHP',
		swift: 'Swift',
		kt: 'Kotlin',
		json: 'JSON',
		md: 'Markdown',
		yaml: 'YAML',
		yml: 'YAML',
		toml: 'TOML',
		sh: 'Shell',
		html: 'HTML',
		css: 'CSS',
		svelte: 'Svelte',
	};
	return map[ext] ?? 'Other';
}

function languageStats(files) {
	const out = {};
	for (const [path, file] of files) {
		const language = languageForPath(path);
		const bytes = file.data.length;
		if (!out[language]) out[language] = { files: 0, bytes: 0 };
		out[language].files += 1;
		out[language].bytes += bytes;
	}
	return out;
}

function mergeLanguages(target, source) {
	for (const [language, stat] of Object.entries(source)) {
		if (!target[language]) target[language] = { files: 0, bytes: 0 };
		target[language].files += stat.files;
		target[language].bytes += stat.bytes;
	}
}

function countBy(items, keyFn) {
	const out = {};
	for (const item of items) {
		const key = keyFn(item);
		out[key] = (out[key] ?? 0) + 1;
	}
	return out;
}

function densityOf(nodes, edges) {
	if (nodes < 2) return 0;
	return edges / (nodes * (nodes - 1));
}

function lineCountOf(buf) {
	if (buf.length === 0) return 0;
	const text = buf.toString('utf8');
	if (text.endsWith('\n')) return text.split('\n').length - 1;
	return text.split('\n').length;
}

function symbolsForFile(path, text) {
	const lines = text.split('\n');
	if (text.endsWith('\n')) lines.pop();
	const decls = [];
	const re =
		/^(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(def|class|function|const|fn|func|struct|interface|type)\s+([A-Za-z_$][\w$]*)/;
	const kinds = {
		def: 'function',
		function: 'function',
		fn: 'function',
		func: 'function',
		class: 'class',
		struct: 'struct',
		interface: 'interface',
		const: 'const',
		type: 'type',
	};
	for (let i = 0; i < lines.length; i += 1) {
		const match = re.exec((lines[i] ?? '').trimStart());
		if (!match) continue;
		decls.push({ name: match[2], kind: kinds[match[1]] ?? 'symbol', start_line: i + 1 });
	}
	const symbols = [];
	for (let i = 0; i < decls.length; i += 1) {
		const current = decls[i];
		const next = decls[i + 1];
		let end = next ? next.start_line - 1 : lines.length;
		while (end > current.start_line && (lines[end - 1] ?? '').trim() === '') end -= 1;
		symbols.push({
			name: current.name,
			kind: current.kind,
			path,
			start_line: current.start_line,
			end_line: Math.max(current.start_line, end),
			signature: (lines[current.start_line - 1] ?? '').trim(),
		});
	}
	return symbols;
}

function cloneFiles(files) {
	const out = new Map();
	for (const [path, file] of files) {
		out.set(path, {
			data: Buffer.from(file.data),
			executable: file.executable === true,
			symlink: file.symlink === true,
		});
	}
	return out;
}

function workspaceFilesBytes(files) {
	let bytes = 0;
	for (const file of files.values()) bytes += file.data.length;
	return bytes;
}

function workspaceMeta(ws) {
	return {
		id: ws.id,
		name: ws.name,
		base_kind: ws.base_kind,
		...(ws.base_repo ? { base_repo: ws.base_repo } : {}),
		...(ws.base_ref ? { base_ref: ws.base_ref } : {}),
		revision: ws.revision,
		files: ws.files.size,
		bytes: workspaceFilesBytes(ws.files),
		created_at: ws.created_at,
		updated_at: ws.updated_at,
		roots: ws.roots,
	};
}

function findWorkspace(id) {
	const ws = workspaces.get(id);
	if (!ws) fail(404, 'workspace_not_found', `unknown workspace ${id}`);
	return ws;
}

function workspaceSnapshot(ws, revision) {
	if (revision === undefined || revision === null) return ws.files;
	if (!Number.isInteger(revision) || revision < 0) {
		fail(400, 'workspace_invalid', 'revision must be a non-negative whole number');
	}
	const entry = ws.history.find((item) => item.revision === revision);
	if (!entry) fail(404, 'revision_not_found', `revision r${revision} is not recorded`);
	return entry.snapshot;
}

function createWorkspace(body) {
	workspaceCounter += 1;
	const id = `ws-${String(workspaceCounter).padStart(4, '0')}`;
	const now = new Date().toISOString();
	const from = body?.from;
	const files = new Map();
	let base_kind = 'empty';
	let base_repo;
	let base_ref;
	if (from && typeof from === 'object' && from.kind === 'upload') {
		const source = sources.get(from.id);
		if (!source) fail(404, 'source_not_found', `unknown source ${from.id}`);
		base_kind = 'upload';
		for (const entry of source.entries ?? []) {
			files.set(entry.path, { data: Buffer.from(entry.data), executable: false, symlink: false });
		}
	} else if (from && typeof from === 'object' && from.kind === 'git') {
		base_kind = 'git';
		base_repo = typeof from.repo === 'string' ? from.repo : undefined;
		base_ref = typeof from.ref === 'string' && from.ref ? from.ref : 'main';
		files.set('README.md', {
			data: Buffer.from(`# ${base_repo ?? id}\n`, 'utf8'),
			executable: false,
			symlink: false,
		});
	}
	const name = typeof body?.name === 'string' && body.name.trim().length > 0 ? body.name.trim() : id;
	const ws = {
		id,
		name,
		base_kind,
		...(base_repo ? { base_repo } : {}),
		...(base_ref ? { base_ref } : {}),
		created_at: now,
		updated_at: now,
		revision: 0,
		files,
		history: [
			{
				revision: 0,
				label: null,
				cause: 'create',
				created_at: now,
				snapshot: cloneFiles(files),
			},
		],
		roots: [
			{
				root: '',
				origin_kind: base_kind,
				...(base_repo ? { origin_repo: base_repo } : {}),
				...(base_ref ? { origin_ref: base_ref } : {}),
				read_only: body?.read_only === true,
			},
		],
	};
	workspaces.set(id, ws);
	return ws;
}

function applyUnifiedPatch(text, diff) {
	const fileLines = text.split('\n');
	const diffLines = String(diff).split('\n');
	const out = [];
	let cursor = 0;
	let index = 0;
	while (index < diffLines.length) {
		const line = diffLines[index] ?? '';
		if (line.startsWith('---') || line.startsWith('+++')) {
			index += 1;
			continue;
		}
		if (line.startsWith('@@')) {
			const match = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
			if (!match) fail(409, 'patch_invalid', 'invalid hunk header');
			const oldStart = Number(match[1]);
			const target = Math.max(0, oldStart - 1);
			while (cursor < target && cursor < fileLines.length) out.push(fileLines[cursor++]);
			index += 1;
			while (
				index < diffLines.length &&
				!diffLines[index].startsWith('@@') &&
				!diffLines[index].startsWith('--- ')
			) {
				const raw = diffLines[index] ?? '';
				if (raw === '') {
					index += 1;
					continue;
				}
				const tag = raw[0];
				const body = raw.slice(1);
				if (tag === ' ') {
					out.push(fileLines[cursor]);
					cursor += 1;
				} else if (tag === '-') {
					cursor += 1;
				} else if (tag === '+') {
					out.push(body);
				} else if (tag === '\\') {
					// "\ No newline at end of file" marker: nothing to append.
				} else {
					fail(409, 'patch_invalid', `unexpected patch line: ${raw.slice(0, 40)}`);
				}
				index += 1;
			}
			continue;
		}
		index += 1;
	}
	while (cursor < fileLines.length) out.push(fileLines[cursor++]);
	return out.join('\n');
}

function applyOpsToWorkspace(ws, ops) {
	if (!Array.isArray(ops)) fail(400, 'workspace_invalid', 'ops must be a list');
	const results = [];
	for (const op of ops) {
		if (!op || typeof op !== 'object' || typeof op.op !== 'string') {
			fail(400, 'workspace_invalid', 'each op needs a string op');
		}
		const path = typeof op.path === 'string' ? op.path : '';
		if (op.op === 'write') {
			if (!path) fail(400, 'path_invalid', 'path is required');
			let data;
			if (typeof op.base64 === 'string') {
				data = Buffer.from(op.base64, 'base64');
				if (op.encoding === 'gzip+base64') {
					try {
						data = gunzipSync(data);
					} catch {
						fail(400, 'workspace_invalid', 'gzip+base64 payload could not be decompressed');
					}
				}
			} else {
				data = Buffer.from(typeof op.text === 'string' ? op.text : '', 'utf8');
			}
			ws.files.set(path, {
				data,
				executable: op.executable === true,
				symlink: false,
			});
			results.push({ op: 'write', path, sha256: sha256Hex(data), bytes: data.length });
		} else if (op.op === 'edit') {
			const file = ws.files.get(path);
			if (!file) fail(404, 'file_not_found', `${path} is not in the workspace`);
			if (typeof op.old_text !== 'string' || op.old_text.length === 0) {
				fail(400, 'workspace_invalid', 'old_text is required');
			}
			if (typeof op.new_text !== 'string') fail(400, 'workspace_invalid', 'new_text is required');
			const currentText = file.data.toString('utf8');
			const first = currentText.indexOf(op.old_text);
			if (first < 0) fail(409, 'edit_conflict', `old_text was not found in ${path}`);
			if (op.replace_all !== true && currentText.indexOf(op.old_text, first + 1) >= 0) {
				fail(409, 'edit_conflict', `old_text matches more than once in ${path}`);
			}
			const nextText =
				op.replace_all === true
					? currentText.split(op.old_text).join(op.new_text)
					: currentText.slice(0, first) + op.new_text + currentText.slice(first + op.old_text.length);
			const data = Buffer.from(nextText, 'utf8');
			ws.files.set(path, { ...file, data });
			results.push({ op: 'edit', path, sha256: sha256Hex(data), bytes: data.length });
		} else if (op.op === 'patch') {
			const file = ws.files.get(path);
			if (!file) fail(404, 'file_not_found', `${path} is not in the workspace`);
			const nextText = applyUnifiedPatch(file.data.toString('utf8'), op.diff);
			const data = Buffer.from(nextText, 'utf8');
			ws.files.set(path, { ...file, data });
			results.push({ op: 'patch', path, sha256: sha256Hex(data), bytes: data.length });
		} else if (op.op === 'mkdir') {
			if (!path) fail(400, 'path_invalid', 'path is required');
			if (ws.files.has(path)) fail(409, 'path_invalid', `${path} is a file`);
			results.push({ op: 'mkdir', path });
		} else if (op.op === 'delete') {
			let removed = 0;
			for (const key of [...ws.files.keys()]) {
				if (key === path || key.startsWith(`${path}/`)) {
					ws.files.delete(key);
					removed += 1;
				}
			}
			if (removed === 0) fail(404, 'file_not_found', `${path} is not in the workspace`);
			results.push({ op: 'delete', path });
		} else if (op.op === 'move' || op.op === 'copy') {
			const from = typeof op.from === 'string' ? op.from : '';
			const to = typeof op.to === 'string' ? op.to : '';
			if (!from || !to) fail(400, 'path_invalid', 'from and to are required');
			if (from === to) fail(400, 'path_invalid', 'source and destination are the same');
			const entries = [...ws.files.entries()].filter(([key]) => key === from || key.startsWith(`${from}/`));
			if (entries.length === 0) fail(404, 'file_not_found', `${from} is not in the workspace`);
			const planned = [];
			for (const [key, file] of entries) {
				const dest = key === from ? to : `${to}${key.slice(from.length)}`;
				if (ws.files.has(dest) && !(op.op === 'move' && (dest === from || dest.startsWith(`${from}/`)))) {
					fail(409, 'path_invalid', `destination ${dest} already exists`);
				}
				planned.push({ key, dest, file });
			}
			if (op.op === 'move') for (const item of planned) ws.files.delete(item.key);
			for (const item of planned) {
				ws.files.set(item.dest, {
					data: Buffer.from(item.file.data),
					executable: item.file.executable === true,
					symlink: item.file.symlink === true,
				});
			}
			results.push({ op: op.op, path: op.op === 'move' ? to : to, from, to });
		} else {
			fail(400, 'workspace_invalid', `unknown edit op ${op.op}`);
		}
	}
	return results;
}

function diffSummaryOf(baseFiles, headFiles, paths) {
	const filter = Array.isArray(paths) && paths.length > 0 ? new Set(paths) : null;
	const all = [...new Set([...baseFiles.keys(), ...headFiles.keys()])].sort();
	const added = [];
	const modified = [];
	const removed = [];
	const chunks = [];
	let insertions = 0;
	let deletions = 0;
	for (const path of all) {
		if (filter && !filter.has(path)) continue;
		const before = baseFiles.get(path);
		const after = headFiles.get(path);
		if (!before && after) {
			added.push(path);
			const text = after.data.toString('utf8');
			const lines = text === '' ? [] : text.replace(/\n$/, '').split('\n');
			insertions += lines.length;
			chunks.push(
				`--- /dev/null\n+++ b/${path}\n@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join('\n')}`,
			);
		} else if (before && !after) {
			removed.push(path);
			const text = before.data.toString('utf8');
			const lines = text === '' ? [] : text.replace(/\n$/, '').split('\n');
			deletions += lines.length;
			chunks.push(
				`--- a/${path}\n+++ /dev/null\n@@ -1,${lines.length} +0,0 @@\n${lines.map((l) => `-${l}`).join('\n')}`,
			);
		} else if (before && after && !before.data.equals(after.data)) {
			modified.push(path);
			const oldLines = before.data.toString('utf8').replace(/\n$/, '').split('\n');
			const newLines = after.data.toString('utf8').replace(/\n$/, '').split('\n');
			deletions += oldLines.length;
			insertions += newLines.length;
			chunks.push(
				`--- a/${path}\n+++ b/${path}\n@@ -1,${oldLines.length} +1,${newLines.length} @@\n${oldLines
					.map((l) => `-${l}`)
					.join('\n')}\n${newLines.map((l) => `+${l}`).join('\n')}`,
			);
		}
	}
	return {
		files_changed: added.length + modified.length + removed.length,
		insertions,
		deletions,
		added,
		modified,
		removed,
		diff: chunks.length > 0 ? `${chunks.join('\n')}\n` : '',
		truncated: false,
	};
}

function treeEntriesOf(ws) {
	return [...ws.files.keys()].sort().map((path) => {
		const file = ws.files.get(path);
		const binary = isBinaryBuffer(file.data);
		return {
			path,
			bytes: file.data.length,
			sha256: sha256Hex(file.data),
			binary,
			executable: file.executable === true,
			symlink: file.symlink === true,
			mode: file.symlink === true ? '120000' : file.executable === true ? '100755' : '100644',
		};
	});
}

function repoGraphData(repoName, files) {
	const nodes = [];
	const edges = [];
	const moduleIds = new Set();
	for (const path of [...files.keys()].sort()) {
		const file = files.get(path);
		const language = languageForPath(path);
		const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '.';
		const moduleId = `${repoName}:module:${dir}`;
		if (!moduleIds.has(moduleId)) {
			moduleIds.add(moduleId);
			nodes.push({
				id: moduleId,
				kind: 'module',
				name: dir === '.' ? repoName : dir,
				path: dir === '.' ? '' : dir,
				attrs: { repo: repoName },
			});
		}
		const fileId = `${repoName}:file:${path}`;
		nodes.push({
			id: fileId,
			kind: 'file',
			name: path,
			path,
			language,
			start_line: 1,
			end_line: Math.max(1, lineCountOf(file.data)),
			attrs: { repo: repoName },
		});
		edges.push({ from: moduleId, to: fileId, kind: 'contains', path });
		if (!isBinaryBuffer(file.data)) {
			const symbols = symbolsForFile(path, file.data.toString('utf8'));
			for (const symbol of symbols) {
				const symbolId = `${repoName}:symbol:${path}#${symbol.name}`;
				nodes.push({
					id: symbolId,
					kind: 'symbol',
					name: symbol.name,
					path,
					language,
					start_line: symbol.start_line,
					end_line: symbol.end_line,
					signature: symbol.signature,
					attrs: { repo: repoName },
				});
				edges.push({ from: fileId, to: symbolId, kind: 'contains', path, line: symbol.start_line });
			}
		}
	}
	return { nodes, edges };
}

function degreeRanks(nodes, edges) {
	const incoming = new Map();
	const outgoing = new Map();
	for (const edge of edges) {
		outgoing.set(edge.from, (outgoing.get(edge.from) ?? 0) + 1);
		incoming.set(edge.to, (incoming.get(edge.to) ?? 0) + 1);
	}
	const byId = new Map(nodes.map((node) => [node.id, node]));
	const rank = (map) =>
		[...map.entries()]
			.map(([id, degree]) => {
				const node = byId.get(id);
				return {
					id,
					name: node?.name ?? id,
					kind: node?.kind ?? 'node',
					repo: node?.attrs?.repo ?? '',
					degree,
				};
			})
			.sort((a, b) => b.degree - a.degree || a.name.localeCompare(b.name))
			.slice(0, 5);
	return { topIn: rank(incoming), topOut: rank(outgoing) };
}

function computeProjectStats(project) {
	const repos = [];
	const errors = [];
	const allNodes = [];
	const allEdges = [];
	const allLanguages = {};
	let allFiles = 0;
	let allBytes = 0;
	for (const ref of project.repoRefs) {
		const ws = workspaces.get(ref.workspace_id);
		if (!ws) {
			errors.push({ repo: ref.name, error: 'workspace not found' });
			continue;
		}
		const { nodes, edges } = repoGraphData(ref.name, ws.files);
		const languages = languageStats(ws.files);
		const files = ws.files.size;
		const bytes = workspaceFilesBytes(ws.files);
		const ranks = degreeRanks(nodes, edges);
		repos.push({
			repo: ref.name,
			files,
			bytes,
			languages,
			nodes: nodes.length,
			edges: edges.length,
			nodes_by_kind: countBy(nodes, (node) => node.kind),
			edges_by_kind: countBy(edges, (edge) => edge.kind),
			density: densityOf(nodes.length, edges.length),
			top_in_degree: ranks.topIn,
			top_out_degree: ranks.topOut,
		});
		allNodes.push(...nodes);
		allEdges.push(...edges);
		mergeLanguages(allLanguages, languages);
		allFiles += files;
		allBytes += bytes;
	}
	const combinedRanks = degreeRanks(allNodes, allEdges);
	return {
		schema: 'coding.project_stats/1',
		repos,
		combined: {
			files: allFiles,
			bytes: allBytes,
			languages: allLanguages,
			nodes: allNodes.length,
			edges: allEdges.length,
			nodes_by_kind: countBy(allNodes, (node) => node.kind),
			edges_by_kind: countBy(allEdges, (edge) => edge.kind),
			density: densityOf(allNodes.length, allEdges.length),
			top_in_degree: combinedRanks.topIn,
			top_out_degree: combinedRanks.topOut,
		},
		errors,
		truncated: false,
	};
}

function projectGraphResponse(project) {
	const repos = [];
	const errors = [];
	const nodes = [];
	const edges = [];
	for (const ref of project.repoRefs) {
		const ws = workspaces.get(ref.workspace_id);
		if (!ws) {
			errors.push({ repo: ref.name, error: 'workspace not found' });
			continue;
		}
		const graph = repoGraphData(ref.name, ws.files);
		nodes.push(...graph.nodes);
		edges.push(...graph.edges);
		repos.push({
			repo: ref.name,
			files_parsed: ws.files.size,
			files_skipped: 0,
			truncated: false,
			digest: sha256Hex(Buffer.from(JSON.stringify(graph.nodes.map((n) => n.id)))),
		});
	}
	const digest = sha256Hex(Buffer.from(JSON.stringify({ nodes: nodes.map((n) => n.id), edges })));
	return {
		schema: 'coding.project_graph/1',
		graph: {
			schema: 'coding.graph/1',
			nodes,
			edges,
			files_parsed: nodes.filter((node) => node.kind === 'file').length,
			files_skipped: 0,
			truncated: false,
			unsupported: [],
			digest,
		},
		repos,
		errors,
		truncated: false,
	};
}

function projectArchitectureResponse(project) {
	const repos = [];
	const errors = [];
	for (const ref of project.repoRefs) {
		const ws = workspaces.get(ref.workspace_id);
		if (!ws) {
			errors.push({ repo: ref.name, error: 'workspace not found' });
			continue;
		}
		const dirs = new Map();
		for (const [path, file] of ws.files) {
			const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '.';
			if (!dirs.has(dir)) dirs.set(dir, { files: 0, symbols: 0, languages: new Set() });
			const info = dirs.get(dir);
			info.files += 1;
			info.languages.add(languageForPath(path));
			if (!isBinaryBuffer(file.data)) {
				info.symbols += symbolsForFile(path, file.data.toString('utf8')).length;
			}
		}
		const components = [...dirs.entries()]
			.sort(([a], [b]) => a.localeCompare(b))
			.map(([dir, info], index) => ({
				id: `${ref.name}:component:${index}`,
				name: dir === '.' ? ref.name : dir.split('/').pop(),
				path: dir === '.' ? '' : dir,
				kind: 'directory',
				languages: [...info.languages].sort(),
				files: info.files,
				symbols: info.symbols,
				dependencies: [],
			}));
		const digest = sha256Hex(Buffer.from(JSON.stringify(components)));
		repos.push({
			repo: ref.name,
			architecture: {
				schema: 'coding.architecture/1',
				components,
				interfaces: [],
				data: [],
				external_dependencies: [],
				integrations: [],
				entrypoints: [],
				dependency_edges: [],
				digest,
			},
		});
	}
	return { schema: 'coding.project_architecture/1', repos, errors };
}

function projectMeta(project) {
	return {
		id: project.id,
		name: project.name,
		created_at: project.created_at,
		updated_at: project.updated_at,
		repos: project.repoRefs.map((ref, index) => {
			const ws = workspaces.get(ref.workspace_id);
			return {
				workspace_id: ref.workspace_id,
				name: ref.name,
				position: index,
				revision: ws?.revision ?? 0,
				files: ws?.files.size ?? 0,
				bytes: ws ? workspaceFilesBytes(ws.files) : 0,
				base_kind: ws?.base_kind ?? 'empty',
				...(ws?.base_repo ? { base_repo: ws.base_repo } : {}),
				...(ws?.base_ref ? { base_ref: ws.base_ref } : {}),
			};
		}),
	};
}

function findProject(id) {
	const project = projects.get(id);
	if (!project) fail(404, 'project_not_found', `unknown project ${id}`);
	return project;
}

// ── Action catalog shape (matches src/lib/actions/catalog-fixture.ts) ─────────────────────

const FIELD_KINDS = new Set([
	'string',
	'text',
	'enum',
	'integer',
	'boolean',
	'list',
	'path',
	'ref',
	'repo',
	'source',
	'file',
	'symbol',
	'snippet',
	'edits',
	'named_sources',
	'test_cases',
]);

function catalogField(name, title, description, kind, extra = {}) {
	if (!FIELD_KINDS.has(kind)) throw new Error(`unknown field kind ${kind}`);
	const out = { name, title, description, kind, required: extra.required === true };
	if (Array.isArray(extra.enum_values) && extra.enum_values.length > 0) out.enum_values = extra.enum_values;
	if (extra.default !== undefined) out.default = extra.default;
	if (extra.limits && Object.keys(extra.limits).length > 0) out.limits = extra.limits;
	if (extra.item_kind) out.item_kind = extra.item_kind;
	return out;
}
const cStr = (name, title, description, extra = {}) =>
	catalogField(name, title, description, 'string', extra);
const cText = (name, title, description, extra = {}) => catalogField(name, title, description, 'text', extra);
const cChoice = (name, title, description, values, extra = {}) =>
	catalogField(name, title, description, 'enum', { ...extra, enum_values: values });
const cInt = (name, title, description, min, max, extra = {}) =>
	catalogField(name, title, description, 'integer', { ...extra, limits: { min, max } });
const cBool = (name, title, description, extra = {}) =>
	catalogField(name, title, description, 'boolean', extra);
const cList = (name, title, description, extra = {}) =>
	catalogField(name, title, description, 'list', { item_kind: 'string', ...extra });
const cPath = (name, title, description, extra = {}) => catalogField(name, title, description, 'path', extra);
const cFile = (name, title, description, extra = {}) => catalogField(name, title, description, 'file', extra);
const cRepo = (name, title, description, extra = {}) => catalogField(name, title, description, 'repo', extra);
const cRef = (name, title, description, extra = {}) => catalogField(name, title, description, 'ref', extra);
const cSource = (name, title, description, extra = {}) =>
	catalogField(name, title, description, 'source', extra);
const cEdits = (name, title, description, extra = {}) =>
	catalogField(name, title, description, 'edits', extra);

function catalogEntry(id, group, title, description, target, binding, path, fields, flags = {}) {
	return {
		id,
		group,
		title,
		description,
		target,
		binding,
		requires_repo: flags.requires_repo === true,
		requires_source: flags.requires_source === true,
		destructive: flags.destructive === true,
		endpoint: { method: 'POST', path },
		fields,
	};
}
const routeBinding = (path) => ({ surface: 'route', operation: { method: 'POST', path } });

const CATALOG_PROFILES = ['rust', 'python', 'js', 'go', 'c', 'java', 'csharp'];
const CATALOG_ANALYZE_FAMILIES = [
	'structure',
	'complexity',
	'duplication',
	'dependency',
	'quality',
	'hunts',
	'documentation',
	'design',
	'tests',
	'data_architecture',
];
const CATALOG_CONTRACT_MODES = ['check', 'dead_surface', 'flow', 'graphql'];
const catalogJobSource = () =>
	cSource(
		'source',
		'Source',
		'Where the code comes from: a workspace {kind:"workspace", id}, an uploaded archive {kind:"upload", id}, a git clone {kind:"git", url, ref} or inline files.',
		{ required: true },
	);
const catalogJobTimeout = () =>
	cInt('timeout_seconds', 'Timeout (seconds)', 'Job timeout in seconds, 1..=86400.', 1, 86_400, {
		default: 900,
	});
const catalogJobIdempotency = () =>
	cStr(
		'idempotency_key',
		'Idempotency key',
		'Replay with the same key returns the original job for this tenant.',
	);
const catalogJobProfile = () =>
	cChoice('profile', 'Profile', 'Toolchain family; omitted detects from the source tree.', CATALOG_PROFILES, {
		default: 'rust',
	});
const catalogContractFields = (mode) => [
	catalogJobSource(),
	cChoice(
		'mode',
		'Mode',
		'Which contract family to evaluate: check, dead_surface, flow or graphql.',
		CATALOG_CONTRACT_MODES,
		{
			default: mode,
		},
	),
	cList(
		'paths',
		'Paths',
		'Relative source paths the contract covers; empty means the whole tree (at most 100).',
		{
			item_kind: 'path',
			limits: { max_items: 100, max_length: 512 },
		},
	),
	catalogJobTimeout(),
	catalogJobIdempotency(),
];

const CONTRACT_MODE_DESCRIPTIONS = {
	check:
		'Compares Python and TS/JS/Svelte client calls against FastAPI routes, Pydantic models and OpenAPI specs: route path, method, request fields, response fields, query parameters and status codes. Dynamic paths and parse errors are reported honestly, never read as a clean pass. Output schema coding.contracts/1.',
	dead_surface:
		'Reconciles declared routes (manifests, OpenAPI specs or FastAPI markers) against Python, frontend and GraphQL-resolver consumers and the provenance-only supergraph. Reports consumed, allowlisted, dead and supergraph-only routes, enforces allowlist reasons and compares a non-mutating ratchet against the committed baseline.',
	flow: 'Checks declared producer/consumer model edges (contracts/flow.json) for missing fields, dropped required fields and incompatible type annotations. Output schema coding.contracts/1.',
	graphql:
		'Parses GraphQL operation documents (gql tagged templates and .graphql files) and validates them against the SDL schema or federated supergraph: unknown fields and arguments, missing required arguments, variable type positions and parse errors. Output schema coding.contracts/1.',
};
const CONTRACT_MODE_TITLES = {
	check: 'API contract check',
	dead_surface: 'Dead surface scan',
	flow: 'Data-flow contract check',
	graphql: 'GraphQL contract check',
};

const ACTIONS = [
	catalogEntry(
		'job.test',
		'execution',
		'Run tests',
		"Run the repository's test suite and return normalized results.",
		'job',
		{ surface: 'job', operation: 'test' },
		'/api/jobs',
		[
			catalogJobSource(),
			catalogJobProfile(),
			catalogJobTimeout(),
			catalogJobIdempotency(),
			cBool('skip_doc_tests', 'Skip doc tests', 'Rust check/test only: omit the doctest step.'),
			cStr('test_filter', 'Test filter', 'Restrict test/check to matching tests.', {
				limits: { max_length: 512 },
			}),
			cBool(
				'integration',
				'Integration tests',
				'test/check on java, go or csharp: run the integration-test plan.',
			),
			cList('build_args', 'Build args', 'Extra allowlisted build-tool arguments.'),
			cBool('coverage', 'Coverage', 'test only: compute a coverage report into result.coverage.'),
			cBool(
				'list_tests',
				'List tests',
				'test only: list test names into result.list_tests instead of running them.',
			),
			cBool('race', 'Race detector', 'Go test only: run go test with -race.'),
		],
	),
	catalogEntry(
		'job.analyze',
		'execution',
		'Analyze',
		'Run static-analysis families over a source tree: structure, complexity, duplication, dependency inventory, quality linters and security hunts.',
		'job',
		{ surface: 'job', operation: 'analyze' },
		'/api/jobs',
		[
			catalogJobSource(),
			catalogJobTimeout(),
			catalogJobIdempotency(),
			cList('families', 'Families', 'Families to run; empty means every applicable family.', {
				item_kind: 'enum',
				enum_values: CATALOG_ANALYZE_FAMILIES,
			}),
			cPath('path_prefix', 'Path prefix', 'Restrict analysis to files under this relative directory.'),
			cList('include', 'Include globs', 'Keep only paths matching these globs (at most 64).', {
				limits: { max_items: 64 },
			}),
			cList('exclude', 'Exclude globs', 'Skip paths matching these globs (at most 64).', {
				limits: { max_items: 64 },
			}),
			cList('languages', 'Languages', 'Restrict analysis to these language names.'),
		],
	),
	catalogEntry(
		'job.scan',
		'execution',
		'Security scan',
		'Scan a source tree for committed secrets, vulnerable dependencies and infrastructure-as-code misconfiguration; degraded checks are reported, never clean.',
		'job',
		{ surface: 'job', operation: 'scan' },
		'/api/jobs',
		[catalogJobSource(), catalogJobTimeout(), catalogJobIdempotency()],
	),
	...CATALOG_CONTRACT_MODES.map((mode) =>
		catalogEntry(
			`contract.${mode}`,
			'contracts',
			CONTRACT_MODE_TITLES[mode],
			CONTRACT_MODE_DESCRIPTIONS[mode],
			'job',
			{ surface: 'job', operation: 'contract' },
			'/api/jobs',
			catalogContractFields(mode),
			{ requires_source: true },
		),
	),
	catalogEntry(
		'contract.scan',
		'contracts',
		'Contract scan job',
		'Submit a contract job through POST /api/contracts/scan with the mode, source, paths, timeout and optional idempotency key; returns the queued job id and status. The job result carries the coding.contracts/1 report.',
		'job',
		routeBinding('/api/contracts/scan'),
		'/api/contracts/scan',
		[
			catalogJobSource(),
			cChoice(
				'mode',
				'Mode',
				'Which contract family to evaluate: check, dead_surface, flow or graphql.',
				CATALOG_CONTRACT_MODES,
				{
					required: true,
				},
			),
			cList(
				'paths',
				'Paths',
				'Relative source paths the contract covers; empty means the whole tree (at most 100).',
				{
					item_kind: 'path',
					limits: { max_items: 100, max_length: 512 },
				},
			),
			catalogJobTimeout(),
			catalogJobIdempotency(),
		],
		{ requires_source: true },
	),
	catalogEntry(
		'workspace.status',
		'workspace',
		'Workspace status',
		"Reads a workspace's metadata, revision and protected roots.",
		'workspace',
		{ surface: 'workspace', operation: 'status' },
		'/api/workspaces/status',
		[
			cStr('id', 'Workspace', 'Workspace id returned by workspace creation or list; tenant-scoped.', {
				required: true,
			}),
		],
	),
	catalogEntry(
		'workspace.read',
		'workspace',
		'Read workspace files',
		'Reads one file (optionally a line range) or up to 16 files from a workspace.',
		'workspace',
		{ surface: 'workspace', operation: 'read' },
		'/api/workspaces/read',
		[
			cStr('id', 'Workspace', 'Workspace id returned by workspace creation or list; tenant-scoped.', {
				required: true,
			}),
			cFile('path', 'Path', 'One file to read.', { limits: { max_length: 512 } }),
			cList(
				'paths',
				'Paths',
				'Several files to read in one response (at most 16); mutually exclusive with path.',
				{
					item_kind: 'file',
					limits: { max_items: 16 },
				},
			),
			cInt(
				'start_line',
				'Start line',
				'First line to return, 1-based (single-file form only).',
				1,
				9_223_372_036_854_775_807,
			),
			cInt(
				'end_line',
				'End line',
				'Last line to return, 1-based inclusive (single-file form only).',
				1,
				9_223_372_036_854_775_807,
			),
			cInt(
				'revision',
				'Revision',
				'Historical revision number to read instead of the current tree; omit for the current tree',
				0,
				9_223_372_036_854_775_807,
			),
		],
	),
	catalogEntry(
		'workspace.apply',
		'workspace',
		'Apply edit operations',
		'Applies a batch of edit operations atomically and advances the workspace revision.',
		'workspace',
		{ surface: 'workspace', operation: 'apply' },
		'/api/workspaces/apply',
		[
			cStr('id', 'Workspace', 'Workspace id returned by workspace creation or list; tenant-scoped.', {
				required: true,
			}),
			cInt(
				'expected_revision',
				'Expected revision',
				'Refuse a stale workspace with revision_conflict when the current revision differs.',
				0,
				9_223_372_036_854_775_807,
			),
			cEdits(
				'ops',
				'Edit operations',
				'Edit operations tagged by op: write, edit, patch, mkdir, delete, move or copy (at most 200).',
				{
					required: true,
					limits: { max_items: 200 },
				},
			),
		],
		{ destructive: true },
	),
	catalogEntry(
		'projects.list',
		'projects',
		'List projects',
		"List the tenant's projects newest first, each with its attached repositories.",
		'workspace',
		routeBinding('/api/projects/list'),
		'/api/projects/list',
		[cInt('limit', 'Limit', 'Maximum projects returned, 1..=200 (default 50).', 1, 200, { default: 50 })],
	),
	catalogEntry(
		'projects.get',
		'projects',
		'Get project',
		'Read one project and its attached repositories.',
		'workspace',
		routeBinding('/api/projects/get'),
		'/api/projects/get',
		[cStr('id', 'Project id', 'Tenant-owned project UUID.', { required: true, limits: { max_length: 64 } })],
	),
	catalogEntry(
		'projects.add_repo',
		'projects',
		'Add repository to project',
		'Attach an existing tenant workspace to a project as a named repository. Duplicate workspaces or names answer 409.',
		'workspace',
		routeBinding('/api/projects/add_repo'),
		'/api/projects/add_repo',
		[
			cStr('id', 'Project id', 'Tenant-owned project UUID.', { required: true, limits: { max_length: 64 } }),
			cStr(
				'workspace_id',
				'Workspace id',
				'Tenant-owned workspace UUID to attach to or detach from the project.',
				{
					required: true,
					limits: { max_length: 64 },
				},
			),
			cStr('name', 'Name', 'Project or repository name, 1..=200 bytes after trimming.', {
				limits: { max_length: 200 },
			}),
		],
		{ destructive: true },
	),
	catalogEntry(
		'github.pr_state',
		'github',
		'Pull request state',
		'Reads a pull request state through the worker-side GitHub job using the read allowlist.',
		'job',
		{ surface: 'gateway', operation: 'pulls_state' },
		'/api/github',
		[
			cRepo(
				'repo',
				'Repository',
				"Target repository owner/name on github.com; the operation's allowlist must include it.",
				{
					required: true,
					limits: { max_length: 140 },
				},
			),
			cInt('pull_number', 'Pull request number', 'Pull request number (1-based).', 1, 4_294_967_295, {
				required: true,
			}),
		],
		{ requires_repo: true },
	),
];

function buildActionRequest(actionId, fields) {
	const action = ACTIONS.find((entry) => entry.id === actionId);
	if (!action) fail(404, 'action_not_found', `unknown action ${actionId}`);
	const f = fields && typeof fields === 'object' && !Array.isArray(fields) ? fields : {};
	const modeFromId = actionId.startsWith('contract.') ? actionId.split('.')[1] : 'check';
	const timeout = typeof f.timeout_seconds === 'number' ? f.timeout_seconds : 900;
	if (action.endpoint.path === '/api/jobs') {
		const kind = action.binding?.operation ?? 'test';
		const input = {};
		if (f.source !== undefined) input.source = f.source;
		if (kind === 'analyze') {
			if (Array.isArray(f.families) && f.families.length > 0) input.analyze = { families: f.families };
			if (typeof f.path_prefix === 'string' && f.path_prefix) input.path_prefix = f.path_prefix;
			if (Array.isArray(f.include) && f.include.length > 0) input.include = f.include;
			if (Array.isArray(f.exclude) && f.exclude.length > 0) input.exclude = f.exclude;
			if (Array.isArray(f.languages) && f.languages.length > 0) input.languages = f.languages;
		} else if (kind === 'test') {
			if (typeof f.profile === 'string' && f.profile) input.profile = f.profile;
			for (const key of ['skip_doc_tests', 'integration', 'coverage', 'list_tests', 'race']) {
				if (f[key] === true) input[key] = true;
			}
			if (typeof f.test_filter === 'string' && f.test_filter) input.test_filter = f.test_filter;
			if (Array.isArray(f.build_args) && f.build_args.length > 0) input.build_args = f.build_args;
		} else if (kind === 'contract') {
			input.mode = typeof f.mode === 'string' && f.mode ? f.mode : modeFromId;
			if (Array.isArray(f.paths) && f.paths.length > 0) input.paths = f.paths;
		}
		const body = { kind, input, timeout_seconds: timeout };
		if (typeof f.idempotency_key === 'string' && f.idempotency_key) body.idempotency_key = f.idempotency_key;
		return { method: 'POST', path: '/api/jobs', body };
	}
	if (action.endpoint.path === '/api/contracts/scan') {
		const body = {
			source: f.source,
			mode: typeof f.mode === 'string' && f.mode ? f.mode : 'check',
			timeout_seconds: timeout,
		};
		if (Array.isArray(f.paths) && f.paths.length > 0) body.paths = f.paths;
		if (typeof f.idempotency_key === 'string' && f.idempotency_key) body.idempotency_key = f.idempotency_key;
		return { method: 'POST', path: '/api/contracts/scan', body };
	}
	if (action.endpoint.path === '/api/workspaces/apply') {
		const body = { id: f.id, ops: f.ops };
		if (typeof f.expected_revision === 'number') body.expected_revision = f.expected_revision;
		return { method: 'POST', path: '/api/workspaces/apply', body };
	}
	if (action.endpoint.path === '/api/projects/list') {
		return {
			method: 'POST',
			path: '/api/projects/list',
			body: typeof f.limit === 'number' ? { limit: f.limit } : {},
		};
	}
	return { method: action.endpoint.method || 'POST', path: action.endpoint.path, body: { ...f } };
}

const INSIGHT_RESPONSES = {
	'/api/analysis/api-surface': {
		schema: 'coding.api_surface/1',
		routes: [],
		routes_total: 0,
		truncated: false,
	},
	'/api/analysis/entrypoints': {
		schema: 'coding.entrypoints/1',
		entrypoints: [],
		total: 0,
		truncated: false,
	},
	'/api/validation/architecture-rules': {
		schema: 'coding.architecture_rules/1',
		rules: [],
		passed: 0,
		failed: 0,
		not_computed: 0,
		offending_total: 0,
		truncated: false,
		graph_truncated: false,
		config_error: null,
	},
	'/api/analysis/data-models': { schema: 'coding.data_models/1', tables: [], models: [], truncated: false },
	'/api/analysis/service-graph': { schema: 'coding.service_graph/1', nodes: [], edges: [], truncated: false },
	'/api/analysis/call-graph': { schema: 'coding.call_graph/1', nodes: [], edges: [], truncated: false },
	'/api/validation/consistency': {
		schema: 'coding.consistency/1',
		checks: [],
		passed: 0,
		failed: 0,
		not_computed: 0,
		truncated: false,
	},
	'/api/validation/references': {
		schema: 'coding.references/1',
		references: [],
		broken: [],
		total: 0,
		truncated: false,
	},
	'/api/validation/stats': {
		schema: 'coding.validation_stats/1',
		files: 0,
		nodes: 0,
		edges: 0,
		truncated: false,
	},
	'/api/security/report': {
		status: 'ok',
		coverage_complete: true,
		result: {
			status: 'ok',
			coverage_complete: true,
			scan_degraded: false,
			checks: [],
			findings: [],
			hotspots: [],
			recommendations: [],
			total_findings: 0,
			critical_count: 0,
			high_count: 0,
			medium_count: 0,
			low_count: 0,
		},
	},
	'/api/dependencies/report': {
		status: 'ok',
		degraded: false,
		inventory: { items: [], degraded: false, count: 0, sources: [] },
		outdated: { items: [], degraded: false },
		vulnerable: { items: [], degraded: false },
	},
	'/api/testing/discover': {
		schema: 'coding.test_discovery/1',
		primary_profile: 'pytest',
		primary_detected: true,
		profiles: [],
		test_types: [],
		test_files: [],
		test_files_total: 0,
		languages: [],
		truncated: false,
	},
	'/api/testing/metrics': { runs: 0, totals: {}, truncated: false },
	'/api/testing/history/list': { runs: [] },
	'/api/testing/flaky': { runs_considered: 0, considered_cases: 0, min_runs: 0, tests: [], truncated: false },
	'/api/quality/history': { runs: [] },
	'/api/annotations/list': { annotations: [] },
};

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

		// ── Action catalog and builder ────────────────────────────────────────────────────
		if (pathname === '/api/actions' && method === 'GET') {
			if (!(await requireAuth(req, res))) return;
			send(res, 200, { version: '1', actions: ACTIONS });
			return;
		}
		if (pathname === '/api/actions/build' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = await readJson(req);
			if (!body || typeof body.action_id !== 'string' || body.action_id.length === 0) {
				send(res, 400, errorBody('invalid_action_input', 'action_id is required'));
				return;
			}
			lastBuildRequest = body;
			buildRequests.push(body);
			if (buildRequests.length > 20) buildRequests.shift();
			const built = buildActionRequest(body.action_id, body.fields);
			send(res, 200, built);
			return;
		}

		// ── Projects ──────────────────────────────────────────────────────────────────────
		if (pathname === '/api/projects' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = await readJson(req);
			const name = typeof body?.name === 'string' ? body.name.trim() : '';
			if (name.length === 0 || name.length > 200) {
				send(res, 400, errorBody('project_invalid', 'project name must be 1..=200 characters'));
				return;
			}
			projectCounter += 1;
			const now = new Date().toISOString();
			const project = {
				id: `proj-${String(projectCounter).padStart(4, '0')}`,
				name,
				created_at: now,
				updated_at: now,
				repoRefs: [],
			};
			projects.set(project.id, project);
			projectOrder.push(project.id);
			send(res, 201, projectMeta(project));
			return;
		}
		if (pathname === '/api/projects/list' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const limit = Math.min(Math.max(Number(body.limit) || 50, 1), 200);
			const ordered = [...projectOrder].reverse().slice(0, limit);
			send(res, 200, { projects: ordered.map((id) => projectMeta(projects.get(id))) });
			return;
		}
		if (pathname === '/api/projects/get' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const project = findProject(body.id);
			send(res, 200, projectMeta(project));
			return;
		}
		if (pathname === '/api/projects/delete' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			findProject(body.id);
			projects.delete(body.id);
			projectOrder = projectOrder.filter((id) => id !== body.id);
			send(res, 200, { deleted: true });
			return;
		}
		if (pathname === '/api/projects/add_repo' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const project = findProject(body.id);
			const ws = findWorkspace(body.workspace_id);
			const name =
				typeof body.name === 'string' && body.name.trim().length > 0 ? body.name.trim() : ws.name || ws.id;
			if (project.repoRefs.some((ref) => ref.workspace_id === ws.id)) {
				fail(409, 'project_conflict', `workspace ${ws.id} is already attached to this project`);
			}
			if (project.repoRefs.some((ref) => ref.name === name)) {
				fail(409, 'project_conflict', `repository name "${name}" is already used in this project`);
			}
			project.repoRefs.push({ workspace_id: ws.id, name });
			project.updated_at = new Date().toISOString();
			send(res, 200, projectMeta(project));
			return;
		}
		if (pathname === '/api/projects/remove_repo' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const project = findProject(body.id);
			const before = project.repoRefs.length;
			project.repoRefs = project.repoRefs.filter((ref) => ref.workspace_id !== body.workspace_id);
			if (project.repoRefs.length === before) {
				fail(404, 'project_repo_not_found', `workspace ${body.workspace_id} is not attached`);
			}
			project.updated_at = new Date().toISOString();
			send(res, 200, projectMeta(project));
			return;
		}
		if (pathname === '/api/projects/stats' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const project = findProject(body.id);
			send(res, 200, computeProjectStats(project));
			return;
		}
		if (pathname === '/api/projects/graph' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const project = findProject(body.id);
			send(res, 200, projectGraphResponse(project));
			return;
		}
		if (pathname === '/api/projects/architecture' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const project = findProject(body.id);
			send(res, 200, projectArchitectureResponse(project));
			return;
		}

		// ── Workspaces ────────────────────────────────────────────────────────────────────
		if (pathname === '/api/workspaces' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = createWorkspace(body);
			send(res, 201, workspaceMeta(ws));
			return;
		}
		if (pathname === '/api/workspaces/status' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			send(res, 200, workspaceMeta(ws));
			return;
		}
		if (pathname === '/api/workspaces/tree' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			let entries = treeEntriesOf(ws);
			if (typeof body.prefix === 'string' && body.prefix.length > 0) {
				const prefix = body.prefix.replace(/\/+$/, '');
				entries = entries.filter((entry) => entry.path === prefix || entry.path.startsWith(`${prefix}/`));
			}
			if (typeof body.after === 'string' && body.after.length > 0) {
				entries = entries.filter((entry) => entry.path > body.after);
			}
			const limit = Math.min(Math.max(Number(body.limit) || 1000, 1), 20_000);
			const page = entries.slice(0, limit);
			const truncated = entries.length > page.length;
			send(
				res,
				200,
				truncated
					? { entries: page, truncated: true, next: page[page.length - 1]?.path }
					: { entries: page, truncated: false },
			);
			return;
		}
		if (pathname === '/api/workspaces/read' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			const snapshot = workspaceSnapshot(ws, body.revision);
			const paths = Array.isArray(body.paths) && body.paths.length > 0 ? body.paths : [body.path];
			const files = [];
			for (const rawPath of paths) {
				if (typeof rawPath !== 'string' || rawPath.length === 0) continue;
				const file = snapshot.get(rawPath);
				if (!file) fail(404, 'file_not_found', `${rawPath} is not in the workspace`);
				const binary = isBinaryBuffer(file.data);
				files.push({
					path: rawPath,
					sha256: sha256Hex(file.data),
					size: file.data.length,
					binary,
					executable: file.executable === true,
					symlink: file.symlink === true,
					...(binary
						? { encoding: 'base64', data: file.data.toString('base64') }
						: { text: file.data.toString('utf8'), line_count: lineCountOf(file.data) }),
					truncated: false,
				});
			}
			send(res, 200, { files });
			return;
		}
		if (pathname === '/api/workspaces/blob' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			const snapshot = workspaceSnapshot(ws, body.revision);
			const file = snapshot.get(body.path);
			if (!file) fail(404, 'file_not_found', `${body.path} is not in the workspace`);
			const offset = Number.isInteger(body.offset) && body.offset >= 0 ? body.offset : 0;
			const requested =
				Number.isInteger(body.length) && body.length > 0
					? Math.min(body.length, 8 * 1024 * 1024)
					: 512 * 1024;
			const end = Math.min(file.data.length, offset + requested);
			const slice = file.data.subarray(offset, end);
			const truncated = end < file.data.length;
			send(res, 200, {
				path: body.path,
				sha256: sha256Hex(file.data),
				size: file.data.length,
				offset,
				length: slice.length,
				encoding: 'base64',
				data: slice.toString('base64'),
				truncated,
				...(truncated ? { next_offset: end } : {}),
			});
			return;
		}
		if (pathname === '/api/workspaces/search' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			const pattern = typeof body.pattern === 'string' ? body.pattern : '';
			if (pattern.length === 0) fail(400, 'workspace_invalid', 'pattern is required');
			let re;
			try {
				re = body.regex
					? new RegExp(pattern, body.case_sensitive === false ? 'i' : '')
					: new RegExp(
							pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
							body.case_sensitive === false ? 'i' : '',
						);
			} catch {
				fail(400, 'workspace_invalid', 'invalid regular expression');
			}
			const maxResults = Number.isInteger(body.max_results)
				? Math.min(Math.max(body.max_results, 1), 500)
				: 100;
			const hits = [];
			let files_searched = 0;
			let bytes_searched = 0;
			let truncated = false;
			for (const path of [...ws.files.keys()].sort()) {
				if (typeof body.path_prefix === 'string' && body.path_prefix && !path.startsWith(body.path_prefix)) {
					continue;
				}
				const file = ws.files.get(path);
				if (isBinaryBuffer(file.data)) continue;
				files_searched += 1;
				bytes_searched += file.data.length;
				const lines = file.data.toString('utf8').split('\n');
				for (let i = 0; i < lines.length; i += 1) {
					const line = lines[i] ?? '';
					if (re.test(line)) {
						hits.push({ path, line: i + 1, column: Math.max(1, line.search(re) + 1), text: line });
						if (hits.length >= maxResults) {
							truncated = true;
							break;
						}
					}
				}
				if (truncated) break;
			}
			send(res, 200, { hits, files_searched, bytes_searched, truncated });
			return;
		}
		if (pathname === '/api/workspaces/apply' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			workspaceApplyRequests.push({
				id: body.id,
				expected_revision: body.expected_revision,
				ops: clone(body.ops ?? []),
			});
			if (workspaceApplyRequests.length > 20) workspaceApplyRequests.shift();
			if (
				body.expected_revision !== undefined &&
				body.expected_revision !== null &&
				body.expected_revision !== ws.revision
			) {
				fail(409, 'revision_conflict', `workspace is at revision ${ws.revision}`, {
					current_revision: ws.revision,
				});
			}
			const results = applyOpsToWorkspace(ws, body.ops);
			const now = new Date().toISOString();
			ws.revision += 1;
			ws.updated_at = now;
			ws.history.push({
				revision: ws.revision,
				label: null,
				cause: 'apply',
				created_at: now,
				snapshot: cloneFiles(ws.files),
			});
			send(res, 200, { id: ws.id, revision: ws.revision, results });
			return;
		}
		if (pathname === '/api/workspaces/diff' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			const base = ws.history[0]?.snapshot ?? new Map();
			send(res, 200, diffSummaryOf(base, ws.files, body.paths));
			return;
		}
		if (pathname === '/api/workspaces/revisions' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			const after = typeof body.after === 'number' && Number.isFinite(body.after) ? body.after : null;
			const limit = Math.min(Math.max(Number(body.limit) || 50, 1), 200);
			const filtered = ws.history.filter((entry) => after === null || entry.revision > after);
			const page = filtered.slice(0, limit);
			const revisions = page.map((entry) => ({
				revision: entry.revision,
				...(entry.label ? { label: entry.label } : {}),
				cause: entry.cause,
				files: entry.snapshot.size,
				bytes: workspaceFilesBytes(entry.snapshot),
				created_at: entry.created_at,
			}));
			if (filtered.length > page.length) {
				send(res, 200, { revisions, next: page[page.length - 1]?.revision ?? 0 });
			} else {
				send(res, 200, { revisions });
			}
			return;
		}
		if (pathname === '/api/workspaces/checkpoint' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			const label = typeof body.label === 'string' ? body.label.trim() : '';
			if (label.length === 0 || label.length > 200) {
				fail(400, 'workspace_invalid', 'label must be 1..=200 characters');
			}
			const revision = Number.isInteger(body.revision) ? body.revision : ws.revision;
			const entry = ws.history.find((item) => item.revision === revision);
			if (!entry) fail(404, 'revision_not_found', `revision r${revision} is not recorded`);
			entry.label = label;
			send(res, 200, {
				id: ws.id,
				revision: entry.revision,
				label,
				cause: entry.cause,
				created_at: entry.created_at,
			});
			return;
		}
		if (pathname === '/api/workspaces/restore' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			if (
				body.expected_revision !== undefined &&
				body.expected_revision !== null &&
				body.expected_revision !== ws.revision
			) {
				fail(409, 'revision_conflict', `workspace is at revision ${ws.revision}`, {
					current_revision: ws.revision,
				});
			}
			const targetRevision = body.revision === undefined || body.revision === null ? 0 : body.revision;
			const target = workspaceSnapshot(ws, targetRevision);
			let restored = 0;
			let deleted = 0;
			const paths = Array.isArray(body.paths) && body.paths.length > 0 ? body.paths : null;
			if (paths) {
				for (const path of paths) {
					const targetFile = target.get(path);
					if (targetFile) {
						const current = ws.files.get(path);
						if (!current || !current.data.equals(targetFile.data)) {
							ws.files.set(path, {
								data: Buffer.from(targetFile.data),
								executable: targetFile.executable === true,
								symlink: targetFile.symlink === true,
							});
							restored += 1;
						}
					} else if (ws.files.has(path)) {
						ws.files.delete(path);
						deleted += 1;
					}
				}
			} else {
				for (const [path, targetFile] of target) {
					const current = ws.files.get(path);
					if (!current || !current.data.equals(targetFile.data)) restored += 1;
				}
				for (const path of ws.files.keys()) {
					if (!target.has(path)) deleted += 1;
				}
				ws.files = cloneFiles(target);
			}
			const changed = restored > 0 || deleted > 0;
			if (changed) {
				const now = new Date().toISOString();
				ws.revision += 1;
				ws.updated_at = now;
				ws.history.push({
					revision: ws.revision,
					label: null,
					cause: 'restore',
					created_at: now,
					snapshot: cloneFiles(ws.files),
				});
			}
			send(res, 200, { id: ws.id, revision: ws.revision, restored, deleted, changed });
			return;
		}
		if (pathname === '/api/workspaces/symbols' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.id);
			const paths =
				Array.isArray(body.paths) && body.paths.length > 0
					? body.paths
					: typeof body.path === 'string' && body.path
						? [body.path]
						: [...ws.files.keys()].sort();
			const symbols = [];
			for (const path of paths) {
				const file = ws.files.get(path);
				if (!file) fail(404, 'file_not_found', `${path} is not in the workspace`);
				if (isBinaryBuffer(file.data)) continue;
				symbols.push(...symbolsForFile(path, file.data.toString('utf8')));
			}
			send(res, 200, {
				symbols,
				imports: [],
				files_parsed: paths.length,
				files_skipped: 0,
				truncated: false,
			});
			return;
		}
		if (pathname === '/api/git/diff' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const ws = findWorkspace(body.workspace_id);
			const from = workspaceSnapshot(ws, body.from_revision ?? 0);
			const to = workspaceSnapshot(ws, body.to_revision ?? ws.revision);
			send(res, 200, {
				workspace_id: ws.id,
				branch: typeof body.branch === 'string' && body.branch ? body.branch : 'main',
				mode: typeof body.mode === 'string' ? body.mode : 'revisions',
				from_revision: body.from_revision ?? 0,
				to_revision: body.to_revision ?? ws.revision,
				summary: diffSummaryOf(from, to, body.paths),
			});
			return;
		}

		// ── Contract scan alias, GitHub gateway and job artifacts ───────────────────────
		if (pathname === '/api/contracts/scan' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			if (!body.source || typeof body.source !== 'object') {
				send(res, 400, errorBody('invalid_job_input', 'source is required'));
				return;
			}
			const job = createJob('contract', {
				source: body.source,
				mode: typeof body.mode === 'string' && body.mode ? body.mode : 'check',
				...(Array.isArray(body.paths) ? { paths: body.paths } : {}),
			});
			send(res, 202, job);
			return;
		}
		if (pathname === '/api/github' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			send(res, 200, {
				repo: body.repo ?? null,
				number: body.pull_number ?? null,
				state: 'open',
				checks: [],
			});
			return;
		}
		if (pathname === '/api/jobs/artifacts' && method === 'POST') {
			if (!(await requireAuth(req, res))) return;
			const body = (await readJson(req)) ?? {};
			const job = jobs.get(body.id);
			if (!job) fail(404, 'artifact_not_found', `unknown job ${body.id}`);
			if (body.kind !== 'duplication_report') {
				fail(404, 'artifact_not_found', `no stored artifact kind ${body.kind}`);
			}
			const bytes = DUPLICATION_ARTIFACT_BYTES;
			res.writeHead(200, {
				'content-type': 'application/json; charset=utf-8',
				'content-length': bytes.length,
			});
			res.end(bytes);
			return;
		}

		// ── Insights read endpoints (static empty reports so the page renders) ──────────
		if (method === 'POST' && Object.prototype.hasOwnProperty.call(INSIGHT_RESPONSES, pathname)) {
			if (!(await requireAuth(req, res))) return;
			await readJson(req);
			send(res, 200, INSIGHT_RESPONSES[pathname]);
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
			if (body.project_id) {
				list = list.filter((j) => (j.context?.project_id ?? j.project_id) === body.project_id);
			}
			if (body.action_id) {
				list = list.filter((j) => (j.context?.action_id ?? j.action_id) === body.action_id);
			}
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
			if (source?.kind === 'workspace' && !workspaces.has(source.id)) {
				send(res, 404, errorBody('source_not_found', `unknown workspace ${source.id}`));
				return;
			}
			lastJobPayload = body;
			jobPayloads.push(body);
			if (jobPayloads.length > 20) jobPayloads.shift();
			const job = createJob(body.kind, body.input, body.context ?? null);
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
			const entries = parseTarEntries(buf);
			const files = entries.length > 0 ? entries.length : 1;
			const source = { id, sha256, bytes: buf.length, files, entries };
			sources.set(id, source);
			const publicSource = { id, sha256, bytes: buf.length, files };
			sourceUploads.push(publicSource);
			send(res, 201, publicSource);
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
				const now = new Date().toISOString();
				let seq = (list[list.length - 1]?.seq ?? 0) + 1;
				list.push({ seq, kind: 'heartbeat', at: now, payload: { polled: true } });
				job.status = 'succeeded';
				job.timings = { ...job.timings, finished_at: now, duration_ms: 42 };
				job.result = resultForJob(job);
				seq = (list[list.length - 1]?.seq ?? 0) + 1;
				list.push({ seq, kind: 'finished', at: now, payload: { status: 'succeeded' } });
				events.set(id, list);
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
		if (err && typeof err.status === 'number' && typeof err.code === 'string') {
			if (!res.headersSent) send(res, err.status, errorBody(err.code, err.message, false, err.details));
			return;
		}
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
