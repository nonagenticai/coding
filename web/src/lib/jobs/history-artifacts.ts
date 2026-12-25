// Artifact discovery and download links for the job detail page.
//
// Backend contract (src/routes/artifacts.rs): there is NO list route. The routes are
//   POST /api/jobs/artifacts/upload  (runner capability token, x-artifact-token)
//   POST /api/jobs/artifacts         (tenant session, body {id, kind, source?})
// and the fetch route returns one stored artifact's exact JSON bytes for a known kind+source.
// The descriptors (which artifact exists) therefore come from the job result itself: an analyze
// result's duplication family carries `duplication.artifact` (kind `duplication_report`,
// format/encoding/sha256/compressed_bytes/uncompressed_bytes/clusters/locations/complete).
// Downloads go through the same-origin server route /jobs/<id>/artifact?kind=…&source=… which
// calls POST /api/jobs/artifacts server-side and streams the bytes unchanged.

export interface JobArtifactDescriptor {
	/** Stable identity for keying: `kind + source`. */
	key: string;
	kind: string;
	source: string | null;
	/** Display name: `kind` or `kind · source`. */
	name: string;
	format: string | null;
	encoding: string | null;
	sha256: string | null;
	compressedBytes: number | null;
	uncompressedBytes: number | null;
	complete: boolean | null;
	/** Extra human detail from the manifest (e.g. cluster and location counts). */
	detail: string | null;
}

type Rec = Record<string, unknown>;

function asRecord(value: unknown): Rec | null {
	return value && typeof value === 'object' && !Array.isArray(value) ? (value as Rec) : null;
}

function nonEmptyString(value: unknown): string | null {
	if (typeof value !== 'string') return null;
	const trimmed = value.trim();
	return trimmed.length > 0 ? trimmed : null;
}

function nonNegativeInt(value: unknown): number | null {
	return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

function buildDescriptor(
	kind: string,
	source: string | null,
	artifact: Rec,
	duplication: Rec | null,
): JobArtifactDescriptor {
	const format = nonEmptyString(artifact.format);
	const encoding = nonEmptyString(artifact.encoding);
	const sha256 = nonEmptyString(artifact.sha256);
	const compressedBytes =
		nonNegativeInt(artifact.compressed_bytes) ?? nonNegativeInt(artifact.compressedBytes);
	const uncompressedBytes =
		nonNegativeInt(artifact.uncompressed_bytes) ?? nonNegativeInt(artifact.uncompressedBytes);
	const complete = typeof artifact.complete === 'boolean' ? artifact.complete : null;
	const clusters = nonNegativeInt(artifact.clusters);
	const locations = nonNegativeInt(artifact.locations);
	const findings = nonNegativeInt(artifact.findings);
	const detailParts: string[] = [];
	if (clusters !== null) detailParts.push(`${clusters} cluster${clusters === 1 ? '' : 's'}`);
	if (locations !== null) detailParts.push(`${locations} location${locations === 1 ? '' : 's'}`);
	if (findings !== null) detailParts.push(`${findings} finding${findings === 1 ? '' : 's'}`);
	const fallbackClusters = nonNegativeInt(duplication?.clusters);
	if (detailParts.length === 0 && fallbackClusters !== null) {
		detailParts.push(`${fallbackClusters} cluster${fallbackClusters === 1 ? '' : 's'}`);
	}
	return {
		key: `${kind}\u0000${source ?? ''}`,
		kind,
		source,
		name: source ? `${kind} · ${source}` : kind,
		format,
		encoding,
		sha256,
		compressedBytes,
		uncompressedBytes,
		complete,
		detail: detailParts.length > 0 ? detailParts.join(' · ') : null,
	};
}

/**
 * Extract stored report artifact descriptors from a job result. Walks `analysis[].families[]`
 * for a duplication family whose report carries an `artifact` manifest and
 * `clean_code.aspects[].artifacts[]` for complete finding-list pointers; deduplicates by
 * kind + source. Returns [] for results with no artifact manifest.
 */
export function jobArtifacts(result: unknown): JobArtifactDescriptor[] {
	const root = asRecord(result);
	if (!root) return [];
	const out: JobArtifactDescriptor[] = [];
	const seen = new Set<string>();
	const cleanCode = asRecord(root.clean_code);
	if (cleanCode && Array.isArray(cleanCode.aspects)) {
		for (const rawAspect of cleanCode.aspects) {
			const aspect = asRecord(rawAspect);
			const artifacts = aspect && Array.isArray(aspect.artifacts) ? aspect.artifacts : [];
			for (const rawArtifact of artifacts) {
				const artifact = asRecord(rawArtifact);
				const kind = artifact ? nonEmptyString(artifact.kind) : null;
				if (!artifact || !kind) continue;
				const descriptor = buildDescriptor(kind, nonEmptyString(artifact.source), artifact, null);
				if (seen.has(descriptor.key)) continue;
				seen.add(descriptor.key);
				out.push(descriptor);
			}
		}
	}
	if (!Array.isArray(root.analysis)) return out;
	for (const rawAnalysis of root.analysis) {
		const analysis = asRecord(rawAnalysis);
		if (!analysis) continue;
		const source = nonEmptyString(analysis.source);
		const families = Array.isArray(analysis.families) ? analysis.families : [];
		for (const rawFamily of families) {
			const family = asRecord(rawFamily);
			if (!family) continue;
			const duplication = asRecord(family.duplication);
			const artifact = asRecord(duplication?.artifact);
			if (!artifact) continue;
			const kind =
				nonEmptyString(artifact.kind) ??
				(nonEmptyString(family.family) === 'duplication' ? 'duplication_report' : null);
			if (!kind) continue;
			const descriptor = buildDescriptor(kind, source, artifact, duplication);
			if (seen.has(descriptor.key)) continue;
			seen.add(descriptor.key);
			out.push(descriptor);
		}
	}
	return out;
}

/** Same-origin download href served by web/src/routes/jobs/[id]/artifact/+server.ts. */
export function artifactDownloadHref(
	jobId: string,
	artifact: Pick<JobArtifactDescriptor, 'kind' | 'source'>,
): string {
	const params = new URLSearchParams();
	params.set('kind', artifact.kind);
	if (artifact.source) params.set('source', artifact.source);
	return `/jobs/${encodeURIComponent(jobId)}/artifact?${params.toString()}`;
}

function safeSegment(value: string, fallback: string): string {
	const cleaned = value
		.trim()
		.replace(/[^A-Za-z0-9._-]+/g, '_')
		.replace(/^_+|_+$/g, '');
	return (cleaned || fallback).slice(0, 80);
}

/** Download filename for an artifact: `<job>-<kind>[-<source>].json`, shell-safe. */
export function artifactFileName(
	jobId: string,
	artifact: Pick<JobArtifactDescriptor, 'kind' | 'source'>,
): string {
	const job = safeSegment(jobId, 'job');
	const kind = safeSegment(artifact.kind, 'artifact');
	const source = artifact.source ? `-${safeSegment(artifact.source, 'source')}` : '';
	return `${job}-${kind}${source}.json`;
}
