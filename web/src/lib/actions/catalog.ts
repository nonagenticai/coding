// Machine-readable action catalogue (GET /api/actions): lenient parsing of the contract,
// ordered grouping by group, and search/target filtering for the project Actions page.

export const FIELD_KINDS = [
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
] as const;

export type FieldKind = (typeof FIELD_KINDS)[number];

const FIELD_KIND_SET: ReadonlySet<string> = new Set(FIELD_KINDS);

/** Whether a catalog field kind is one the form model and widgets implement. */
export function isKnownFieldKind(kind: string): kind is FieldKind {
	return FIELD_KIND_SET.has(kind);
}

/**
 * Item kinds the list widget and form model can render and validate. `enum` and `integer`
 * render specialized inputs; the rest are string-valued items.
 */
export const LIST_ITEM_KINDS = [
	'string',
	'text',
	'path',
	'ref',
	'repo',
	'file',
	'symbol',
	'snippet',
	'enum',
	'integer',
] as const;

const LIST_ITEM_KIND_SET: ReadonlySet<string> = new Set(LIST_ITEM_KINDS);

/** Whether a `list` field's `item_kind` is supported by the list widget. */
export function isSupportedListItemKind(kind: string): boolean {
	return LIST_ITEM_KIND_SET.has(kind);
}

export interface FieldLimits {
	min?: number;
	max?: number;
	max_length?: number;
	min_items?: number;
	max_items?: number;
	pattern?: string;
}

export interface FieldDescriptor {
	name: string;
	title: string;
	description: string;
	kind: FieldKind | string;
	enum_values?: string[];
	required: boolean;
	default?: unknown;
	limits?: FieldLimits;
	item_kind?: FieldKind | string;
}

export interface ActionEndpoint {
	method: string;
	path: string;
}

export interface ActionBinding {
	surface?: string;
	operation?: unknown;
}

export interface ActionEntry {
	id: string;
	group: string;
	title: string;
	description: string;
	target: string;
	binding?: ActionBinding | Record<string, unknown>;
	requires_repo: boolean;
	requires_source: boolean;
	destructive: boolean;
	endpoint: ActionEndpoint;
	fields: FieldDescriptor[];
}

export interface ActionCatalog {
	version: string;
	actions: ActionEntry[];
}

export interface ActionGroupDef {
	key: string;
	label: string;
}

/** Catalog groups in the order the service documents them. */
export const ACTION_GROUPS: readonly ActionGroupDef[] = [
	{ key: 'execution', label: 'Execution' },
	{ key: 'analysis', label: 'Analysis' },
	{ key: 'security', label: 'Security' },
	{ key: 'github', label: 'Github' },
	{ key: 'workspace', label: 'Workspace' },
	{ key: 'contracts', label: 'Contracts' },
	{ key: 'testing', label: 'Testing' },
	{ key: 'quality', label: 'Quality' },
	{ key: 'sessions', label: 'Sessions' },
	{ key: 'packages', label: 'Packages' },
	{ key: 'annotations', label: 'Annotations' },
	{ key: 'projects', label: 'Projects' },
	{ key: 'dev_env', label: 'Dev environment' },
];

const GROUP_BY_KEY = new Map(ACTION_GROUPS.map((entry) => [entry.key, entry.label]));

function isRecord(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === 'object' && !Array.isArray(value);
}

function asString(value: unknown, fallback = ''): string {
	return typeof value === 'string' ? value : fallback;
}

function stringList(value: unknown): string[] | undefined {
	if (!Array.isArray(value)) return undefined;
	return value.filter((item): item is string => typeof item === 'string');
}

function normalizeLimits(raw: unknown): FieldLimits | undefined {
	if (!isRecord(raw)) return undefined;
	const limits: FieldLimits = {};
	if (typeof raw.min === 'number' && Number.isFinite(raw.min)) limits.min = raw.min;
	if (typeof raw.max === 'number' && Number.isFinite(raw.max)) limits.max = raw.max;
	if (typeof raw.max_length === 'number' && Number.isFinite(raw.max_length)) {
		limits.max_length = raw.max_length;
	}
	if (typeof raw.min_items === 'number' && Number.isFinite(raw.min_items)) {
		limits.min_items = raw.min_items;
	}
	if (typeof raw.max_items === 'number' && Number.isFinite(raw.max_items)) {
		limits.max_items = raw.max_items;
	}
	if (typeof raw.pattern === 'string' && raw.pattern.length > 0) limits.pattern = raw.pattern;
	return Object.keys(limits).length > 0 ? limits : undefined;
}

function normalizeField(raw: unknown): FieldDescriptor | null {
	if (!isRecord(raw)) return null;
	const name = asString(raw.name).trim();
	const kind = asString(raw.kind).trim();
	if (!name || !kind) return null;
	const descriptor: FieldDescriptor = {
		name,
		title: asString(raw.title, name),
		description: asString(raw.description),
		kind,
		required: raw.required === true,
	};
	const enumValues = stringList(raw.enum_values);
	if (enumValues && enumValues.length > 0) descriptor.enum_values = enumValues;
	if (raw.default !== undefined && raw.default !== null) descriptor.default = raw.default;
	const limits = normalizeLimits(raw.limits);
	if (limits) descriptor.limits = limits;
	if (typeof raw.item_kind === 'string' && raw.item_kind.length > 0) descriptor.item_kind = raw.item_kind;
	return descriptor;
}

function normalizeEntry(raw: unknown): ActionEntry | null {
	if (!isRecord(raw)) return null;
	const id = asString(raw.id).trim();
	if (!id) return null;
	const endpointRaw = isRecord(raw.endpoint) ? raw.endpoint : {};
	const fields = Array.isArray(raw.fields)
		? raw.fields.map(normalizeField).filter((field): field is FieldDescriptor => field !== null)
		: [];
	const binding = isRecord(raw.binding) ? (raw.binding as ActionBinding) : undefined;
	return {
		id,
		group: asString(raw.group, 'other').trim() || 'other',
		title: asString(raw.title, id),
		description: asString(raw.description),
		target: asString(raw.target, 'job').trim() || 'job',
		...(binding ? { binding } : {}),
		requires_repo: raw.requires_repo === true,
		requires_source: raw.requires_source === true,
		destructive: raw.destructive === true,
		endpoint: {
			method: asString(endpointRaw.method, 'POST').trim().toUpperCase() || 'POST',
			path: asString(endpointRaw.path),
		},
		fields,
	};
}

/** Parse the GET /api/actions document, returning null when the response is not a catalogue. */
export function parseActionCatalog(raw: unknown): ActionCatalog | null {
	if (!isRecord(raw) || !Array.isArray(raw.actions)) return null;
	const actions = raw.actions.map(normalizeEntry).filter((entry): entry is ActionEntry => entry !== null);
	const version = asString(raw.version, '1').trim() || '1';
	return { version, actions };
}

/** Human label for a catalog group wire value (`execution`, `github`, … or a display name). */
export function groupLabel(group: string): string {
	const key = group.trim().toLowerCase();
	const known = GROUP_BY_KEY.get(key);
	if (known) return known;
	if (!group.trim()) return 'Other';
	return group
		.trim()
		.replace(/[_-]+/g, ' ')
		.replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export interface ActionGroupSection {
	key: string;
	label: string;
	actions: ActionEntry[];
}

/** Group actions by their catalog group in the documented order, then any unknown groups. */
export function groupActions(actions: readonly ActionEntry[]): ActionGroupSection[] {
	const byKey = new Map<string, ActionEntry[]>();
	for (const action of actions) {
		const key = action.group.trim().toLowerCase() || 'other';
		const bucket = byKey.get(key);
		if (bucket) bucket.push(action);
		else byKey.set(key, [action]);
	}
	const sections: ActionGroupSection[] = [];
	const emitted = new Set<string>();
	for (const group of ACTION_GROUPS) {
		const bucket = byKey.get(group.key);
		if (!bucket || bucket.length === 0) continue;
		sections.push({ key: group.key, label: group.label, actions: bucket });
		emitted.add(group.key);
	}
	for (const [key, bucket] of byKey) {
		if (emitted.has(key)) continue;
		sections.push({ key, label: groupLabel(key), actions: bucket });
	}
	return sections;
}

function actionHaystack(action: ActionEntry): string {
	const fieldText = action.fields
		.map((field) => `${field.name} ${field.title} ${field.description}`)
		.join(' ');
	return [action.id, action.title, action.description, action.group, groupLabel(action.group), fieldText]
		.join(' ')
		.toLowerCase();
}

/**
 * Filter actions by a free-text query (all whitespace-separated terms must match) and an
 * optional exact target (`job`, `github`, `workspace`, `session`).
 */
export function filterActions(actions: readonly ActionEntry[], query: string, target = ''): ActionEntry[] {
	const terms = query
		.trim()
		.toLowerCase()
		.split(/\s+/)
		.filter((term) => term.length > 0);
	const wantedTarget = target.trim().toLowerCase();
	return actions.filter((action) => {
		if (wantedTarget && action.target.toLowerCase() !== wantedTarget) return false;
		if (terms.length === 0) return true;
		const haystack = actionHaystack(action);
		return terms.every((term) => haystack.includes(term));
	});
}

const TARGET_LABELS: Record<string, string> = {
	job: 'Job',
	github: 'GitHub',
	workspace: 'Workspace',
	session: 'Session',
};

export function targetLabel(target: string): string {
	const key = target.trim().toLowerCase();
	return TARGET_LABELS[key] ?? (target ? groupLabel(target) : 'Unknown');
}

export type ChipVariant = 'cust' | 'work' | 'tool' | 'dead' | 'ok' | 'warn' | 'err' | 'muted' | 'accent';

export function targetChipVariant(target: string): ChipVariant {
	switch (target.trim().toLowerCase()) {
		case 'job':
			return 'accent';
		case 'github':
			return 'tool';
		case 'workspace':
			return 'cust';
		case 'session':
			return 'work';
		default:
			return 'muted';
	}
}

/** Short limits line shown beside a field, e.g. `Required · 1..86400` or `max 350 bytes`. */
export function fieldLimitsText(field: FieldDescriptor): string {
	const parts: string[] = [];
	if (field.required) parts.push('Required');
	const limits = field.limits;
	if (limits) {
		if (limits.min !== undefined && limits.max !== undefined) {
			parts.push(`${limits.min}..${limits.max}`);
		} else if (limits.min !== undefined) {
			parts.push(`at least ${limits.min}`);
		} else if (limits.max !== undefined) {
			parts.push(`at most ${limits.max}`);
		}
		if (limits.max_length !== undefined) parts.push(`max ${limits.max_length} bytes`);
		if (limits.min_items !== undefined && limits.max_items !== undefined) {
			parts.push(`${limits.min_items}..${limits.max_items} items`);
		} else if (limits.min_items !== undefined) {
			parts.push(`at least ${limits.min_items} items`);
		} else if (limits.max_items !== undefined) {
			parts.push(`at most ${limits.max_items} items`);
		}
		if (limits.pattern !== undefined) parts.push(`format ${limits.pattern}`);
	}
	return parts.join(' · ');
}
