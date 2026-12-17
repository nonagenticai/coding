import type { RequestEvent } from './$types';
import { proxy } from '$lib/server/proxy';

export const GET = (event: RequestEvent) => proxy(event);
export const POST = (event: RequestEvent) => proxy(event);
export const PUT = (event: RequestEvent) => proxy(event);
export const PATCH = (event: RequestEvent) => proxy(event);
export const DELETE = (event: RequestEvent) => proxy(event);
