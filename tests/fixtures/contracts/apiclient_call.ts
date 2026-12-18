// Attribution: translated from nonagenticai/contract_scanner_service
// tests/unit/fixtures/sveltekit/apiclient_call.ts. apiClient auto-serializes a plain object body
// (no JSON.stringify) and takes the path as the first arg.

import { apiClient } from '$lib/api/client';

export interface CreateProjectResponse {
  id: string;
}

export async function createProject(name: string) {
  return apiClient<CreateProjectResponse>('/api/projects', {
    method: 'POST',
    body: { name, status: 'active' },
  });
}

export async function listProjects() {
  return apiClient<CreateProjectResponse[]>('/api/projects', { method: 'GET' });
}
