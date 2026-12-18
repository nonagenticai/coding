// Attribution: translated from nonagenticai/contract_scanner_service
// tests/unit/fixtures/sveltekit/direct_fetch.ts (fixture for the SvelteKit TS client parser).
// Mirrors renderAndDownload.ts:103 (the 2026-04-18 bug). Tests depend on the exact literals.

export interface RenderRequest {
  format: 'pdf' | 'excel' | 'csv' | 'cad';
  scope: 'full_project' | 'selected_floor' | 'selected_room';
  options?: Record<string, unknown>;
}

export async function renderAndDownload(
  projectId: string,
  request: RenderRequest,
): Promise<void> {
  const response = await fetch(
    `/api/export/projects/${encodeURIComponent(projectId)}/render`,
    {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/octet-stream',
      },
      body: JSON.stringify({
        format: request.format,
        scope: request.scope,
        options: request.options ?? {},
      }),
    },
  );
  if (!response.ok) throw new Error('fail');
}
