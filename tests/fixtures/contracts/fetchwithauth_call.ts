// Attribution: translated from nonagenticai/contract_scanner_service
// tests/unit/fixtures/sveltekit/fetchwithauth_call.ts. fetchWithAuth takes raw bodies
// (FormData, Blob) — no JSON.stringify; body fields are opaque to the static parser.

import { fetchWithAuth } from '$lib/api/fetch-with-auth';

export async function importProducts(form: FormData) {
  return fetchWithAuth('/api/products/import', { method: 'POST', body: form });
}
