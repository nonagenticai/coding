<!-- Attribution: translated from nonagenticai/contract_scanner_service
     tests/unit/fixtures/sveltekit/svelte_component.svelte -->
<script lang="ts">
  async function submit() {
    const r = await fetch('/api/clients', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Acme', email: 'a@b.c' }),
    });
    if (!r.ok) throw new Error(r.status.toString());
  }
</script>

<button onclick={submit}>Create</button>
