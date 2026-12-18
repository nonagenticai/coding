<script lang="ts">
	import { untrack } from 'svelte';
	import FilesRevisionDiff from '$lib/projects/files-revision-diff.svelte';

	let {
		workspaceId = 'ws-1',
		initialCurrent = null,
		initialRefresh = 0,
	}: {
		workspaceId?: string | null;
		initialCurrent?: number | null;
		initialRefresh?: number;
	} = $props();

	let current = $state<number | null>(untrack(() => initialCurrent));
	let refresh = $state<number>(untrack(() => initialRefresh));

	export function setRevision(next: number | null, nextRefresh: number = next ?? 0) {
		current = next;
		refresh = nextRefresh;
	}

	export function setRefresh(next: number) {
		refresh = next;
	}
</script>

<FilesRevisionDiff {workspaceId} currentRevision={current} refreshKey={refresh} />
