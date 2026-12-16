// Pending-work change signals. The console's event stream names which kind
// of list changed; mounted lists subscribe and refetch, so nothing polls.

export type PendingKind =
	| "plans"
	| "grants"
	| "exports"
	| "upstreams"
	| "governance"
	| "sync";

const listeners = new Map<PendingKind, Set<() => void>>();

export function onPending(kind: PendingKind, f: () => void): () => void {
	let set = listeners.get(kind);
	if (!set) {
		set = new Set();
		listeners.set(kind, set);
	}
	set.add(f);
	return () => {
		set.delete(f);
	};
}

export function emitPending(kind: PendingKind) {
	for (const f of listeners.get(kind) ?? []) f();
}
