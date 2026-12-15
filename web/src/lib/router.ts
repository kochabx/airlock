import { startTransition, useSyncExternalStore } from "react";

// Hash routing: #/approvals. The hash never reaches the server.
// history.replaceState does not fire hashchange, so replaceHash notifies
// this module's subscribers itself; every reader sees the same hash.

const listeners = new Set<() => void>();

function notify() {
	startTransition(() => {
		for (const f of listeners) f();
	});
}

function subscribe(f: () => void) {
	listeners.add(f);
	if (listeners.size === 1) window.addEventListener("hashchange", notify);
	return () => {
		listeners.delete(f);
		if (listeners.size === 0) window.removeEventListener("hashchange", notify);
	};
}

export function useHash(): string {
	return useSyncExternalStore(subscribe, () => window.location.hash);
}

// navigate adds a history entry (the back button returns).
export function navigate(hash: string) {
	window.location.hash = hash;
}

// replaceHash changes the hash without a history entry and tells every
// subscriber; quiet skips the notification (the view stays as it is, only a
// reload sees the new address).
export function replaceHash(hash: string, quiet = false) {
	const path = window.location.pathname + window.location.search;
	history.replaceState(
		null,
		"",
		hash ? path + (hash.startsWith("#") ? hash : "#" + hash) : path,
	);
	if (!quiet) notify();
}
