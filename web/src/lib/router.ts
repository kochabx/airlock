import { useLocation } from "react-router";

// Hash routing via react-router's HashRouter: #/approvals. The hash never reaches the server.
export function useHash(): string {
	const location = useLocation();
	const path = location.pathname === "/" ? "" : location.pathname;
	return path || location.search
		? `#${location.pathname}${location.search}`
		: "";
}

// navigate adds a history entry (the back button returns).
export function navigate(hash: string) {
	window.location.hash = hash;
}

// replaceHash changes the hash without a history entry.
export function replaceHash(hash: string, quiet = false) {
	const path = window.location.pathname + window.location.search;
	history.replaceState(
		null,
		"",
		hash ? path + (hash.startsWith("#") ? hash : `#${hash}`) : path,
	);
	if (!quiet) {
		window.dispatchEvent(new HashChangeEvent("hashchange"));
	}
}
