import { lazy } from "react";

// Each page is its own chunk, loaded when first opened: signing in or
// opening one tab does not download every other page.
export const Account = lazy(() =>
	import("./Account.tsx").then((m) => ({ default: m.Account })),
);
export const Approvals = lazy(() =>
	import("./Approvals.tsx").then((m) => ({ default: m.Approvals })),
);
export const Audit = lazy(() =>
	import("./Audit.tsx").then((m) => ({ default: m.Audit })),
);
export const Config = lazy(() =>
	import("./Config.tsx").then((m) => ({ default: m.Config })),
);
export const Exports = lazy(() =>
	import("./Exports.tsx").then((m) => ({ default: m.Exports })),
);
export const Governance = lazy(() =>
	import("./Governance.tsx").then((m) => ({ default: m.Governance })),
);
export const GrantReview = lazy(() =>
	import("./Grants.tsx").then((m) => ({ default: m.GrantReview })),
);
export const OAuthConsent = lazy(() =>
	import("./OAuthConsent.tsx").then((m) => ({ default: m.OAuthConsent })),
);
export const Registry = lazy(() =>
	import("./Registry.tsx").then((m) => ({ default: m.Registry })),
);
export const Status = lazy(() =>
	import("./Status.tsx").then((m) => ({ default: m.Status })),
);
export const Roles = lazy(() =>
	import("./Roles.tsx").then((m) => ({ default: m.Roles })),
);
export const Users = lazy(() =>
	import("./Users.tsx").then((m) => ({ default: m.Users })),
);

const preloaders: Record<string, () => Promise<unknown>> = {
	account: () => import("./Account.tsx"),
	approvals: () => import("./Approvals.tsx"),
	audit: () => import("./Audit.tsx"),
	config: () => import("./Config.tsx"),
	exports: () => import("./Exports.tsx"),
	governance: () => import("./Governance.tsx"),
	grants: () => import("./Grants.tsx"),
	registry: () => import("./Registry.tsx"),
	status: () => import("./Status.tsx"),
	roles: () => import("./Roles.tsx"),
	users: () => import("./Users.tsx"),
};

export function preloadTab(tab: string) {
	void preloaders[tab]?.().catch(() => undefined);
}
