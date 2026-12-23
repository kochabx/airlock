import { lazy } from "react";

// Each page is its own chunk, loaded when first opened: signing in or
// opening one tab does not download every other page.
export const Account = lazy(() =>
	import("@/features/account/Account.tsx").then((m) => ({
		default: m.Account,
	})),
);
export const Approvals = lazy(() =>
	import("@/features/approvals/Approvals.tsx").then((m) => ({
		default: m.Approvals,
	})),
);
export const Audit = lazy(() =>
	import("@/features/audit/Audit.tsx").then((m) => ({ default: m.Audit })),
);
export const Config = lazy(() =>
	import("@/features/upstreams/Config.tsx").then((m) => ({
		default: m.Config,
	})),
);
export const Exports = lazy(() =>
	import("@/features/registry/Exports.tsx").then((m) => ({
		default: m.Exports,
	})),
);
export const Governance = lazy(() =>
	import("@/features/governance/Governance.tsx").then((m) => ({
		default: m.Governance,
	})),
);
export const GrantReview = lazy(() =>
	import("@/features/approvals/Grants.tsx").then((m) => ({
		default: m.GrantReview,
	})),
);
export const OAuthConsent = lazy(() =>
	import("@/features/oauth/OAuthConsent.tsx").then((m) => ({
		default: m.OAuthConsent,
	})),
);
export const Registry = lazy(() =>
	import("@/features/registry/Registry.tsx").then((m) => ({
		default: m.Registry,
	})),
);
export const Status = lazy(() =>
	import("@/features/status/Status.tsx").then((m) => ({ default: m.Status })),
);
export const Roles = lazy(() =>
	import("@/features/roles/Roles.tsx").then((m) => ({ default: m.Roles })),
);
export const Users = lazy(() =>
	import("@/features/users/Users.tsx").then((m) => ({ default: m.Users })),
);

const preloaders: Record<string, () => Promise<unknown>> = {
	account: () => import("@/features/account/Account.tsx"),
	approvals: () => import("@/features/approvals/Approvals.tsx"),
	audit: () => import("@/features/audit/Audit.tsx"),
	config: () => import("@/features/upstreams/Config.tsx"),
	exports: () => import("@/features/registry/Exports.tsx"),
	governance: () => import("@/features/governance/Governance.tsx"),
	grants: () => import("@/features/approvals/Grants.tsx"),
	registry: () => import("@/features/registry/Registry.tsx"),
	status: () => import("@/features/status/Status.tsx"),
	roles: () => import("@/features/roles/Roles.tsx"),
	users: () => import("@/features/users/Users.tsx"),
};

export function preloadTab(tab: string) {
	void preloaders[tab]?.().catch(() => undefined);
}
