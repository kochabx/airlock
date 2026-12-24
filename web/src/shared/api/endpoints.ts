// Shared API endpoints used across prefetch, cache invalidation and pages.
const approvalsPath = "/approvals";
export const approvalsLimit = 200;
const exportsPath = "/exports";
const governancePath = "/admin/governance";
const authPath = "/ui/auth";
export const authPrefix = `${authPath}/`;

export const AUTH = {
	me: `${authPrefix}me`,
	methods: `${authPrefix}methods`,
	logout: `${authPrefix}logout`,
	login: `${authPrefix}login`,
	setup: `${authPrefix}setup`,
	password: `${authPrefix}password`,
	changePassword: `${authPrefix}password/change`,
	totp: `${authPrefix}totp`,
	enrollTOTP: `${authPrefix}totp/enroll`,
} as const;

export const API = {
	approvals: approvalsPath,
	recentApprovals: `${approvalsPath}?limit=${approvalsLimit}`,
	pendingApprovals: `${approvalsPath}?state=planned&limit=${approvalsLimit}`,
	exports: exportsPath,
	pendingExports: `${exportsPath}?state=pending`,
	registry: "/registry",
	access: "/access",
	accessOptions: "/access/options",
	grants: "/grants",
	account: "/account",
	accountOAuth: "/account/oauth",
	upstreams: "/admin/upstreams",
	upstreamCapabilities: "/admin/upstreams/capabilities",
	oauthConsent: "/oauth/consent",
	status: "/admin/status",
	events: "/events",
	snapshot: "/admin/snapshot",
	sync: "/admin/sync",
	auditRecent: "/admin/audit?limit=50",
	auditSummary: "/admin/audit/summary?window=24h&buckets=12",
	users: "/admin/users",
	roles: "/admin/roles",
	userOptions: "/admin/users/options",
	tokens: "/admin/tokens",
	accountTokens: "/account/tokens",
	governance: governancePath,
	governanceEgress: `${governancePath}/egress`,
	governanceNotify: `${governancePath}/notify`,
	governancePolicies: `${governancePath}/policies`,
	governanceEgressRules: `${governancePath}/egress/rules`,
	governanceLimits: `${governancePath}/limits`,
	exportTools: "/admin/exports/tools",
	exportToolsBatch: "/admin/exports/tools/batch",
	exportRules: "/admin/exports/rules",
	exportRulesReorder: "/admin/exports/rules/reorder",
	exportResources: "/admin/exports/resources",
	exportPrompts: "/admin/exports/prompts",
	exportPreview: "/admin/exports/preview",
	configImport: "/admin/config/import",
	configExport: "/admin/config/export",
} as const;

export function resourcePath(base: string, id: string): string {
	return `${base}/${encodeURIComponent(id)}`;
}
