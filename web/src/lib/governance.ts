import { del, get, post, put } from "./api.ts";

export interface EgressRule {
	name: string;
	pattern: string;
	profile?: string;
	replace?: string;
}

export interface EgressConfig {
	customRules?: EgressRule[];
	allowKeys?: string[];
	pseudonymTtlSeconds?: number;
}

export interface LimitsConfig {
	perPrincipal?: number;
	perTenant?: number;
	global?: number;
	maxCallsPerSession?: number;
	repeatFailureLimit?: number;
	loopGuard?: boolean;
}

export interface AssetRecord {
	name: string;
	environment: string;
	ownerTeam?: string;
	criticality?: string;
	labels?: Record<string, string>;
}

export interface NamedJSONRecord {
	name: string;
	spec: unknown;
	updatedBy?: string;
	updatedAt?: string;
}

export interface CustomPolicyRecord {
	name: string;
	rego: string;
	testRego?: string;
	mode: "enforce" | "shadow";
	enabled: boolean;
	version?: number;
}

export interface NotifyDTO {
	id?: string;
	type: string;
	urlEnv?: string;
	url?: string;
	hasUrl?: boolean;
	secretEnv?: string;
	secret?: string;
	hasSecret?: boolean;
	chatId?: string;
	events?: string[];
}

export const getEgress = () => get<EgressConfig>("/admin/governance/egress");
export const putEgress = (cfg: EgressConfig, totp?: string) =>
	put<EgressConfig>("/admin/governance/egress", cfg, { totp });
export const previewEgress = (text: string) =>
	post<{ scrubbed: string; changed: boolean }>(
		"/admin/governance/egress/preview",
		{ text },
	);

export const getEnvironment = () =>
	get<{ environment: string }>("/admin/governance/environment").then(
		(r) => r.environment,
	);
export const putEnvironment = (environment: string) =>
	put<{ environment: string }>("/admin/governance/environment", {
		environment,
	}).then((r) => r.environment);

export const listAssets = () =>
	get<{ assets: AssetRecord[] }>("/admin/governance/assets").then(
		(r) => r.assets ?? [],
	);
export const putAsset = (name: string, rec: AssetRecord) =>
	put<AssetRecord>(`/admin/governance/assets/${encodeURIComponent(name)}`, rec);
export const deleteAsset = (name: string) =>
	del<void>(`/admin/governance/assets/${encodeURIComponent(name)}`);

export const getLimits = () => get<LimitsConfig>("/admin/governance/limits");
export const putLimits = (cfg: LimitsConfig, totp?: string) =>
	put<LimitsConfig>("/admin/governance/limits", cfg, { totp });

export const listNamed = (kind: "llm/routes" | "a2a/agents" | "composites") =>
	get<{ items: NamedJSONRecord[] }>(`/admin/governance/${kind}`).then(
		(r) => r.items ?? [],
	);
export const putNamed = (
	kind: "llm/routes" | "a2a/agents" | "composites",
	name: string,
	spec: unknown,
	totp?: string,
) =>
	put<NamedJSONRecord>(
		`/admin/governance/${kind}/${encodeURIComponent(name)}`,
		spec,
		{ totp },
	);
export const deleteNamed = (
	kind: "llm/routes" | "a2a/agents" | "composites",
	name: string,
	totp?: string,
) =>
	del<void>(`/admin/governance/${kind}/${encodeURIComponent(name)}`, { totp });

export const getNotify = () =>
	get<NotifyDTO[] | null>("/admin/governance/notify").then(
		(targets) => targets ?? [],
	);
export const putNotify = (targets: NotifyDTO[], totp?: string) =>
	put<NotifyDTO[]>("/admin/governance/notify", targets, { totp });
export const testNotify = (message: string, totp?: string) =>
	post<{ sent: number; errors?: string[] }>(
		"/admin/governance/notify/test",
		{ message },
		{ totp },
	);

export const listPolicies = () =>
	get<{ policies: CustomPolicyRecord[] }>("/admin/governance/policies").then(
		(r) => r.policies ?? [],
	);
export const putPolicy = (
	name: string,
	rec: CustomPolicyRecord,
	totp?: string,
) =>
	put<CustomPolicyRecord>(
		`/admin/governance/policies/${encodeURIComponent(name)}`,
		rec,
		{ totp },
	);
export const deletePolicy = (name: string, totp?: string) =>
	del<void>(`/admin/governance/policies/${encodeURIComponent(name)}`, { totp });

export function parseCSVList(text: string): string[] {
	return text
		.split(",")
		.map((s) => s.trim())
		.filter(Boolean);
}
