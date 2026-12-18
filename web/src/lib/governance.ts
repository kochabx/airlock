import { API, del, get, post, put } from "./api.ts";

import type { components } from "./openapi.gen.ts";

export type EgressSettings = components["schemas"]["GovernanceEgressSettings"];
export type EgressRuleList = {
	rules: components["schemas"]["DLPRuleStatus"][];
	builtinProfiles?: NonNullable<EgressConfig["profiles"]>;
	appliedVersion: number;
	syncState: "synced" | "pending" | "syncing" | "failed";
	syncError?: string;
};
export type EgressConfig = components["schemas"]["GovernanceEgress"];
export type EgressPreviewRequest =
	components["schemas"]["GovernancePreviewRequest"];
export type EgressPreviewResult =
	components["schemas"]["GovernancePreviewResult"];
export type DLPFinding = components["schemas"]["DLPFinding"];

export interface LimitsConfig {
	perPrincipal?: number;
	global?: number;
	maxCallsPerSession?: number;
	repeatFailureLimit?: number;
	loopGuard?: boolean;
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

export const getEgressRules = (signal?: AbortSignal) =>
	get<EgressRuleList>(API.governanceEgressRules, { signal });
export const getEgress = () => get<EgressSettings>(API.governanceEgress);
export const putEgress = (settings: EgressSettings, totp?: string) =>
	put<EgressSettings>(API.governanceEgress, settings, { totp });
export const previewEgress = (request: EgressPreviewRequest) =>
	post<EgressPreviewResult>("/admin/governance/egress/preview", request);

export const getLimits = () => get<LimitsConfig>(API.governanceLimits);
export const putLimits = (cfg: LimitsConfig, totp?: string) =>
	put<LimitsConfig>(API.governanceLimits, cfg, { totp });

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
