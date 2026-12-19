import { API, del, get, post, put, resourcePath } from "./api.ts";

import type { components } from "./openapi.gen.ts";

export type EgressSettings = components["schemas"]["GovernanceEgressSettings"];
export type EgressRuleList = {
	rules: components["schemas"]["DLPRuleStatus"][];
	builtinProfiles?: NonNullable<EgressConfig["profiles"]>;
	appliedVersion: number;
	syncState: components["schemas"]["SyncState"];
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
	post<EgressPreviewResult>(`${API.governanceEgress}/preview`, request);

export const getLimits = () => get<LimitsConfig>(API.governanceLimits);
export const putLimits = (cfg: LimitsConfig, totp?: string) =>
	put<LimitsConfig>(API.governanceLimits, cfg, { totp });

type GovernanceKind = "llm/routes" | "a2a/agents" | "composites";

export const listNamed = (kind: GovernanceKind) =>
	get<{ items: NamedJSONRecord[] }>(`${API.governance}/${kind}`).then(
		(r) => r.items ?? [],
	);
export const putNamed = (
	kind: GovernanceKind,
	name: string,
	spec: unknown,
	totp?: string,
) =>
	put<NamedJSONRecord>(resourcePath(`${API.governance}/${kind}`, name), spec, {
		totp,
	});
export const deleteNamed = (
	kind: GovernanceKind,
	name: string,
	totp?: string,
) => del<void>(resourcePath(`${API.governance}/${kind}`, name), { totp });

export const getNotify = () =>
	get<NotifyDTO[] | null>(API.governanceNotify).then(
		(targets) => targets ?? [],
	);
export const putNotify = (targets: NotifyDTO[], totp?: string) =>
	put<NotifyDTO[]>(API.governanceNotify, targets, { totp });
export const testNotify = (message: string, totp?: string) =>
	post<{ sent: number; errors?: string[] }>(
		`${API.governanceNotify}/test`,
		{ message },
		{ totp },
	);

export const listPolicies = () =>
	get<{ policies: CustomPolicyRecord[] }>(API.governancePolicies).then(
		(r) => r.policies ?? [],
	);
export const putPolicy = (
	name: string,
	rec: CustomPolicyRecord,
	totp?: string,
) =>
	put<CustomPolicyRecord>(resourcePath(API.governancePolicies, name), rec, {
		totp,
	});
export const deletePolicy = (name: string, totp?: string) =>
	del<void>(resourcePath(API.governancePolicies, name), { totp });
