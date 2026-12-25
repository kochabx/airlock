import { API, del, get, post, put, resourcePath } from "@/shared/api/client.ts";

import type { components } from "@/shared/api/openapi.gen.ts";

export type GovernanceSection =
	| "egress"
	| "limits"
	| "notify"
	| "policies"
	| "extensions";

let govRowSeq = 1;
export const nextGovKey = () => `gov-${govRowSeq++}`;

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

export type LimitsConfig = components["schemas"]["GovernanceLimits"];

export type NamedJSONRecord =
	| components["schemas"]["GovernanceLLMRouteRecord"]
	| components["schemas"]["GovernanceA2AAgentRecord"]
	| components["schemas"]["GovernanceCompositeRecord"];

export type CustomPolicyRecord =
	components["schemas"]["GovernancePolicyInput"] & {
		name: string;
		source?: "static" | "dynamic";
	};

export type NotifyDTO = components["schemas"]["GovernanceNotifyTarget"];

export const getEgressRules = (signal?: AbortSignal) =>
	get<EgressRuleList>(API.governanceEgressRules, { signal });
export const getEgress = (signal?: AbortSignal) =>
	get<EgressSettings>(API.governanceEgress, { signal });
export const putEgress = (settings: EgressSettings, totp?: string) =>
	put<EgressSettings>(API.governanceEgress, settings, { totp });
export const previewEgress = (request: EgressPreviewRequest) =>
	post<EgressPreviewResult>(`${API.governanceEgress}/preview`, request);

export const getLimits = (signal?: AbortSignal) =>
	get<LimitsConfig>(API.governanceLimits, { signal });
export const putLimits = (cfg: LimitsConfig, totp?: string) =>
	put<LimitsConfig>(API.governanceLimits, cfg, { totp });

type GovernanceKind = "llm/routes" | "a2a/agents" | "composites";

export const listNamed = (kind: GovernanceKind, signal?: AbortSignal) =>
	get<{ items: NamedJSONRecord[] }>(`${API.governance}/${kind}`, {
		signal,
	}).then((r) => r.items ?? []);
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

export const getNotify = (signal?: AbortSignal) =>
	get<NotifyDTO[] | null>(API.governanceNotify, { signal }).then(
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

export const listPolicies = (signal?: AbortSignal) =>
	get<{ policies: CustomPolicyRecord[] }>(API.governancePolicies, {
		signal,
	}).then((r) => r.policies ?? []);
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
