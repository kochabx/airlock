import type { ExtensionKind } from "@/features/governance/ExtensionsPanel.tsx";
import {
	type CustomPolicyRecord,
	deleteNamed,
	deletePolicy,
	type EgressPreviewRequest,
	type EgressSettings,
	getEgress,
	getLimits,
	getNotify,
	type LimitsConfig,
	listNamed,
	listPolicies,
	type NotifyDTO,
	previewEgress,
	putEgress,
	putLimits,
	putNamed,
	putNotify,
	putPolicy,
	testNotify,
} from "@/features/governance/governance.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";

export function useEgressQuery(enabled: boolean) {
	return useConsoleQuery({
		queryKey: [...queryKeys.governance, "egress"],
		queryFn: ({ signal }) => getEgress(signal),
		enabled,
	});
}

export function useLimitsQuery(enabled: boolean) {
	return useConsoleQuery({
		queryKey: [...queryKeys.governance, "limits"],
		queryFn: ({ signal }) => getLimits(signal),
		enabled,
	});
}

export function useNotifyQuery(enabled: boolean) {
	return useConsoleQuery({
		queryKey: [...queryKeys.governance, "notify"],
		queryFn: ({ signal }) => getNotify(signal),
		enabled,
	});
}

export function usePoliciesQuery(enabled: boolean) {
	return useConsoleQuery({
		queryKey: [...queryKeys.governance, "policies"],
		queryFn: ({ signal }) => listPolicies(signal),
		enabled,
	});
}

export function useNamedExtensionsQuery(kind: ExtensionKind, enabled: boolean) {
	return useConsoleQuery({
		queryKey: [...queryKeys.governance, kind],
		queryFn: ({ signal }) => listNamed(kind, signal),
		enabled,
	});
}

export function useSaveEgressMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { settings: EgressSettings; totp: string }) =>
			putEgress(vars.settings, vars.totp),
		invalidateKeys: [queryKeys.governance],
		invalidateStatus: true,
		silentError: true,
	});
}

export function usePreviewEgressMutation() {
	return useConsoleMutation({
		mutationFn: (request: EgressPreviewRequest) => previewEgress(request),
		invalidateAudit: false,
	});
}

export function useSaveLimitsMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { cfg: LimitsConfig; totp: string }) =>
			putLimits(vars.cfg, vars.totp),
		invalidateKeys: [[...queryKeys.governance, "limits"]],
		invalidateStatus: true,
		silentError: true,
		successMessage: "限流与循环防护配置已保存，后台同步中",
	});
}

export function useSaveNotifyMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { targets: NotifyDTO[]; totp: string }) =>
			putNotify(vars.targets, vars.totp),
		invalidateKeys: [[...queryKeys.governance, "notify"]],
		invalidateStatus: true,
		silentError: true,
		successMessage: "审批通知目标已保存，后台同步中",
	});
}

export function useTestNotifyMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { message: string; totp: string }) =>
			testNotify(vars.message, vars.totp),
		invalidateAudit: false,
		silentError: true,
	});
}

export function useSavePolicyMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			name: string;
			rec: CustomPolicyRecord;
			totp: string;
		}) => putPolicy(vars.name, vars.rec, vars.totp),
		invalidateKeys: [[...queryKeys.governance, "policies"]],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useDeletePolicyMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; totp: string }) =>
			deletePolicy(vars.name, vars.totp),
		invalidateKeys: [[...queryKeys.governance, "policies"]],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useSaveNamedMutation(kind: ExtensionKind) {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; spec: unknown; totp: string }) =>
			putNamed(kind, vars.name, vars.spec, vars.totp),
		invalidateKeys: [[...queryKeys.governance, kind]],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已保存 ${vars.name}，后台同步中`,
	});
}

export function useDeleteNamedMutation(kind: ExtensionKind) {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; totp: string }) =>
			deleteNamed(kind, vars.name, vars.totp),
		invalidateKeys: [[...queryKeys.governance, kind]],
		invalidateStatus: true,
		silentError: true,
	});
}
