import {
	API,
	api,
	del,
	get,
	post,
	put,
	resourcePath,
} from "@/shared/api/client.ts";
import type {
	PromptRecord,
	PromptSpec,
	ResourceRecord,
	ResourceSpec,
	ToolRecord,
	ToolSpec,
	ToolState,
	ToolVariant,
	VariantSpec,
} from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export interface BatchToolItem {
	upstream: string;
	downstream: string;
	sha256?: string;
	version?: number;
}

export interface BatchToolFailure {
	upstream: string;
	downstream: string;
	error: string;
}

export function adminToolPath(
	upstream: string,
	downstream: string,
	suffix = "",
): string {
	return `${API.adminTools}/${encodeURIComponent(upstream)}/${encodeURIComponent(downstream)}${suffix}`;
}

export const listAdminTools = (state?: ToolState, signal?: AbortSignal) =>
	get<{ tools?: ToolRecord[] }>(
		state
			? `${API.adminTools}?state=${encodeURIComponent(state)}`
			: API.adminTools,
		{ signal },
	).then((r) => r.tools ?? []);

export const getAdminTool = (
	upstream: string,
	downstream: string,
	signal?: AbortSignal,
) =>
	get<{ tool: ToolRecord; variants?: ToolVariant[] }>(
		adminToolPath(upstream, downstream),
		{ signal },
	);

export const listAdminResources = (signal?: AbortSignal) =>
	get<{ resources?: ResourceRecord[] }>(API.adminResources, { signal }).then(
		(r) => r.resources ?? [],
	);

export const listAdminPrompts = (signal?: AbortSignal) =>
	get<{ prompts?: PromptRecord[] }>(API.adminPrompts, { signal }).then(
		(r) => r.prompts ?? [],
	);

export function useSaveToolSpecMutation() {
	return useConsoleMutation({
		mutationFn: (
			vars: {
				upstream: string;
				downstream: string;
				version: number;
				spec: ToolSpec;
			},
			signature,
		) =>
			put<ToolRecord>(
				adminToolPath(vars.upstream, vars.downstream),
				{ version: vars.version, spec: vars.spec },
				{ signature },
			),
		sign: true,
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
		successMessage: (_data, vars) =>
			`已保存 ${vars.upstream}/${vars.downstream} 规格`,
	});
}

export function useApproveToolMutation() {
	return useConsoleMutation({
		mutationFn: (
			vars: {
				upstream: string;
				downstream: string;
				sha256: string;
				version: number;
				spec?: ToolSpec;
			},
			signature,
		) =>
			post<ToolRecord>(
				adminToolPath(vars.upstream, vars.downstream, "/approve"),
				{ sha256: vars.sha256, version: vars.version, spec: vars.spec },
				{ signature },
			),
		sign: true,
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
		successMessage: (_data, vars) =>
			`已批准并启用 ${vars.upstream}/${vars.downstream}`,
	});
}

export function useBatchApproveToolsMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { items: BatchToolItem[] }, signature) =>
			post<{ approved?: ToolRecord[]; failed?: BatchToolFailure[] }>(
				API.adminToolsApprove,
				{ items: vars.items },
				{ signature },
			),
		sign: true,
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
	});
}

export function useBatchRejectToolsMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { items: BatchToolItem[]; totp: string }) =>
			post<{ rejected?: ToolRecord[]; failed?: BatchToolFailure[] }>(
				API.adminToolsReject,
				{ items: vars.items },
				{ totp: vars.totp },
			),
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useDisableToolMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			upstream: string;
			downstream: string;
			version: number;
			totp: string;
		}) =>
			post<ToolRecord>(
				adminToolPath(vars.upstream, vars.downstream, "/disable"),
				{ version: vars.version },
				{ totp: vars.totp },
			),
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) =>
			`已停用 ${vars.upstream}/${vars.downstream}`,
	});
}

export function useRejectToolMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			upstream: string;
			downstream: string;
			version: number;
			totp: string;
		}) =>
			post<ToolRecord>(
				adminToolPath(vars.upstream, vars.downstream, "/reject"),
				{ version: vars.version },
				{ totp: vars.totp },
			),
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) =>
			`已拒绝 ${vars.upstream}/${vars.downstream}`,
	});
}

export function useSaveVariantMutation() {
	return useConsoleMutation({
		mutationFn: (
			vars: {
				upstream: string;
				downstream: string;
				name: string;
				enabled: boolean;
				version: number;
				spec: VariantSpec;
			},
			signature,
		) =>
			put<ToolVariant>(
				adminToolPath(
					vars.upstream,
					vars.downstream,
					`/variants/${encodeURIComponent(vars.name)}`,
				),
				{ enabled: vars.enabled, version: vars.version, spec: vars.spec },
				{ signature },
			),
		sign: true,
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
		successMessage: (_data, vars) => `已保存变体 ${vars.name}`,
	});
}

export function useDeleteVariantMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			upstream: string;
			downstream: string;
			name: string;
			totp: string;
		}) =>
			del(
				adminToolPath(
					vars.upstream,
					vars.downstream,
					`/variants/${encodeURIComponent(vars.name)}`,
				),
				{ totp: vars.totp },
			),
		invalidateKeys: [queryKeys.adminTools, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已删除变体 ${vars.name}`,
	});
}

export function useSaveResourceMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			name: string;
			spec: ResourceSpec;
			enabled: boolean;
			version: number;
			totp: string;
		}) =>
			api<ResourceRecord>(
				"PUT",
				resourcePath(API.adminResources, vars.name),
				{ enabled: vars.enabled, version: vars.version, spec: vars.spec },
				{ totp: vars.totp },
			),
		invalidateKeys: [queryKeys.adminResources],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已保存资源 ${vars.name}`,
	});
}

export function useDeleteResourceMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { id: string; totp: string }) =>
			del(resourcePath(API.adminResources, vars.id), { totp: vars.totp }),
		invalidateKeys: [queryKeys.adminResources],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已删除资源 ${vars.id}`,
	});
}

export function useSavePromptMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			name: string;
			spec: PromptSpec;
			enabled: boolean;
			version: number;
			totp: string;
		}) =>
			api<PromptRecord>(
				"PUT",
				resourcePath(API.adminPrompts, vars.name),
				{ enabled: vars.enabled, version: vars.version, spec: vars.spec },
				{ totp: vars.totp },
			),
		invalidateKeys: [queryKeys.adminPrompts],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已保存提示词 ${vars.name}`,
	});
}

export function useDeletePromptMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { id: string; totp: string }) =>
			del(resourcePath(API.adminPrompts, vars.id), { totp: vars.totp }),
		invalidateKeys: [queryKeys.adminPrompts],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已删除提示词 ${vars.id}`,
	});
}
