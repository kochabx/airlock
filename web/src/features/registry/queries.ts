import {
	batchPutExportTools,
	deleteExportPrompt,
	deleteExportResource,
	deleteExportTool,
	type ExportToolBatchItem,
	importConfigYAML,
	type PromptSpec,
	putExportPrompt,
	putExportResource,
	putExportTool,
	type ResourceSpec,
	type ToolSpec,
} from "@/features/registry/exports.ts";
import { API, post, resourcePath } from "@/shared/api/client.ts";
import type { ReviewBatch } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export function useBatchExportToolsMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { items: ExportToolBatchItem[]; totp: string }) =>
			batchPutExportTools(vars.items, vars.totp),
		invalidateKeys: [queryKeys.exportTools, queryKeys.registry],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useSaveExportToolMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			name: string;
			spec: ToolSpec;
			enabled: boolean;
			version: number;
			totp: string;
		}) =>
			putExportTool(
				vars.name,
				vars.spec,
				vars.enabled,
				vars.version,
				vars.totp,
			),
		invalidateKeys: [queryKeys.exportTools, queryKeys.registry],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已保存 ${vars.name} 的暴露配置`,
	});
}

export function useDeleteExportToolMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; totp: string }) =>
			deleteExportTool(vars.name, vars.totp),
		invalidateKeys: [queryKeys.exportTools, queryKeys.registry],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已删除 ${vars.name} 的显式配置`,
	});
}

export function useImportConfigMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			yaml: string;
			mode: "create-only" | "replace";
			totp: string;
		}) => importConfigYAML(vars.yaml, vars.mode, vars.totp),
		invalidateKeys: [
			queryKeys.exportTools,
			queryKeys.exportRules,
			queryKeys.exportResources,
			queryKeys.exportPrompts,
			queryKeys.upstreams,
			queryKeys.registry,
		],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useBatchApproveReviewsMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { ids: string[]; totp: string }) =>
			post<ReviewBatch>(`${API.exports}/approve`, {
				ids: vars.ids,
				totp: vars.totp,
			}),
		invalidateKeys: [queryKeys.exports, queryKeys.registry],
		silentError: true,
	});
}

export function useReviewDecisionMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			id: string;
			kind: "approve" | "reject";
			totp?: string;
		}) =>
			post<{ live?: boolean }>(
				`${resourcePath(API.exports, vars.id)}/${vars.kind}`,
				vars.totp ? { totp: vars.totp } : undefined,
			),
		invalidateKeys: [queryKeys.exports, queryKeys.registry],
		silentError: true,
	});
}

export function useSaveExportResourceMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			name: string;
			spec: ResourceSpec;
			enabled: boolean;
			version: number;
			totp: string;
		}) =>
			putExportResource(
				vars.name,
				vars.spec,
				vars.enabled,
				vars.version,
				vars.totp,
			),
		invalidateKeys: [queryKeys.exportResources],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已保存资源 ${vars.name}`,
	});
}

export function useDeleteExportResourceMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { id: string; totp: string }) =>
			deleteExportResource(vars.id, vars.totp),
		invalidateKeys: [queryKeys.exportResources],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已删除资源 ${vars.id}`,
	});
}

export function useSaveExportPromptMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			name: string;
			spec: PromptSpec;
			enabled: boolean;
			version: number;
			totp: string;
		}) =>
			putExportPrompt(
				vars.name,
				vars.spec,
				vars.enabled,
				vars.version,
				vars.totp,
			),
		invalidateKeys: [queryKeys.exportPrompts],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已保存提示词 ${vars.name}`,
	});
}

export function useDeleteExportPromptMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { id: string; totp: string }) =>
			deleteExportPrompt(vars.id, vars.totp),
		invalidateKeys: [queryKeys.exportPrompts],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已删除提示词 ${vars.id}`,
	});
}
