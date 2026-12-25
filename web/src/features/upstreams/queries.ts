import {
	createUpstream,
	deleteUpstream,
	rollbackUpstream,
	updateUpstream,
} from "@/features/upstreams/upstreams.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export function useCreateUpstreamMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			body: Parameters<typeof createUpstream>[0];
			totp: string;
		}) => createUpstream(vars.body, vars.totp),
		invalidateKeys: [queryKeys.upstreams, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useUpdateUpstreamMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			name: string;
			body: Parameters<typeof updateUpstream>[1];
			totp: string;
		}) => updateUpstream(vars.name, vars.body, vars.totp),
		invalidateKeys: [queryKeys.upstreams, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useDeleteUpstreamMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; totp: string }) =>
			deleteUpstream(vars.name, vars.totp),
		invalidateKeys: [queryKeys.upstreams, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) => `已删除 ${vars.name}，后台同步中`,
	});
}

export function useRollbackUpstreamMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; version: number; totp: string }) =>
			rollbackUpstream(vars.name, vars.version, vars.totp),
		invalidateKeys: [queryKeys.upstreams, queryKeys.tools],
		invalidateStatus: true,
		silentError: true,
		successMessage: (_data, vars) =>
			`${vars.name} 已回滚至版本 ${vars.version}，后台同步中`,
	});
}
