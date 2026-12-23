import { API, post, resourcePath } from "@/shared/api/client.ts";
import type { Grant } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export function usePlanActionMutation() {
	return useConsoleMutation({
		mutationFn: async (vars: {
			id: string;
			action: "approve" | "reject" | "break-glass" | "resolve";
			body: Record<string, unknown>;
		}) => {
			const base = resourcePath(API.approvals, vars.id);
			const suffix =
				vars.action === "resolve"
					? "/resolve"
					: vars.action === "break-glass"
						? "/break-glass"
						: vars.action === "reject"
							? "/reject"
							: "";
			return post(base + suffix, vars.body);
		},
		invalidateKeys: [queryKeys.approvals],
	});
}

export function useApproveGrantMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { grant: Grant; totp: string }) =>
			post(`${resourcePath(API.grants, vars.grant.id)}/approve`, {
				totp: vars.totp,
			}),
		invalidateKeys: [queryKeys.grants],
		silentError: true,
		successMessage: "窗口已批准",
	});
}

export function useRevokeGrantMutation() {
	return useConsoleMutation({
		mutationFn: (grant: Grant) =>
			post(`${resourcePath(API.grants, grant.id)}/revoke`),
		invalidateKeys: [queryKeys.grants],
		successMessage: "窗口已吊销",
	});
}

export function useRequestGrantMutation() {
	return useConsoleMutation({
		mutationFn: (body: {
			scopes: Record<string, string[]>;
			upstreams: string[];
			ttlSeconds: number;
			reason: string;
		}) => post(API.access, body),
		invalidateKeys: [queryKeys.grants],
		successMessage: "申请已提交，等待另一名审批人批准",
	});
}

export function useWithdrawGrantMutation() {
	return useConsoleMutation({
		mutationFn: (grant: Grant) =>
			post(`${resourcePath(API.access, grant.id)}/revoke`),
		invalidateKeys: [queryKeys.grants],
		successMessage: "窗口已撤回",
	});
}
