import type { Kind } from "@/features/users/types.ts";
import { API, api, post, resourcePath } from "@/shared/api/client.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export function useResetPasswordMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { username: string; totp: string }) =>
			post<{ password?: string }>(
				resourcePath(API.users, vars.username) + "/reset-password",
				{ totp: vars.totp },
			),
		invalidateKeys: [queryKeys.users],
		invalidateStatus: true,
		silentError: true,
	});
}

export function useResetTOTPMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { username: string; totp: string }) =>
			post(resourcePath(API.users, vars.username) + "/reset-totp", {
				totp: vars.totp,
			}),
		invalidateKeys: [queryKeys.users],
		invalidateStatus: true,
		silentError: true,
		successMessage: "TOTP 已重置",
	});
}

export function useDeleteUserMutation() {
	return useConsoleMutation({
		mutationFn: (username: string, signature) =>
			api("DELETE", resourcePath(API.users, username), undefined, {
				signature,
			}),
		sign: true,
		invalidateKeys: [queryKeys.users, queryKeys.roles],
		invalidateStatus: true,
		successMessage: "账户已删除",
	});
}

export function useSaveUserMutation() {
	return useConsoleMutation({
		mutationFn: (
			vars: {
				editingUsername?: string;
				body: {
					kind: Kind;
					username: string;
					larkOpenId: string;
					disabled: boolean;
					systemRoles: string[];
					roles: string[];
					scopes: Record<string, string[]>;
				};
			},
			signature,
		) =>
			vars.editingUsername
				? api<{ password?: string }>(
						"PUT",
						resourcePath(API.users, vars.editingUsername),
						vars.body,
						{ signature },
					)
				: post<{ password?: string }>(API.users, vars.body, { signature }),
		sign: true,
		invalidateKeys: [queryKeys.users, queryKeys.roles],
		invalidateStatus: true,
		successMessage: (_data, vars) =>
			vars.editingUsername ? "账户已保存" : "账户已创建",
	});
}

export function useIssueServiceTokenMutation() {
	return useConsoleMutation({
		mutationFn: (
			vars: { owner: string; name: string; ttlDays: number },
			signature,
		) =>
			post<{ secret: string }>(
				`${resourcePath(API.users, vars.owner)}/tokens`,
				{ name: vars.name, ttlDays: vars.ttlDays },
				{ signature },
			),
		sign: true,
		invalidateKeys: [queryKeys.users],
		invalidateStatus: true,
		successMessage: "令牌已签发",
	});
}
