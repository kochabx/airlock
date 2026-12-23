import { API, api, resourcePath } from "@/shared/api/client.ts";
import type { ApiSchemas, Role } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export function useDeleteRoleMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; totp: string }) =>
			api("DELETE", resourcePath(API.roles, vars.name), undefined, {
				totp: vars.totp,
			}),
		invalidateKeys: [queryKeys.roles, queryKeys.registry],
		invalidateStatus: true,
		silentError: true,
		successMessage: "角色已删除，后台同步中",
	});
}

export function useSaveRoleMutation() {
	return useConsoleMutation({
		mutationFn: (vars: {
			isUpdate: boolean;
			name: string;
			body: ApiSchemas["RoleWrite"];
			totp: string;
			iamSignature?: string;
		}) =>
			api<Role>(
				vars.isUpdate ? "PUT" : "POST",
				vars.isUpdate ? resourcePath(API.roles, vars.name) : API.roles,
				vars.body,
				{ totp: vars.totp, iamSignature: vars.iamSignature },
			),
		invalidateKeys: [queryKeys.roles, queryKeys.registry],
		invalidateStatus: true,
		silentError: true,
		successMessage: "角色已保存，后台同步中",
	});
}
