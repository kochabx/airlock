import type { OAuthSession } from "@/features/oauth/oauth.ts";
import {
	API,
	ApiError,
	AUTH,
	get,
	post,
	resourcePath,
} from "@/shared/api/client.ts";
import type { Account as AccountInfo, APIToken } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";

export function useAccountData() {
	return useConsoleQuery({
		queryKey: queryKeys.account,
		queryFn: async ({ signal }) => {
			const [account, tokens, sessions] = await Promise.all([
				get<AccountInfo>(API.account, { signal }),
				get<{ tokens?: APIToken[] }>(API.accountTokens, { signal }),
				get<{ sessions?: OAuthSession[] }>(API.accountOAuth, { signal }).catch(
					(error: unknown) => {
						if (error instanceof ApiError && error.status === 404) return null;
						throw error;
					},
				),
			]);
			return {
				account,
				tokens: tokens.tokens ?? [],
				sessions: sessions ? (sessions.sessions ?? []) : null,
			};
		},
	});
}

export function useIssueTokenMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { name: string; ttlDays: number }) =>
			post<{ secret: string }>(API.accountTokens, vars),
		invalidateKeys: [queryKeys.account],
		successMessage: "令牌已签发",
	});
}

export function useRevokeOAuthMutation() {
	return useConsoleMutation({
		mutationFn: (s: OAuthSession) =>
			post(resourcePath(API.accountOAuth, s.id) + "/revoke"),
		invalidateKeys: [queryKeys.account],
		successMessage: (_data, s) =>
			"已撤销 " + (s.clientName || s.clientId) + " 的授权",
	});
}

export function useChangePasswordMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { current: string; password: string }) =>
			post(AUTH.changePassword, vars),
		invalidateAudit: false,
		successMessage: "密码已修改",
	});
}
