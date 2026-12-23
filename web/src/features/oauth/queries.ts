import type { AuthorizeRequest } from "@/features/oauth/oauth.ts";
import { API, post } from "@/shared/api/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export function useOAuthConsentMutation() {
	return useConsoleMutation({
		mutationFn: (vars: { request: AuthorizeRequest; approve: boolean }) =>
			post<{ redirectTo: string }>(API.oauthConsent, vars),
		invalidateAudit: false,
		silentError: true,
	});
}
