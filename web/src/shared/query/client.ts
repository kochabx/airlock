import { QueryClient } from "@tanstack/react-query";

export function createQueryClient(): QueryClient {
	return new QueryClient({
		defaultOptions: {
			queries: {
				staleTime: 10_000,
				retry: false,
				refetchOnWindowFocus: false,
			},
			mutations: {
				retry: false,
			},
		},
	});
}

export const queryClient = createQueryClient();

export const queryKeys = {
	approvals: ["approvals"] as const,
	grants: ["grants"] as const,
	exports: ["exports"] as const,
	governance: ["governance"] as const,
	upstreams: ["upstreams"] as const,
	status: ["status"] as const,
	roles: ["roles"] as const,
	users: ["users"] as const,
	account: ["account"] as const,
	audit: ["audit"] as const,
	registry: ["registry"] as const,
	exportTools: ["exportTools"] as const,
	exportRules: ["exportRules"] as const,
	exportResources: ["exportResources"] as const,
	exportPrompts: ["exportPrompts"] as const,
};
