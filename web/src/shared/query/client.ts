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
	governance: ["governance"] as const,
	upstreams: ["upstreams"] as const,
	status: ["status"] as const,
	roles: ["roles"] as const,
	users: ["users"] as const,
	account: ["account"] as const,
	audit: ["audit"] as const,
	tools: ["tools"] as const,
	adminTools: ["registryTools"] as const,
	adminResources: ["registryResources"] as const,
	adminPrompts: ["registryPrompts"] as const,
};
