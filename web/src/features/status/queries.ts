import { API, post, resourcePath } from "@/shared/api/client.ts";
import type { UpstreamStatus } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";

export function useResumeUpstreamMutation() {
	return useConsoleMutation({
		mutationFn: (u: UpstreamStatus) =>
			post(resourcePath(API.upstreams, u.name) + "/resume"),
		invalidateKeys: [queryKeys.status, queryKeys.upstreams, queryKeys.registry],
		invalidateStatus: true,
		successMessage: (_data, u) => u.name + " 已恢复",
	});
}
