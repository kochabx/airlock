import { type QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createQueryClient, queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

function createWrapper(qc: QueryClient) {
	return ({ children }: { children: ReactNode }) => (
		<QueryClientProvider client={qc}>
			<FeedbackProvider>{children}</FeedbackProvider>
		</QueryClientProvider>
	);
}

describe("useConsoleMutation", () => {
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it("invalidates declared keys, audit, and status on success and shows toast", async () => {
		const qc = createQueryClient();
		qc.setQueryData(queryKeys.roles, { roles: [] });
		qc.setQueryData(queryKeys.audit, { events: [] });
		qc.setQueryData(queryKeys.status, { upstreams: [] });

		const { result } = renderHook(
			() =>
				useConsoleMutation({
					mutationFn: async (name: string) => ({ ok: true, name }),
					invalidateKeys: [queryKeys.roles],
					invalidateStatus: true,
					successMessage: (_d, name) => `已保存 ${name}`,
				}),
			{ wrapper: createWrapper(qc) },
		);

		await act(async () => {
			await result.current.mutateAsync("readonly");
		});

		expect(qc.getQueryState(queryKeys.roles)?.isInvalidated).toBe(true);
		expect(qc.getQueryState(queryKeys.audit)?.isInvalidated).toBe(true);
		expect(qc.getQueryState(queryKeys.status)?.isInvalidated).toBe(true);
		expect(document.getElementById("notice")?.textContent).toContain(
			"已保存 readonly",
		);
	});

	it("silences AbortError and reports regular errors when not silentError", async () => {
		const qc = createQueryClient();
		const wrapper = createWrapper(qc);

		const { result: abortHook } = renderHook(
			() =>
				useConsoleMutation({
					mutationFn: async () => {
						throw new DOMException("Aborted", "AbortError");
					},
				}),
			{ wrapper },
		);
		await act(async () => {
			await abortHook.current.mutateAsync().catch(() => undefined);
		});
		expect(document.getElementById("notice")).toBeNull();

		const { result: errHook } = renderHook(
			() =>
				useConsoleMutation({
					mutationFn: async () => {
						throw new Error("保存失败");
					},
				}),
			{ wrapper },
		);
		await act(async () => {
			await errHook.current.mutateAsync().catch(() => undefined);
		});
		expect(document.getElementById("notice")?.textContent).toContain(
			"保存失败",
		);
	});
});
