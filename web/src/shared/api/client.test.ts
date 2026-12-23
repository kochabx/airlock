import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	api,
	clearCache,
	get,
	isAbort,
	setCacheClearHandler,
	setUnauthorizedHandler,
} from "@/shared/api/client.ts";
import { createQueryClient, queryKeys } from "@/shared/query/client.ts";

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

describe("api client", () => {
	const qc = createQueryClient();

	beforeEach(() => {
		setCacheClearHandler(() => qc.clear());
		clearCache();
		setUnauthorizedHandler(null);
	});

	afterEach(() => {
		vi.restoreAllMocks();
		setUnauthorizedHandler(null);
		clearCache();
		setCacheClearHandler(null);
	});

	it("propagates AbortSignal in get()", async () => {
		const fetchMock = vi.fn().mockImplementation(
			(_url: string, init?: RequestInit) =>
				new Promise<Response>((_resolve, reject) => {
					init?.signal?.addEventListener("abort", () => {
						reject(new DOMException("The request was aborted", "AbortError"));
					});
				}),
		);
		vi.stubGlobal("fetch", fetchMock);

		const ac = new AbortController();
		const p = get<{ ok: boolean }>("/items/1", { signal: ac.signal });
		ac.abort();
		await expect(p).rejects.toSatisfy(isAbort);
	});

	it("clears React Query cache and invokes onUnauthorized on 401", async () => {
		qc.setQueryData(queryKeys.audit, { events: [] });
		vi.stubGlobal(
			"fetch",
			vi
				.fn()
				.mockResolvedValueOnce(jsonResponse({ error: "unauthorized" }, 401)),
		);

		const onUnauthorized = vi.fn();
		setUnauthorizedHandler(onUnauthorized);

		await expect(api("GET", "/admin/plans")).rejects.toThrow();
		expect(onUnauthorized).toHaveBeenCalledTimes(1);
		expect(qc.getQueryData(queryKeys.audit)).toBeUndefined();
	});
});
