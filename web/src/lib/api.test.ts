import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	api,
	clearCache,
	get,
	isAbort,
	setUnauthorizedHandler,
} from "./api.ts";
import { queryClient, queryKeys } from "./query.ts";

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

describe("api client", () => {
	beforeEach(() => {
		clearCache();
		setUnauthorizedHandler(null);
	});

	afterEach(() => {
		vi.restoreAllMocks();
		setUnauthorizedHandler(null);
		clearCache();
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
		queryClient.setQueryData(queryKeys.audit, { events: [] });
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
		expect(queryClient.getQueryData(queryKeys.audit)).toBeUndefined();
	});

	it("invalidates cached role views after edits and clears them on session end", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({})));
		queryClient.setQueryData(queryKeys.roles, { roles: [] });
		queryClient.setQueryData(queryKeys.registry, { tools: [] });

		await api("PUT", "/admin/roles/readonly", {});
		expect(queryClient.getQueryState(queryKeys.roles)?.isInvalidated).toBe(
			true,
		);
		expect(queryClient.getQueryState(queryKeys.registry)?.isInvalidated).toBe(
			true,
		);

		clearCache();
		expect(queryClient.getQueryData(queryKeys.roles)).toBeUndefined();
	});
});
