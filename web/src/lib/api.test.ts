import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	api,
	clearCache,
	get,
	invalidate,
	isAbort,
	maxCacheEntries,
	peek,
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

	it("propagates AbortSignal in api() and rejects aborted get() callers without killing shared fetch", async () => {
		let resolveFetch!: (r: Response) => void;
		const fetchMock = vi.fn().mockImplementation(
			() =>
				new Promise<Response>((resolve) => {
					resolveFetch = resolve;
				}),
		);
		vi.stubGlobal("fetch", fetchMock);

		const ac1 = new AbortController();
		const p1 = get<{ ok: boolean }>("/items/1", { signal: ac1.signal });
		const p2 = get<{ ok: boolean }>("/items/1");

		ac1.abort();
		await expect(p1).rejects.toSatisfy(isAbort);

		resolveFetch(jsonResponse({ ok: true }));
		await expect(p2).resolves.toEqual({ ok: true });
		expect(peek<{ ok: boolean }>("/items/1")).toEqual({ ok: true });
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it("clears cache on 401 and prevents stale in-flight requests from backfilling cache", async () => {
		let resolveSlow!: (r: Response) => void;
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(jsonResponse({ secret: "user-a" }))
			.mockImplementationOnce(
				() =>
					new Promise<Response>((resolve) => {
						resolveSlow = resolve;
					}),
			)
			.mockResolvedValueOnce(jsonResponse({ error: "unauthorized" }, 401));
		vi.stubGlobal("fetch", fetchMock);

		const onUnauthorized = vi.fn();
		setUnauthorizedHandler(onUnauthorized);

		await expect(get("/admin/audit?a=1")).resolves.toEqual({
			secret: "user-a",
		});
		expect(peek("/admin/audit?a=1")).toEqual({ secret: "user-a" });

		// Start an in-flight GET before 401 happens.
		const slow = get("/admin/audit?a=2");

		// Trigger 401 on a non-auth endpoint -> clears cache + bumps generation.
		await expect(api("GET", "/admin/plans")).rejects.toThrow();
		expect(onUnauthorized).toHaveBeenCalledTimes(1);
		expect(peek("/admin/audit?a=1")).toBeNull();

		// Old in-flight request resolves later, but must NOT backfill cache.
		resolveSlow(jsonResponse({ secret: "stale-user-a" }));
		await expect(slow).resolves.toEqual({ secret: "stale-user-a" });
		expect(peek("/admin/audit?a=2")).toBeNull();
	});

	it("evicts least-recently-used entries beyond maxCacheEntries and invalidates prefix on writes", async () => {
		const fetchMock = vi
			.fn()
			.mockImplementation((url: string) =>
				Promise.resolve(jsonResponse({ url })),
			);
		vi.stubGlobal("fetch", fetchMock);

		for (let i = 0; i < maxCacheEntries; i++) {
			await get(`/approvals?i=${i}`);
		}
		// Touch entry 0 so entry 1 becomes LRU.
		expect(peek(`/approvals?i=0`)).toEqual({ url: `/approvals?i=0` });

		// Adding one more evicts entry 1, keeping entry 0.
		await get(`/approvals?i=${maxCacheEntries}`);
		expect(peek(`/approvals?i=1`)).toBeNull();
		expect(peek(`/approvals?i=0`)).toEqual({ url: `/approvals?i=0` });

		// A POST to /approvals/... invalidates cached /approvals* entries.
		await api("POST", "/approvals/p1/approve", {});
		expect(peek(`/approvals?i=0`)).toBeNull();
		expect(peek(`/approvals?i=${maxCacheEntries}`)).toBeNull();
	});

	it("does not let an invalidated request overwrite a newer cached response", async () => {
		let resolveOld!: (response: Response) => void;
		const fetchMock = vi.fn()
			.mockImplementationOnce(() => new Promise<Response>((resolve) => {
				resolveOld = resolve;
			}))
			.mockResolvedValueOnce(jsonResponse({ version: 2 }));
		vi.stubGlobal("fetch", fetchMock);

		const old = get("/admin/upstreams");
		invalidate("/admin/upstreams");
		await expect(get("/admin/upstreams")).resolves.toEqual({ version: 2 });

		resolveOld(jsonResponse({ version: 1 }));
		await old;
		expect(peek("/admin/upstreams")).toEqual({ version: 2 });
	});

	it("invalidates cached role views after edits and clears them on session end", async () => {
		vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({})));
		queryClient.setQueryData(queryKeys.roles, { roles: [] });
		queryClient.setQueryData(queryKeys.registry, { tools: [] });

		await api("PUT", "/admin/roles/readonly", {});
		expect(queryClient.getQueryState(queryKeys.roles)?.isInvalidated).toBe(true);
		expect(queryClient.getQueryState(queryKeys.registry)?.isInvalidated).toBe(true);

		clearCache();
		expect(queryClient.getQueryData(queryKeys.roles)).toBeUndefined();
		expect(queryClient.getQueryData(queryKeys.registry)).toBeUndefined();
	});
});
