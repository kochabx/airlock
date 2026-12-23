import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { API, approvalsLimit, get } from "@/shared/api/client.ts";
import { eventStream } from "@/shared/lib/eventStream.ts";
import type { Grant, Plan, ToolReview } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";

export type PendingKind =
	| "plans"
	| "grants"
	| "exports"
	| "upstreams"
	| "governance"
	| "sync";

// usePendingCounts keeps the sidebar badges: plans waiting for approval,
// JIT windows waiting for approval and tool versions waiting for review.
// GET /events pushes which kind changed and only that list is refetched;
// everything is refetched on load, on every (re)connect and when the tab
// comes back to the foreground. There is no polling.
export function usePendingCounts(
	plansAllowed: boolean,
	exportsAllowed: boolean,
	grantsAllowed: boolean,
	syncAllowed: boolean,
) {
	const queryClient = useQueryClient();
	const plansKey = [...queryKeys.approvals, "badge"];
	const exportsKey = [...queryKeys.exports, "badge"];
	const grantsKey = [...queryKeys.grants, "badge"];
	const { data: plans = 0 } = useQuery({
		queryKey: plansKey,
		enabled: plansAllowed,
		queryFn: async ({ signal }) =>
			(await get<{ plans?: Plan[] }>(API.pendingApprovals, { signal })).plans
				?.length ?? 0,
	});
	const { data: exports = 0 } = useQuery({
		queryKey: exportsKey,
		enabled: exportsAllowed,
		queryFn: async ({ signal }) =>
			(await get<{ reviews?: ToolReview[] }>(API.pendingExports, { signal }))
				.reviews?.length ?? 0,
	});
	const { data: grantDeadlines = [] } = useQuery({
		queryKey: grantsKey,
		enabled: grantsAllowed,
		queryFn: async ({ signal }) =>
			pendingDeadlines(
				(await get<{ grants?: Grant[] }>(API.grants, { signal })).grants ?? [],
			),
	});
	const [now, setNow] = useState(() => Date.now());
	useEffect(() => {
		const reviewAllowed = plansAllowed || exportsAllowed || grantsAllowed;
		if (!reviewAllowed && !syncAllowed) return;
		const refresh = (kind: PendingKind) => {
			const keys: Record<PendingKind, readonly (readonly unknown[])[]> = {
				plans: [queryKeys.approvals],
				grants: [queryKeys.grants],
				exports: [queryKeys.exports],
				upstreams: [queryKeys.upstreams],
				governance: [queryKeys.governance],
				sync: [
					queryKeys.status,
					queryKeys.upstreams,
					queryKeys.governance,
					queryKeys.exportRules,
					queryKeys.registry,
				],
			};
			for (const queryKey of keys[kind] ?? []) {
				void queryClient.invalidateQueries({ queryKey });
			}
		};
		const refreshAll = () => {
			if (plansAllowed) refresh("plans");
			if (exportsAllowed) refresh("exports");
			if (grantsAllowed) refresh("grants");
			if (syncAllowed) refresh("sync");
		};
		let opened = false;
		const close = eventStream(
			reviewAllowed ? "/events" : "/events?scope=sync",
			(source) => {
				source.addEventListener("pending", (event) =>
					refresh((event as MessageEvent<PendingKind>).data),
				);
			},
			() => {
				if (opened) refreshAll();
				else if (syncAllowed) refresh("sync");
				opened = true;
			},
			() => undefined,
		);
		const onVisible = () => {
			if (document.visibilityState === "visible") refreshAll();
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			close?.();
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, [queryClient, plansAllowed, exportsAllowed, grantsAllowed, syncAllowed]);

	// One timer to the next request deadline, not a poll.
	const grants = grantDeadlines.filter((t) => t > now).length;
	useEffect(() => {
		const next = Math.min(...grantDeadlines.filter((t) => t > now));
		if (!Number.isFinite(next)) return;
		const id = window.setTimeout(
			() => setNow(Date.now()),
			Math.min(next - Date.now() + 50, 2 ** 31 - 1),
		);
		return () => window.clearTimeout(id);
	}, [grantDeadlines, now]);

	const setGrants = useCallback(
		(list: Grant[]) => {
			setNow(Date.now());
			queryClient.setQueryData(
				[...queryKeys.grants, "badge"],
				pendingDeadlines(list),
			);
		},
		[queryClient],
	);
	const setExports = useCallback(
		(count: number) => {
			queryClient.setQueryData([...queryKeys.exports, "badge"], count);
		},
		[queryClient],
	);
	return {
		plans,
		plansAtLimit: plans >= approvalsLimit,
		exports,
		grants,
		setExports,
		setGrants,
	};
}

function pendingDeadlines(list: Grant[]): number[] {
	return list
		.filter((g) => g.state === "pending")
		.map((g) => Date.parse(g.expires));
}
