import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { API, approvalsLimit, get } from "@/shared/api/client.ts";
import { eventStream } from "@/shared/lib/eventStream.ts";
import type {
	GatewayStatus,
	Grant,
	Plan,
	ToolRecord,
} from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";

export type PendingKind =
	| "plans"
	| "grants"
	| "capabilities"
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
	includeStatus = false,
) {
	const queryClient = useQueryClient();
	const [statusStreamFailed, setStatusStreamFailed] = useState(false);

	useEffect(() => {
		if (!includeStatus) setStatusStreamFailed(false);
	}, [includeStatus]);
	const plansKey = [...queryKeys.approvals, "badge"];
	const registryPendingKey = [...queryKeys.adminTools, "badge"];
	const grantsKey = [...queryKeys.grants, "badge"];
	const { data: plans = 0 } = useQuery({
		queryKey: plansKey,
		enabled: plansAllowed,
		queryFn: async ({ signal }) =>
			(await get<{ plans?: Plan[] }>(API.pendingApprovals, { signal })).plans
				?.length ?? 0,
	});
	const { data: exports = 0 } = useQuery({
		queryKey: registryPendingKey,
		enabled: exportsAllowed,
		queryFn: async ({ signal }) => {
			const res = await get<{ tools?: ToolRecord[] }>(API.adminTools, {
				signal,
			});
			return (
				res.tools?.filter(
					(t) => t.state === "discovered" || t.state === "drifted",
				).length ?? 0
			);
		},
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
		const topics: string[] = [];
		if (reviewAllowed) topics.push("pending");
		else if (syncAllowed) topics.push("sync");
		if (includeStatus) topics.push("status");
		if (!topics.length) return;
		const url =
			topics.length === 1 && topics[0] === "pending"
				? API.events
				: `${API.events}?topics=${topics.join(",")}`;
		const refresh = (kind: PendingKind) => {
			const keys: Record<PendingKind, readonly (readonly unknown[])[]> = {
				plans: [queryKeys.approvals],
				grants: [queryKeys.grants],
				capabilities: [queryKeys.adminTools, queryKeys.tools],
				upstreams: [queryKeys.upstreams],
				governance: [queryKeys.governance],
				sync: [
					queryKeys.status,
					queryKeys.upstreams,
					queryKeys.governance,
					queryKeys.adminTools,
					queryKeys.tools,
				],
			};
			for (const queryKey of keys[kind] ?? []) {
				void queryClient.invalidateQueries({ queryKey });
			}
		};
		const refreshAll = () => {
			if (plansAllowed) refresh("plans");
			if (exportsAllowed) refresh("capabilities");
			if (grantsAllowed) refresh("grants");
			if (syncAllowed) refresh("sync");
		};
		let opened = false;
		const close = eventStream(
			url,
			(source) => {
				if (reviewAllowed || syncAllowed) {
					source.addEventListener("pending", (event) =>
						refresh((event as MessageEvent<PendingKind>).data),
					);
				}
				if (includeStatus) {
					source.addEventListener("status", (event) => {
						try {
							const data = JSON.parse(
								(event as MessageEvent<string>).data,
							) as GatewayStatus;
							queryClient.setQueryData(queryKeys.status, data);
						} catch {
							// Ignore malformed frames.
						}
					});
				}
			},
			() => {
				if (includeStatus) setStatusStreamFailed(false);
				if (opened) refreshAll();
				else if (syncAllowed) refresh("sync");
				opened = true;
			},
			() => {
				if (includeStatus) setStatusStreamFailed(true);
			},
		);
		const onVisible = () => {
			if (document.visibilityState === "visible") refreshAll();
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			close?.();
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, [
		queryClient,
		plansAllowed,
		exportsAllowed,
		grantsAllowed,
		syncAllowed,
		includeStatus,
	]);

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
			queryClient.setQueryData([...queryKeys.adminTools, "badge"], count);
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
		statusStreamActive: includeStatus && typeof EventSource !== "undefined",
		statusStreamFailed,
	};
}

function pendingDeadlines(list: Grant[]): number[] {
	return list
		.filter((g) => g.state === "pending")
		.map((g) => Date.parse(g.expires));
}
