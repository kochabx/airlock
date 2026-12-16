import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { API, approvalsLimit, get } from "./api.ts";
import { emitPending, type PendingKind } from "./pending.ts";
import { queryKeys } from "./query.ts";
import type { Grant, Plan, ToolReview } from "./types.ts";

// usePendingCounts keeps the sidebar badges: plans waiting for approval,
// JIT windows waiting for approval and tool versions waiting for review.
// GET /events pushes which kind changed and only that list is refetched;
// everything is refetched on load, on every (re)connect and when the tab
// comes back to the foreground. There is no polling.
const streamRetryMin = 3000;
const streamRetryMax = 60000;

export function usePendingCounts(
	plansAllowed: boolean,
	exportsAllowed: boolean,
	grantsAllowed: boolean,
	syncAllowed: boolean,
) {
	const queryClient = useQueryClient();
	const [plans, setPlanCount] = useState(0);
	const [exports, setExports] = useState(0);
	// Pending JIT requests lapse at their deadline without any write, so keep
	// the deadlines and count the ones still ahead.
	const [grantDeadlines, setGrantDeadlines] = useState<number[]>([]);
	const [now, setNow] = useState(() => Date.now());

	const refetch = useCallback(
		(kind: PendingKind) => {
			if (kind === "plans" && plansAllowed) {
				void queryClient.invalidateQueries({ queryKey: queryKeys.approvals });
				get<{ plans?: Plan[] }>(API.pendingApprovals)
					.then((d) => setPlanCount((d.plans ?? []).length))
					.catch(() => undefined);
			}
			if (kind === "exports" && exportsAllowed) {
				void queryClient.invalidateQueries({ queryKey: queryKeys.exports });
				get<{ reviews?: ToolReview[] }>(API.pendingExports)
					.then((d) => setExports((d.reviews ?? []).length))
					.catch(() => undefined);
			}
			if (kind === "grants" && grantsAllowed) {
				void queryClient.invalidateQueries({ queryKey: queryKeys.grants });
				get<{ grants?: Grant[] }>(API.grants)
					.then((d) => setGrantDeadlines(pendingDeadlines(d.grants ?? [])))
					.catch(() => undefined);
			}
			if (kind === "sync") {
				void queryClient.invalidateQueries({ queryKey: queryKeys.status });
			}
		},
		[plansAllowed, exportsAllowed, grantsAllowed, queryClient],
	);
	// refetchAll refreshes the badges; lists too when changes may have been
	// missed (a reconnect, the tab returning), not on the first connect,
	// where each list has just loaded itself.
	const refetchAll = useCallback(
		(lists: boolean) => {
			for (const k of ["plans", "grants", "exports"] as const) {
				refetch(k);
				if (lists) emitPending(k);
			}
		},
		[refetch],
	);

	useEffect(() => {
		const reviewAllowed = plansAllowed || exportsAllowed || grantsAllowed;
		if ((!reviewAllowed && !syncAllowed) || typeof EventSource === "undefined")
			return;
		// The browser retries a dropped stream by itself, but gives up for good
		// on any non-200 answer (a 502 while the gateway restarts, a 401, a
		// 429); reconnect those ourselves with backoff. Every open refetches all.
		let source: EventSource | undefined;
		let retry: number | undefined;
		let delay = streamRetryMin;
		let opened = false;
		const connect = () => {
			source = new EventSource(
				reviewAllowed ? "/events" : "/events?scope=sync",
				{ withCredentials: true },
			);
			source.onopen = () => {
				delay = streamRetryMin;
				if (opened) refetchAll(true);
				if (syncAllowed) emitPending("sync");
				opened = true;
			};
			source.onerror = () => {
				if (source?.readyState !== EventSource.CLOSED) return;
				retry = window.setTimeout(connect, delay);
				delay = Math.min(delay * 2, streamRetryMax);
			};
			source.addEventListener("pending", (e) => {
				const kind = (e as MessageEvent<string>).data as PendingKind;
				refetch(kind);
				// Mounted lists of that kind refresh themselves too.
				emitPending(kind);
			});
		};
		refetchAll(false);
		connect();
		const onVisible = () => {
			if (document.visibilityState !== "visible") return;
			refetchAll(true);
			if (syncAllowed) emitPending("sync");
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			source?.close();
			window.clearTimeout(retry);
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, [
		refetch,
		refetchAll,
		plansAllowed,
		exportsAllowed,
		grantsAllowed,
		syncAllowed,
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

	const setGrants = useCallback((list: Grant[]) => {
		setNow(Date.now());
		setGrantDeadlines(pendingDeadlines(list));
	}, []);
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
