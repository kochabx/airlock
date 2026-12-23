import {
	keepPreviousData,
	useQuery,
	useQueryClient,
} from "@tanstack/react-query";
import { useEffect, useMemo, useReducer, useState } from "react";
import { AuditDetailDrawer } from "@/features/audit/AuditDetailDrawer.tsx";
import {
	AuditFilters,
	auditFilterReducer,
	initialAuditFilterState,
} from "@/features/audit/AuditFilters.tsx";
import { AuditTable } from "@/features/audit/AuditTable.tsx";
import { type AuditField, isPreRecord } from "@/features/audit/auditUtils.tsx";
import { API, get } from "@/shared/api/client.ts";
import { byNewest, label } from "@/shared/lib/format.ts";
import type { AuditEvent, RegistryView } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import type { SuggestOption } from "@/shared/ui/SuggestInput.tsx";

export function Audit() {
	const { guard, copy } = useFeedback();
	const [filters, dispatch] = useReducer(
		auditFilterReducer,
		initialAuditFilterState,
	);
	const [path, setPath] = useState<string>(API.auditRecent);
	const queryClient = useQueryClient();
	const [selectedKey, setSelectedKey] = useState<string | null>(null);
	const [lastSuccessfulPath, setLastSuccessfulPath] = useState<string | null>(
		null,
	);

	const {
		data,
		isFetching: busy,
		isError,
		isPlaceholderData,
		refetch,
	} = useConsoleQuery({
		queryKey: [...queryKeys.audit, path],
		queryFn: ({ signal }) => get<{ events?: AuditEvent[] }>(path, { signal }),
		placeholderData: keepPreviousData,
	});

	useEffect(() => {
		if (data && !isPlaceholderData && !isError) setLastSuccessfulPath(path);
	}, [data, isError, isPlaceholderData, path]);

	const previous =
		isError && lastSuccessfulPath
			? queryClient.getQueryData<{ events?: AuditEvent[] }>([
					...queryKeys.audit,
					lastSuccessfulPath,
				])
			: undefined;
	const visibleData = data ?? previous;

	const search = (
		override?: Partial<Record<AuditField, string>>,
		overrideWindow?: string,
	) =>
		void guard(async () => {
			const q = { ...filters.query, ...override };
			const w = overrideWindow ?? filters.windowMin;
			const params = new URLSearchParams();
			for (const [key, value] of Object.entries(q)) {
				if (value.trim()) params.set(key, value.trim());
			}
			if (w) {
				params.set(
					"since",
					new Date(Date.now() - Number(w) * 60_000).toISOString(),
				);
			}
			if (filters.limit.trim()) {
				const n = Number(filters.limit.trim());
				if (!Number.isInteger(n) || n < 1 || n > 500)
					throw new Error("条数需为 1 到 500 之间的整数");
				params.set("limit", String(n));
			}
			const next = params.size ? "/admin/audit?" + params : "/admin/audit";
			if (path === next) await refetch();
			else setPath(next);
		});

	const shown = byNewest(visibleData?.events ?? [], (e) => e.time).filter(
		(e) => !filters.hidePre || !isPreRecord(e.result),
	);
	const { data: registryData } = useQuery({
		queryKey: queryKeys.registry,
		queryFn: ({ signal }) => get<RegistryView>(API.registry, { signal }),
		retry: false,
	});
	const suggestions = useMemo(() => {
		const events = visibleData?.events ?? [];
		const dedup = (options: SuggestOption[]) => {
			const seen = new Map<string, SuggestOption>();
			for (const o of options) {
				if (!o.value) continue;
				const prev = seen.get(o.value);
				if (!prev || (!prev.hint && o.hint)) seen.set(o.value, o);
			}
			return [...seen.values()];
		};
		const outcomes = [
			"ok",
			"rejected",
			"error",
			"planned",
			"plan.create",
			"plan.approve",
			"plan.reject",
			"plan.break_glass",
			"plan.resolve",
			"grant.request",
			"grant.approve",
			"grant.revoke",
			"role.upsert",
			"role.delete",
			"upstream.upsert",
			"upstream.delete",
		];
		return {
			traceId: dedup(
				events
					.filter((e) => e.trace_id)
					.map((e) => ({
						value: e.trace_id ?? "",
						hint: [e.principal, e.tool].filter(Boolean).join(" · "),
					})),
			),
			tool: dedup([
				...(registryData?.tools ?? []).map((t) => ({
					value: t.name,
					hint: t.upstream,
				})),
				...events.filter((e) => e.tool).map((e) => ({ value: e.tool ?? "" })),
			]),
			subject: dedup(
				events
					.filter((e) => Boolean(e.principal))
					.map((e) => ({ value: String(e.principal ?? "") })),
			),
			outcome: dedup([
				...events
					.filter((e) => e.result)
					.map((e) => ({
						value: e.result ?? "",
						hint: label(e.result ?? "") || undefined,
					})),
				...outcomes.map((v) => ({ value: v, hint: label(v) || undefined })),
			]),
			planId: dedup(
				events
					.filter((e) => e.plan_id)
					.map((e) => ({ value: e.plan_id ?? "", hint: e.tool })),
			),
		} satisfies Record<AuditField, SuggestOption[]>;
	}, [registryData, visibleData]);

	const rowKeys = new Map<AuditEvent, string>();
	const seenKeys = new Map<string, number>();
	for (const e of shown) {
		const base = `${e.time ?? ""}|${e.trace_id ?? ""}|${e.tool ?? ""}|${e.result ?? ""}`;
		const n = (seenKeys.get(base) ?? 0) + 1;
		seenKeys.set(base, n);
		rowKeys.set(e, `${base}#${n}`);
	}
	const selected = shown.find((event) => rowKeys.get(event) === selectedKey);

	return (
		<section className="tab audit-tab">
			<div className="editorial-header">
				<div>
					<h1 className="editorial-title">审计检索</h1>
				</div>
			</div>
			<AuditFilters
				state={filters}
				suggestions={suggestions}
				busy={busy}
				onDispatch={dispatch}
				onSearch={search}
				onReset={() => {
					dispatch({ type: "reset" });
					setPath(API.auditRecent);
				}}
			/>
			{isError && visibleData && (
				<p role="status" className="dim">
					检索失败，仍显示上次结果。
				</p>
			)}
			<AuditTable
				shown={shown}
				rowKeys={rowKeys}
				selected={selected}
				busy={busy}
				isError={isError}
				hasData={Boolean(visibleData)}
				onSelect={setSelectedKey}
				onTraceSearch={(traceId) => {
					dispatch({ type: "setField", field: "traceId", value: traceId });
					search({ traceId });
				}}
			/>
			{selected && (
				<AuditDetailDrawer
					event={selected}
					onClose={() => setSelectedKey(null)}
					onCopy={(text) => void copy(text)}
				/>
			)}
		</section>
	);
}
