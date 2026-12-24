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
import { Select } from "@/shared/ui/ui.tsx";

interface AuditSearchResponse {
	events?: AuditEvent[];
	total?: number;
	limit?: number;
	offset?: number;
}

interface AuditSearchSnapshot {
	query: Record<AuditField, string>;
	since?: string;
	hidePre: boolean;
	page: number;
	pageSize: number;
}

const DEFAULT_PAGE_SIZE = 50;
const pageSizeOptions = [20, 50, 100, 200].map((n) => ({
	value: String(n),
	label: `${n} 条/页`,
}));

function buildAuditPath(s: AuditSearchSnapshot): string {
	const params = new URLSearchParams();
	for (const [key, value] of Object.entries(s.query)) {
		if (value.trim()) params.set(key, value.trim());
	}
	if (s.since) params.set("since", s.since);
	params.set("limit", String(s.pageSize));
	if (s.page > 1) {
		params.set("offset", String((s.page - 1) * s.pageSize));
	}
	if (s.hidePre) params.set("hidePre", "true");
	return "/admin/audit?" + params;
}

function buildPageItems(
	current: number,
	totalPages: number,
): (number | "left" | "right")[] {
	if (totalPages <= 7) {
		return Array.from({ length: totalPages }, (_, i) => i + 1);
	}
	const items: (number | "left" | "right")[] = [1];
	const left = Math.max(2, current - 1);
	const right = Math.min(totalPages - 1, current + 1);
	if (left > 2) items.push("left");
	for (let p = left; p <= right; p++) items.push(p);
	if (right < totalPages - 1) items.push("right");
	items.push(totalPages);
	return items;
}

export function Audit() {
	const { guard, copy } = useFeedback();
	const [filters, dispatch] = useReducer(
		auditFilterReducer,
		initialAuditFilterState,
	);
	const [activeSearch, setActiveSearch] = useState<AuditSearchSnapshot>(() => ({
		query: initialAuditFilterState.query,
		hidePre: initialAuditFilterState.hidePre,
		page: 1,
		pageSize: DEFAULT_PAGE_SIZE,
	}));
	const path = useMemo(() => buildAuditPath(activeSearch), [activeSearch]);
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
		queryFn: ({ signal }) => get<AuditSearchResponse>(path, { signal }),
		placeholderData: keepPreviousData,
	});

	useEffect(() => {
		if (data && !isPlaceholderData && !isError) setLastSuccessfulPath(path);
	}, [data, isError, isPlaceholderData, path]);

	const previous =
		isError && lastSuccessfulPath
			? queryClient.getQueryData<AuditSearchResponse>([
					...queryKeys.audit,
					lastSuccessfulPath,
				])
			: undefined;
	const visibleData = data ?? previous;

	const search = (
		override?: Partial<Record<AuditField, string>>,
		overrideWindow?: string,
		overrideHidePre?: boolean,
	) =>
		void guard(async () => {
			const q = { ...filters.query, ...override };
			const w = overrideWindow ?? filters.windowMin;
			const nextSnapshot: AuditSearchSnapshot = {
				query: q,
				since: w
					? new Date(Date.now() - Number(w) * 60_000).toISOString()
					: undefined,
				hidePre: overrideHidePre ?? filters.hidePre,
				page: 1,
				pageSize: activeSearch.pageSize,
			};
			const next = buildAuditPath(nextSnapshot);
			if (path === next) await refetch();
			else setActiveSearch(nextSnapshot);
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
			"downstream_error",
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

	const total = visibleData?.total ?? shown.length;
	const totalPages = Math.max(1, Math.ceil(total / activeSearch.pageSize));
	const start =
		total === 0 || shown.length === 0
			? 0
			: (activeSearch.page - 1) * activeSearch.pageSize + 1;
	const end =
		total === 0 || shown.length === 0
			? 0
			: Math.min(
					(activeSearch.page - 1) * activeSearch.pageSize + shown.length,
					total,
				);
	const pageItems = buildPageItems(activeSearch.page, totalPages);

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
				onToggleHidePre={(nextHidePre) =>
					search(undefined, undefined, nextHidePre)
				}
				onReset={() => {
					dispatch({ type: "reset" });
					setActiveSearch({
						query: initialAuditFilterState.query,
						hidePre: initialAuditFilterState.hidePre,
						page: 1,
						pageSize: activeSearch.pageSize,
					});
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
			{visibleData && (total > 0 || activeSearch.page > 1) && (
				<nav className="audit-pagination" aria-label="审计日志分页">
					<span className="audit-page-info tabular">
						{start > 0
							? `共 ${total} 条 · 第 ${start}–${end} 条`
							: `共 ${total} 条 · 第 ${activeSearch.page} 页`}
					</span>
					<div className="audit-page-controls">
						<div className="audit-page-size">
							<Select
								label="每页条数"
								value={String(activeSearch.pageSize)}
								options={pageSizeOptions}
								onChange={(value) =>
									setActiveSearch((prev) => ({
										...prev,
										page: 1,
										pageSize: Number(value),
									}))
								}
							/>
						</div>
						<button
							type="button"
							className="audit-page-btn"
							disabled={busy || activeSearch.page <= 1}
							onClick={() =>
								setActiveSearch((prev) => ({
									...prev,
									page: Math.max(1, prev.page - 1),
								}))
							}
						>
							上一页
						</button>
						{pageItems.map((item) =>
							typeof item === "string" ? (
								<span key={`ellipsis-${item}`} className="audit-page-ellipsis">
									…
								</span>
							) : (
								<button
									key={item}
									type="button"
									className={
										"audit-page-btn" +
										(item === activeSearch.page ? " active" : "")
									}
									aria-current={item === activeSearch.page ? "page" : undefined}
									disabled={busy}
									onClick={() =>
										setActiveSearch((prev) => ({ ...prev, page: item }))
									}
								>
									{item}
								</button>
							),
						)}
						<button
							type="button"
							className="audit-page-btn"
							disabled={busy || activeSearch.page >= totalPages}
							onClick={() =>
								setActiveSearch((prev) => ({ ...prev, page: prev.page + 1 }))
							}
						>
							下一页
						</button>
					</div>
				</nav>
			)}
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
