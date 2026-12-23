import {
	keepPreviousData,
	useQuery,
	useQueryClient,
} from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import {
	SuggestInput,
	type SuggestOption,
} from "../components/SuggestInput.tsx";
import {
	Badge,
	EmptyRow,
	Icon,
	icons,
	Select,
	SkeletonRows,
	Tags,
	Tooltip,
} from "../components/ui.tsx";
import { API, get } from "../lib/api.ts";
import { byNewest, fmtTime, isIntent, label } from "../lib/format.ts";
import { queryKeys } from "../lib/query.ts";
import type { AuditEvent, RegistryView } from "../lib/types.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";

// Audit search, newest first.

const fields = [
	["tool", "工具", "k8s.pods_list"],
	["subject", "主体", "sre-agent"],
	["outcome", "结果", "rejected"],
	["traceId", "traceId", "任意"],
	["planId", "计划 ID", "计划 ID"],
] as const;
type Field = (typeof fields)[number][0];

// Pre-records are written before the action they describe happens: intents
// (the outcome is a later event with the same traceId) and planned writes
// (the call only created a plan). They are shown apart from real results.
const preLabels: Record<string, string> = { planned: "已提交审批" };
const isPreRecord = (result = "") => isIntent(result) || result in preLabels;

function Result({ result }: { result?: string }) {
	if (!result) return <span className="dim">—</span>;
	if (!isPreRecord(result)) {
		return <Badge value={result} />;
	}
	const title =
		result in preLabels
			? "调用只创建了待审批的计划（" +
				result +
				"），没有执行；实际执行见之后的 gateway.execute_plan 事件"
			: "操作执行前写入的审计记录（" +
				result +
				"）；结果见同一 traceId 的后续事件，双击该行可按 traceId 检索";
	return (
		<Tooltip content={title}>
			<span className="intent-note">
				{"事前记录 · " + (preLabels[result] || label(result) || result)}
			</span>
		</Tooltip>
	);
}

const timeWindowOptions = [
	{ value: "", label: "全部时间" },
	{ value: "15", label: "最近 15 分钟" },
	{ value: "60", label: "最近 1 小时" },
	{ value: "1440", label: "最近 24 小时" },
	{ value: "10080", label: "最近 7 天" },
];

const fmtMS = (ms?: number) =>
	!ms ? "—" : ms >= 1000 ? (ms / 1000).toFixed(2) + " s" : ms + " ms";

export function Audit() {
	const { guard, copy } = useFeedback();
	const [query, setQuery] = useState<Record<Field, string>>({
		traceId: "",
		tool: "",
		subject: "",
		outcome: "",
		planId: "",
	});
	const [windowMin, setWindowMin] = useState("");
	const [limit, setLimit] = useState("50");
	const [hidePre, setHidePre] = useState(true);
	const [showAdvanced, setShowAdvanced] = useState(false);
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
		override?: Partial<Record<Field, string>>,
		overrideWindow?: string,
	) =>
		guard(async () => {
			const q = { ...query, ...override };
			const win = overrideWindow ?? windowMin;
			const params = new URLSearchParams();
			for (const [key, value] of Object.entries(q)) {
				if (value.trim()) params.set(key, value.trim());
			}
			if (win)
				params.set(
					"since",
					new Date(Date.now() - Number(win) * 60_000).toISOString(),
				);
			if (limit.trim()) {
				const n = Number(limit.trim());
				if (!Number.isInteger(n) || n < 1 || n > 500)
					throw new Error("条数需为 1 到 500 之间的整数");
				params.set("limit", String(n));
			}
			const next = params.size ? "/admin/audit?" + params : "/admin/audit";
			if (path === next) await refetch();
			else setPath(next);
		});

	const shown = byNewest(visibleData?.events ?? [], (e) => e.time).filter(
		(e) => !hidePre || !isPreRecord(e.result),
	);
	const { data: registryData } = useQuery({
		queryKey: queryKeys.registry,
		queryFn: ({ signal }) => get<RegistryView>(API.registry, { signal }),
		retry: false,
	});
	const suggestions = useMemo(() => {
		const events = visibleData?.events ?? [];
		const dedup = (items: SuggestOption[]): SuggestOption[] => {
			const seen = new Set<string>();
			return items.filter((item) => {
				if (!item.value || seen.has(item.value)) return false;
				seen.add(item.value);
				return true;
			});
		};
		const outcomes = [
			"success",
			"rejected",
			"error",
			"downstream_error",
			"rate_limited",
			"loop_blocked",
			"planned",
			"circuit_open",
			"schema_paused",
			"injection_withheld",
			"dlp_withheld",
			"hook_rejected",
			"audit_failed",
			"signed_in",
			"totp_enrolled",
			"totp_rejected",
			"first_factor_ok",
			"password_rejected",
			"account_disabled",
			"sso_rejected",
			"revoked",
			"role.create",
			"role.update",
			"role.delete",
			"upstream.create",
			"upstream.update",
			"upstream.upgrade",
			"upstream.rollback",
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
		} satisfies Record<Field, SuggestOption[]>;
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
	const resetFilters = () => {
		const empty: Record<Field, string> = {
			traceId: "",
			tool: "",
			subject: "",
			outcome: "",
			planId: "",
		};
		setQuery(empty);
		setWindowMin("");
		setLimit("50");
		setHidePre(true);
		setPath(API.auditRecent);
	};

	return (
		<section className="tab audit-tab">
			<div className="editorial-header">
				<div>
					<h1 className="editorial-title">审计检索</h1>
				</div>
			</div>
			<form
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					void search();
				}}
			>
				<div className="audit-command-bar">
					<div className="audit-search-group">
						<Icon d={icons.search} className="audit-search-icon" />
						<SuggestInput
							id="audit-tool"
							placeholder="k8s.pods_list"
							maxLength={128}
							value={query.tool}
							suggestions={suggestions.tool}
							onChange={(next) => setQuery({ ...query, tool: next })}
						/>
					</div>
					<div className="audit-bar-right">
						<div className="audit-time-select">
							<Select
								label="时间范围"
								value={windowMin}
								options={timeWindowOptions}
								onChange={(v) => {
									setWindowMin(v);
									void search(undefined, v);
								}}
							/>
						</div>
						<button
							type="button"
							className={"audit-adv-btn" + (showAdvanced ? " active" : "")}
							aria-expanded={showAdvanced}
							onClick={() => setShowAdvanced((v) => !v)}
						>
							{showAdvanced ? "收起筛选" : "高级筛选"}
						</button>
						<button
							type="submit"
							className="audit-search-submit"
							disabled={busy}
							aria-busy={busy}
						>
							检索
						</button>
					</div>
				</div>
				{showAdvanced && (
					<div
						className="floating-card audit-filters"
						style={{ marginBottom: 16 }}
					>
						{fields
							.filter(([key]) => key !== "tool")
							.map(([key, text, placeholder]) => (
								<div key={key} className="field">
									<label htmlFor={`audit-${key}`}>{text}</label>
									<SuggestInput
										id={`audit-${key}`}
										placeholder={placeholder}
										maxLength={128}
										value={query[key]}
										suggestions={suggestions[key]}
										onChange={(next) => setQuery({ ...query, [key]: next })}
									/>
								</div>
							))}
						<label className="field narrow">
							<span>条数</span>
							<input
								type="number"
								min={1}
								max={500}
								value={limit}
								onChange={(e) => setLimit(e.target.value)}
							/>
						</label>
						<div className="audit-filter-actions">
							<Tooltip
								content={
									hidePre ? "已隐藏事前记录（点击显示）" : "隐藏事前记录"
								}
							>
								<button
									type="button"
									className={
										hidePre ? "audit-icon-toggle active" : "audit-icon-toggle"
									}
									aria-label="隐藏事前记录"
									aria-pressed={hidePre}
									onClick={() => setHidePre((v) => !v)}
								>
									<Icon d={hidePre ? icons.eyeOff : icons.eye} />
								</button>
							</Tooltip>
							<button
								type="button"
								className="btn btn-ghost btn-mini"
								onClick={resetFilters}
							>
								重置
							</button>
						</div>
					</div>
				)}
			</form>
			{isError && visibleData && (
				<p role="status" className="dim">
					检索失败，仍显示上次结果。
				</p>
			)}
			<table className="stream-table" aria-busy={busy}>
				<thead className="stream-thead">
					<tr className="stream-head-row with-hash">
						<th>时间</th>
						<th className="col-proto">决策</th>
						<th>工具</th>
						<th className="col-target">主体</th>
						<th>结果</th>
						<th className="col-hash">Trace ID</th>
						<th className="col-latency">耗时</th>
					</tr>
				</thead>
				<tbody className="stream-list">
					{shown.map((e) => {
						const rowTone =
							e.decision === "deny" ||
							e.result === "rejected" ||
							e.result === "error"
								? "rose"
								: e.result === "planned" || isIntent(e.result ?? "")
									? "amber"
									: "sage";
						return (
							<tr
								key={rowKeys.get(e)}
								className={
									"stream-row with-hash" + (selected === e ? " selected" : "")
								}
								tabIndex={0}
								onClick={() => setSelectedKey(rowKeys.get(e) ?? null)}
								onKeyDown={(event) => {
									if (
										event.target === event.currentTarget &&
										(event.key === "Enter" || event.key === " ")
									) {
										event.preventDefault();
										setSelectedKey(rowKeys.get(e) ?? null);
									}
								}}
								onDoubleClick={() => {
									const traceId = e.trace_id ?? "";
									setQuery({ ...query, traceId });
									void search({ traceId });
								}}
							>
								<td className="col-time tabular">{fmtTime(e.time)}</td>
								<td>
									<span className="col-proto">
										{e.decision ? label(e.decision) || e.decision : "—"}
									</span>
								</td>
								<td className="col-cmd">{e.tool || "—"}</td>
								<td className="col-target">{e.principal || "—"}</td>
								<td>
									<span className={`status-pill tone-${rowTone}`}>
										<span className="status-dot" aria-hidden="true" />
										<span>{e.result ? label(e.result) || e.result : "—"}</span>
									</span>
								</td>
								<td className="col-hash">
									<Tooltip content="点击行查看详情；双击按此 traceId 检索">
										<span>{e.trace_id || "—"}</span>
									</Tooltip>
								</td>
								<td className="col-latency tabular">
									{e.downstream_ms ? fmtMS(e.downstream_ms) : "—"}
								</td>
							</tr>
						);
					})}
					{!visibleData && !isError && <SkeletonRows cols={7} rows={4} />}
					{!visibleData && isError && (
						<EmptyRow cols={7} text="检索失败，请重试" />
					)}
					{visibleData && !shown.length && (
						<EmptyRow cols={7} text="没有匹配的事件" />
					)}
				</tbody>
			</table>
			{selected && (
				<AuditDetail
					event={selected}
					onClose={() => setSelectedKey(null)}
					onCopy={(text) => void copy(text)}
				/>
			)}
		</section>
	);
}

function compactEvent(e: AuditEvent): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(e)) {
		if (v === undefined || v === null || v === "" || v === 0 || v === false)
			continue;
		if (Array.isArray(v) && v.length === 0) continue;
		if (
			typeof v === "object" &&
			!Array.isArray(v) &&
			Object.keys(v).length === 0
		)
			continue;
		out[k] = v;
	}
	return out;
}

function AuditDetail({
	event: e,
	onClose,
	onCopy,
}: {
	event: AuditEvent;
	onClose: () => void;
	onCopy: (text: string) => void;
}) {
	const compact = compactEvent(e);
	const rawJSON = JSON.stringify(compact, null, 2);
	const scopeTags = Object.entries(e.scopes ?? {}).flatMap(([k, vs]) =>
		vs.map((v) => `${k}:${v}`),
	);
	const dlpTags = Object.entries(e.dlpFindings ?? {})
		.filter(([, n]) => n > 0)
		.map(([k, n]) => `${k} × ${n}`);
	const injectionTags = (e.injection ?? []).filter(Boolean);
	const outcome = e.result;
	useEffect(() => {
		const onKey = (ev: KeyboardEvent) => {
			if (ev.key === "Escape") {
				ev.preventDefault();
				onClose();
			}
		};
		document.addEventListener("keydown", onKey);
		return () => document.removeEventListener("keydown", onKey);
	}, [onClose]);
	return (
		<>
			<button
				type="button"
				className="inspector-scrim"
				aria-label="关闭事件详情"
				tabIndex={-1}
				onClick={onClose}
			/>
			<aside className="inspector-sheet open" aria-label="事件详情">
				<div className="inspector-head">
					<div className="inspector-title">事件详情</div>
					<button
						type="button"
						className="close-btn"
						aria-label="关闭"
						onClick={onClose}
					>
						<Icon d={icons.close} />
					</button>
				</div>
				<div className="meta-grid">
					<span className="meta-k">时间</span>
					<span className="meta-v mono">{fmtTime(e.time)}</span>
					{e.trace_id && (
						<>
							<span className="meta-k">Trace ID</span>
							<span className="meta-v mono">{e.trace_id}</span>
						</>
					)}
					{e.principal && (
						<>
							<span className="meta-k">主体</span>
							<span className="meta-v">{e.principal}</span>
						</>
					)}
					{e.agent && (
						<>
							<span className="meta-k">Agent</span>
							<span className="meta-v mono">{e.agent}</span>
						</>
					)}
					{e.client_ip && (
						<>
							<span className="meta-k">来源 IP</span>
							<span className="meta-v mono">{e.client_ip}</span>
						</>
					)}
					{e.upstream && (
						<>
							<span className="meta-k">上游</span>
							<span className="meta-v mono">{e.upstream}</span>
						</>
					)}
					{e.tool && (
						<>
							<span className="meta-k">工具</span>
							<span className="meta-v mono">{e.tool}</span>
						</>
					)}
					{e.policy_version && (
						<>
							<span className="meta-k">策略版本</span>
							<span className="meta-v mono">{e.policy_version}</span>
						</>
					)}
					{e.decision && (
						<>
							<span className="meta-k">决策</span>
							<span className="meta-v">
								<Badge value={e.decision} />
							</span>
						</>
					)}
					{outcome && (
						<>
							<span className="meta-k">结果</span>
							<span className="meta-v">
								<Result result={outcome} />
							</span>
						</>
					)}
					{e.reason && (
						<>
							<span className="meta-k">原因</span>
							<span className="meta-v mono">{e.reason}</span>
						</>
					)}
					{e.error && (
						<>
							<span className="meta-k">错误信息</span>
							<span
								className="meta-v mono"
								style={{ color: "var(--accent-rose)" }}
							>
								{e.error}
							</span>
						</>
					)}
					{scopeTags.length > 0 && (
						<>
							<span className="meta-k">作用域</span>
							<span className="meta-v">
								<Tags values={scopeTags} />
							</span>
						</>
					)}
					{e.plan_id && (
						<>
							<span className="meta-k">审批单</span>
							<span className="meta-v mono">{e.plan_id}</span>
						</>
					)}
					{e.jit_grant && (
						<>
							<span className="meta-k">临时授权</span>
							<span className="meta-v mono">{e.jit_grant}</span>
						</>
					)}
					{e.execution_id && (
						<>
							<span className="meta-k">执行 ID</span>
							<span className="meta-v mono">{e.execution_id}</span>
						</>
					)}
					{dlpTags.length > 0 && (
						<>
							<span className="meta-k">脱敏命中</span>
							<span className="meta-v">
								<Tags values={dlpTags} />
							</span>
						</>
					)}
					{injectionTags.length > 0 && (
						<>
							<span className="meta-k">注入告警</span>
							<span className="meta-v audit-injection-tags">
								<Tags values={injectionTags} />
							</span>
						</>
					)}
					{Boolean(e.argument_count) && (
						<>
							<span className="meta-k">参数数</span>
							<span className="meta-v mono">{e.argument_count}</span>
						</>
					)}
					{Boolean(e.downstream_ms) && (
						<>
							<span className="meta-k">耗时</span>
							<span className="meta-v mono">{fmtMS(e.downstream_ms)}</span>
						</>
					)}
					{Boolean(e.estimated_tokens) && (
						<>
							<span className="meta-k">Token</span>
							<span className="meta-v mono">
								{e.estimated_tokens?.toLocaleString()}
							</span>
						</>
					)}
				</div>
				<details className="disclosure audit-raw-disclosure">
					<summary>原始字段</summary>
					<div className="code-wrap">
						<button
							type="button"
							className="code-copy-btn"
							aria-label="复制 JSON"
							onClick={() => onCopy(rawJSON)}
						>
							复制
						</button>
						<pre className="code-block">{rawJSON}</pre>
					</div>
				</details>
			</aside>
		</>
	);
}
