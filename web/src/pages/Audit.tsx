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
	PageHead,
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
						hint: [e.subject, e.tool].filter(Boolean).join(" · "),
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
					.filter((e) => Boolean(e.subject))
					.map((e) => ({ value: String(e.subject ?? "") })),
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
			<PageHead title="审计检索" />
			<form
				className="card audit-filters"
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					void search();
				}}
			>
				{fields.map(([key, text, placeholder]) => (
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
				<div className="field time-field">
					<span>时间范围</span>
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
						content={hidePre ? "已隐藏事前记录（点击显示）" : "隐藏事前记录"}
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
					<button type="button" className="ghost small" onClick={resetFilters}>
						重置
					</button>
					<button
						type="submit"
						className="small btn-icon-label"
						disabled={busy}
						aria-busy={busy}
					>
						<Icon d={icons.search} />
						检索
					</button>
				</div>
			</form>
			{isError && visibleData && (
				<p role="status" className="dim">
					检索失败，仍显示上次结果。
				</p>
			)}
			<div className="card table-card">
				<table aria-busy={busy}>
					<thead>
						<tr>
							<th>时间</th>
							<th>traceId</th>
							<th>主体</th>
							<th>工具</th>
							<th>决策</th>
							<th>结果</th>
							<th>耗时</th>
							<th>Token</th>
						</tr>
					</thead>
					<tbody>
						{shown.map((e) => (
							<tr
								key={rowKeys.get(e)}
								className={"clickable" + (selected === e ? " selected" : "")}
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
								<td>{fmtTime(e.time)}</td>
								<td>
									<Tooltip content="点击行查看详情；双击按此 traceId 检索">
										<span className="mono truncate">{e.trace_id}</span>
									</Tooltip>
								</td>
								<td>{e.principal}</td>
								<td>
									<span className="mono">{e.tool}</span>
								</td>
								<td>
									{e.decision ? (
										<Badge value={e.decision} />
									) : (
										<span className="dim">—</span>
									)}
								</td>
								<td>
									{e.error && !isPreRecord(e.result) ? (
										<Tooltip content={e.error}>
											<Result result={e.result} />
										</Tooltip>
									) : (
										<Result result={e.result} />
									)}
								</td>
								<td className="mono">
									{e.downstream_ms ? (
										fmtMS(e.downstream_ms)
									) : (
										<span className="dim">—</span>
									)}
								</td>
								<td className="mono">
									{e.estimated_tokens ? (
										e.estimated_tokens >= 10000 ? (
											<Tooltip content="单次返回超过 10,000 Token，建议开启 largeResults.mode: artifact 或限制查询范围">
												<Badge tone="warning">
													{e.estimated_tokens.toLocaleString()}
												</Badge>
											</Tooltip>
										) : (
											e.estimated_tokens.toLocaleString()
										)
									) : (
										<span className="dim">—</span>
									)}
								</td>
							</tr>
						))}
						{!visibleData && !isError && <SkeletonRows cols={8} rows={5} />}
						{!visibleData && isError && (
							<EmptyRow cols={8} text="检索失败，请重试" />
						)}
						{visibleData && !shown.length && (
							<EmptyRow cols={8} text="没有匹配的事件" />
						)}
					</tbody>
				</table>
			</div>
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
	const outcome = e.result;
	return (
		<div className="card">
			<div className="card-head">
				<h2>事件详情</h2>
				<span className="toolbar">
					<button
						type="button"
						className="secondary"
						onClick={() => onCopy(rawJSON)}
					>
						复制 JSON
					</button>
					<button type="button" className="ghost" onClick={onClose}>
						关闭
					</button>
				</span>
			</div>
			<dl className="kv">
				<div>
					<dt>时间</dt>
					<dd className="mono">{fmtTime(e.time)}</dd>
				</div>
				{e.trace_id && (
					<div>
						<dt>Trace ID</dt>
						<dd className="mono">{e.trace_id}</dd>
					</div>
				)}
				{e.principal && (
					<div>
						<dt>主体</dt>
						<dd>{e.principal}</dd>
					</div>
				)}
				{e.agent && (
					<div>
						<dt>代理</dt>
						<dd>{e.agent}</dd>
					</div>
				)}
				{e.tool && (
					<div>
						<dt>工具 / 动作</dt>
						<dd className="mono">{e.tool}</dd>
					</div>
				)}
				{e.decision && (
					<div>
						<dt>决策</dt>
						<dd>
							<Badge value={e.decision} />
						</dd>
					</div>
				)}
				{outcome && (
					<div>
						<dt>结果</dt>
						<dd>
							<Result result={outcome} />
						</dd>
					</div>
				)}
				{e.reason && (
					<div>
						<dt>原因</dt>
						<dd className="mono">{e.reason}</dd>
					</div>
				)}
				{e.error && (
					<div className="wide kv-error">
						<dt>错误信息</dt>
						<dd className="mono">{e.error}</dd>
					</div>
				)}
				{e.environment && (
					<div>
						<dt>环境</dt>
						<dd>{e.environment}</dd>
					</div>
				)}
				{e.tenant && (
					<div>
						<dt>租户</dt>
						<dd>{e.tenant}</dd>
					</div>
				)}
				{e.upstream && (
					<div>
						<dt>上游</dt>
						<dd className="mono">{e.upstream}</dd>
					</div>
				)}
				{scopeTags.length > 0 && (
					<div>
						<dt>作用域</dt>
						<dd>
							<Tags values={scopeTags} />
						</dd>
					</div>
				)}
				{e.client_ip && (
					<div>
						<dt>来源 IP</dt>
						<dd className="mono">{e.client_ip}</dd>
					</div>
				)}
				{e.plan_id && (
					<div>
						<dt>计划 ID</dt>
						<dd className="mono">{e.plan_id}</dd>
					</div>
				)}
				{e.execution_id && (
					<div>
						<dt>执行 ID</dt>
						<dd className="mono">{e.execution_id}</dd>
					</div>
				)}
				{e.approved && (
					<div>
						<dt>已审批</dt>
						<dd>是</dd>
					</div>
				)}
				{e.jit_grant && (
					<div>
						<dt>JIT 窗口</dt>
						<dd className="mono">{e.jit_grant}</dd>
					</div>
				)}
				{e.policy_version && (
					<div>
						<dt>策略版本</dt>
						<dd className="mono">{e.policy_version}</dd>
					</div>
				)}
				{Boolean(e.argument_count) && (
					<div>
						<dt>参数数</dt>
						<dd className="mono">{e.argument_count}</dd>
					</div>
				)}
				{Boolean(e.downstream_ms) && (
					<div>
						<dt>耗时</dt>
						<dd className="mono">{fmtMS(e.downstream_ms)}</dd>
					</div>
				)}
				{Boolean(e.estimated_tokens) && (
					<div>
						<dt>估算 Token</dt>
						<dd className="mono">{e.estimated_tokens?.toLocaleString()}</dd>
					</div>
				)}
				{e.injection && e.injection.length > 0 && (
					<div>
						<dt>注入信号</dt>
						<dd>
							<Tags values={e.injection} />
						</dd>
					</div>
				)}
			</dl>
			<details style={{ marginTop: "12px" }}>
				<summary
					className="dim"
					style={{ cursor: "pointer", fontSize: "12.5px" }}
				>
					原始 JSON
				</summary>
				<pre className="code" style={{ marginTop: "8px" }}>
					{rawJSON}
				</pre>
			</details>
		</div>
	);
}
