import { useCallback, useEffect, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import {
	Badge,
	EmptyRow,
	PageHead,
	Select,
	SkeletonRows,
	Tooltip,
} from "../components/ui.tsx";
import { get, peek } from "../lib/api.ts";
import { byNewest, fmtTime, isIntent, label } from "../lib/format.ts";
import { useLatest } from "../lib/hooks.ts";
import type { AuditEvent } from "../lib/types.ts";

// Audit search, newest first.

const fields = [
	["traceId", "traceId", "任意"],
	["tool", "tool", "k8s.pods_list"],
	["subject", "subject", "sre-agent"],
	["outcome", "outcome", "denied"],
	["planId", "planId", "计划 ID"],
] as const;
type Field = (typeof fields)[number][0];

// Pre-records are written before the action they describe happens: intents
// (the outcome is a later event with the same traceId) and planned writes
// (the call only created a plan). They are shown apart from real results.
const preLabels: Record<string, string> = { planned: "已提交审批" };
const isPreRecord = (result = "") => isIntent(result) || result in preLabels;

const isKnownOutcome = (value = "") =>
	Boolean(label(value) || isPreRecord(value));

function resolveOutcome(e: AuditEvent): string | undefined {
	if (e.result && !isKnownOutcome(e.result)) {
		if (e.reason && isKnownOutcome(e.reason)) return e.reason;
		return undefined;
	}
	return e.result;
}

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
	const { guard } = useFeedback();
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
	// Previous results come from the session-scoped API cache only, never a
	// module variable that would outlive a sign-out and show the next user
	// someone else's audit trail.
	const [events, setEvents] = useState<AuditEvent[] | null>(() => {
		const prefetched = peek<{ events?: AuditEvent[] }>("/admin/audit?limit=50");
		return prefetched ? byNewest(prefetched.events ?? [], (e) => e.time) : null;
	});
	const [selected, setSelected] = useState<AuditEvent | null>(null);
	const [busy, run] = useLatest();

	const search = useCallback(
		(override?: Partial<Record<Field, string>>, overrideWindow?: string) =>
			run((signal) =>
				guard(async () => {
					const q = { ...query, ...override };
					const win = overrideWindow ?? windowMin;
					const params = new URLSearchParams();
					for (const [k, v] of Object.entries(q))
						if (v.trim()) params.set(k, v.trim());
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
					const data = await get<{ events?: AuditEvent[] }>(
						"/admin/audit?" + params.toString(),
						{ signal },
					);
					setEvents(byNewest(data.events ?? [], (e) => e.time));
					setSelected(null);
				}),
			),
		[run, guard, query, windowMin, limit],
	);

	// Auto-load recent events once on mount.
	// biome-ignore lint/correctness/useExhaustiveDependencies: run once on mount
	useEffect(() => {
		void search();
	}, []);

	const shown = (events ?? []).filter(
		(e) => !hidePre || !isPreRecord(resolveOutcome(e)),
	);
	const rowKeys = new Map<AuditEvent, string>();
	const seenKeys = new Map<string, number>();
	for (const e of shown) {
		const base = `${e.time ?? ""}|${e.trace_id ?? ""}|${e.tool ?? ""}|${e.result ?? ""}`;
		const n = (seenKeys.get(base) ?? 0) + 1;
		seenKeys.set(base, n);
		rowKeys.set(e, `${base}#${n}`);
	}
	return (
		<section className="tab">
			<PageHead title="审计检索" />
			<form
				className="card filters"
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					void search();
				}}
			>
				{fields.map(([key, text, placeholder]) => (
					<label key={key} className="field">
						{text}{" "}
						<input
							placeholder={placeholder}
							maxLength={128}
							value={query[key]}
							onChange={(e) => setQuery({ ...query, [key]: e.target.value })}
						/>
					</label>
				))}
				<div className="field time-field">
					时间范围{" "}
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
					条数{" "}
					<input
						type="number"
						min={1}
						max={500}
						value={limit}
						onChange={(e) => setLimit(e.target.value)}
					/>
				</label>
				<Tooltip content="隐藏操作前写入的意图记录和只创建了待审批计划的调用">
					<label className="choice toggle">
						<input
							type="checkbox"
							checked={hidePre}
							onChange={(e) => setHidePre(e.target.checked)}
						/>
						<span>隐藏事前记录</span>
					</label>
				</Tooltip>
				<button type="submit" disabled={busy}>
					{busy ? "检索中…" : "检索"}
				</button>
			</form>
			<div className="card table-card">
				<table>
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
								onClick={() => setSelected(e)}
								onKeyDown={(event) => {
									if (
										event.target === event.currentTarget &&
										(event.key === "Enter" || event.key === " ")
									) {
										event.preventDefault();
										setSelected(e);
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
									<Result result={resolveOutcome(e)} />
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
						{events === null && busy && <SkeletonRows cols={8} rows={5} />}
						{events !== null && !shown.length && (
							<EmptyRow cols={8} text="没有匹配的事件" />
						)}
					</tbody>
				</table>
			</div>
			{selected && (
				<pre className="code card">{JSON.stringify(selected, null, 2)}</pre>
			)}
		</section>
	);
}
