import { fmtMS } from "@/features/audit/auditUtils.tsx";
import { fmtTime, isIntent, label, tone } from "@/shared/lib/format.ts";
import type { AuditEvent } from "@/shared/lib/types.ts";
import { EmptyRow, SkeletonRows, Tooltip } from "@/shared/ui/ui.tsx";

export function AuditTable({
	shown,
	rowKeys,
	selected,
	busy,
	isError,
	hasData,
	onSelect,
	onTraceSearch,
}: {
	shown: AuditEvent[];
	rowKeys: Map<AuditEvent, string>;
	selected?: AuditEvent;
	busy: boolean;
	isError: boolean;
	hasData: boolean;
	onSelect: (key: string | null) => void;
	onTraceSearch: (traceId: string) => void;
}) {
	return (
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
					const resultTone = e.result ? tone(e.result) : "neutral";
					const rowTone =
						e.decision === "deny" || resultTone === "danger"
							? "rose"
							: resultTone === "warning" || isIntent(e.result ?? "")
								? "amber"
								: resultTone === "success"
									? "sage"
									: resultTone === "info" || resultTone === "violet"
										? "blue"
										: "muted";
					return (
						<tr
							key={rowKeys.get(e)}
							className={
								"stream-row with-hash" + (selected === e ? " selected" : "")
							}
							tabIndex={0}
							onClick={() => onSelect(rowKeys.get(e) ?? null)}
							onKeyDown={(event) => {
								if (
									event.target === event.currentTarget &&
									(event.key === "Enter" || event.key === " ")
								) {
									event.preventDefault();
									onSelect(rowKeys.get(e) ?? null);
								}
							}}
							onDoubleClick={() => onTraceSearch(e.trace_id ?? "")}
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
				{!hasData && !isError && <SkeletonRows cols={7} rows={4} />}
				{!hasData && isError && <EmptyRow cols={7} text="检索失败，请重试" />}
				{hasData && !shown.length && (
					<EmptyRow cols={7} text="没有匹配的事件" />
				)}
			</tbody>
		</table>
	);
}
