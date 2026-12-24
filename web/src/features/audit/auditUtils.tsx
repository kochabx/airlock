import { isIntent, label } from "@/shared/lib/format.ts";
import { Badge, Tooltip } from "@/shared/ui/ui.tsx";

export const auditFields = [
	["tool", "工具", "k8s.pods_list"],
	["subject", "主体", "sre-agent"],
	["outcome", "结果", "rejected"],
	["traceId", "Trace ID", "任意"],
	["planId", "计划 ID", "计划 ID"],
] as const;

export type AuditField = (typeof auditFields)[number][0];

const preLabels: Record<string, string> = { planned: "已提交审批" };
export const isPreRecord = (result = "") =>
	isIntent(result) || result in preLabels;

export function Result({ result }: { result?: string }) {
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
				{"待执行 · " + (preLabels[result] || label(result) || result)}
			</span>
		</Tooltip>
	);
}

export const timeWindowOptions = [
	{ value: "", label: "全部时间" },
	{ value: "15", label: "最近 15 分钟" },
	{ value: "60", label: "最近 1 小时" },
	{ value: "1440", label: "最近 24 小时" },
	{ value: "10080", label: "最近 7 天" },
];

export const fmtMS = (ms?: number) =>
	!ms ? "—" : ms >= 1000 ? (ms / 1000).toFixed(2) + " s" : ms + " ms";
