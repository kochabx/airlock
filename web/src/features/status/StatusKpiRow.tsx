import { buildSparkline } from "@/features/status/sparkline.ts";
import type { AuditSummary, GatewayStatus } from "@/shared/lib/types.ts";

function Sparkline({
	id,
	values,
	stroke,
	stopOpacity,
	zeroBase = true,
}: {
	id: string;
	values: number[];
	stroke: string;
	stopOpacity: number;
	zeroBase?: boolean;
}) {
	const spark = buildSparkline(values, { zeroBase });
	return (
		<svg className="sparkline" viewBox="0 0 76 24" aria-hidden="true">
			<defs>
				<linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
					<stop offset="0%" stopColor={stroke} stopOpacity={stopOpacity} />
					<stop offset="100%" stopColor={stroke} stopOpacity="0" />
				</linearGradient>
			</defs>
			{spark.area && (
				<path className="sparkline-area" d={spark.area} fill={`url(#${id})`} />
			)}
			<path
				className="sparkline-line"
				pathLength={100}
				d={spark.line}
				stroke={stroke}
			/>
			<circle
				className="sparkline-dot"
				cx={spark.endX}
				cy={spark.endY}
				r="2.4"
				fill={stroke}
			/>
		</svg>
	);
}

export function StatusKpiRow({
	canAudit,
	summary,
	status,
	okCount,
	upsLength,
	requestsSeries,
	dlpSeries,
	tokensSeries,
	latencySeries,
}: {
	canAudit: boolean;
	summary?: AuditSummary;
	status?: GatewayStatus;
	okCount: number;
	upsLength: number;
	requestsSeries: number[];
	dlpSeries: number[];
	tokensSeries: number[];
	latencySeries: number[];
}) {
	return (
		<section
			className="metric-ribbon stagger"
			style={{ animationDelay: "50ms" }}
		>
			<div className="metric-item">
				<div className="metric-top">
					<span className="metric-num tabular">
						{canAudit
							? summary
								? summary.requests.toLocaleString()
								: "—"
							: status
								? `${okCount}/${upsLength}`
								: "—"}
					</span>
					<span className="metric-unit">{canAudit ? "次" : "节点"}</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">
						{canAudit ? "近 24h 网关请求" : "健康上游节点"}
					</span>
					<Sparkline
						id="spark-sage"
						values={requestsSeries}
						stroke="var(--accent-sage)"
						stopOpacity={0.28}
						zeroBase
					/>
				</div>
			</div>

			<div className="metric-item">
				<div className="metric-top">
					<span className="metric-num tabular">
						{summary ? summary.dlpFindings.toLocaleString() : "—"}
					</span>
					<span className="metric-unit">次</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">DLP 敏感脱敏扫描</span>
					<Sparkline
						id="spark-dlp"
						values={dlpSeries}
						stroke="var(--accent-blue)"
						stopOpacity={0.24}
						zeroBase
					/>
				</div>
			</div>

			<div className="metric-item">
				<div className="metric-top">
					<span className="metric-num tabular">
						{summary ? summary.estimatedTokens.toLocaleString() : "—"}
					</span>
					<span className="metric-unit">tokens</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">估算 Token 消耗</span>
					<Sparkline
						id="spark-tokens"
						values={tokensSeries}
						stroke="var(--accent-amber)"
						stopOpacity={0.24}
						zeroBase
					/>
				</div>
			</div>

			<div className="metric-item">
				<div className="metric-top">
					<span className="metric-num tabular">
						{summary?.avgLatencyMs != null
							? summary.avgLatencyMs.toLocaleString()
							: "0"}
					</span>
					<span className="metric-unit">ms</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">平均网关延迟</span>
					<Sparkline
						id="spark-latency"
						values={latencySeries}
						stroke="var(--ink-tertiary)"
						stopOpacity={0.22}
						zeroBase={false}
					/>
				</div>
			</div>
		</section>
	);
}
