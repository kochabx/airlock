import type { AuditEvent, GatewayStatus } from "@/shared/lib/types.ts";

export function StatusKpiRow({
	canAudit,
	events,
	status,
	okCount,
	upsLength,
	dlpTotal,
	pendingCount,
	plansAtLimit,
	avgLatency,
}: {
	canAudit: boolean;
	events?: AuditEvent[];
	status?: GatewayStatus;
	okCount: number;
	upsLength: number;
	dlpTotal: number;
	pendingCount: number;
	plansAtLimit: boolean;
	avgLatency: number | null;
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
							? events
								? events.length.toLocaleString()
								: "—"
							: status
								? `${okCount}/${upsLength}`
								: "—"}
					</span>
					<span className="metric-unit">{canAudit ? "次" : "节点"}</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">
						{canAudit ? "近期网关请求" : "健康上游节点"}
					</span>
					<svg className="sparkline" viewBox="0 0 76 24" aria-hidden="true">
						<defs>
							<linearGradient id="spark-sage" x1="0" y1="0" x2="0" y2="1">
								<stop
									offset="0%"
									stopColor="var(--accent-sage)"
									stopOpacity="0.28"
								/>
								<stop
									offset="100%"
									stopColor="var(--accent-sage)"
									stopOpacity="0"
								/>
							</linearGradient>
						</defs>
						<path
							className="sparkline-area"
							d="M2 18 C14 16, 22 9, 34 11 C46 13, 56 4, 72 6 L72 24 L2 24 Z"
							fill="url(#spark-sage)"
						/>
						<path
							className="sparkline-line"
							d="M2 18 C14 16, 22 9, 34 11 C46 13, 56 4, 72 6"
							stroke="var(--accent-sage)"
						/>
						<circle
							className="sparkline-dot"
							cx="72"
							cy="6"
							r="2.4"
							fill="var(--accent-sage)"
						/>
					</svg>
				</div>
			</div>

			<div className="metric-item">
				<div className="metric-top">
					<span className="metric-num tabular">
						{events ? dlpTotal.toLocaleString() : "—"}
					</span>
					<span className="metric-unit">次</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">DLP 敏感脱敏扫描</span>
					<svg className="sparkline" viewBox="0 0 76 24" aria-hidden="true">
						<defs>
							<linearGradient id="spark-dlp" x1="0" y1="0" x2="0" y2="1">
								<stop
									offset="0%"
									stopColor="var(--accent-blue)"
									stopOpacity="0.24"
								/>
								<stop
									offset="100%"
									stopColor="var(--accent-blue)"
									stopOpacity="0"
								/>
							</linearGradient>
						</defs>
						<path
							className="sparkline-area"
							d="M2 19 C16 15, 28 16, 40 10 C52 5, 62 8, 72 5 L72 24 L2 24 Z"
							fill="url(#spark-dlp)"
						/>
						<path
							className="sparkline-line"
							d="M2 19 C16 15, 28 16, 40 10 C52 5, 62 8, 72 5"
							stroke="var(--accent-blue)"
						/>
						<circle
							className="sparkline-dot"
							cx="72"
							cy="5"
							r="2.4"
							fill="var(--accent-blue)"
						/>
					</svg>
				</div>
			</div>

			<div className="metric-item">
				<div className="metric-top">
					<span className="metric-num tabular">
						{pendingCount}
						{plansAtLimit ? "+" : ""}
					</span>
					<span className="metric-unit">项待审</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">JIT 临时门禁队列</span>
					<svg className="sparkline" viewBox="0 0 76 24" aria-hidden="true">
						<defs>
							<linearGradient id="spark-jit" x1="0" y1="0" x2="0" y2="1">
								<stop
									offset="0%"
									stopColor={
										pendingCount > 0
											? "var(--accent-amber)"
											: "var(--ink-tertiary)"
									}
									stopOpacity="0.24"
								/>
								<stop
									offset="100%"
									stopColor={
										pendingCount > 0
											? "var(--accent-amber)"
											: "var(--ink-tertiary)"
									}
									stopOpacity="0"
								/>
							</linearGradient>
						</defs>
						<path
							className="sparkline-area"
							d="M2 15 C18 17, 30 7, 44 12 C56 16, 64 8, 72 10 L72 24 L2 24 Z"
							fill="url(#spark-jit)"
						/>
						<path
							className="sparkline-line"
							d="M2 15 C18 17, 30 7, 44 12 C56 16, 64 8, 72 10"
							stroke={
								pendingCount > 0 ? "var(--accent-amber)" : "var(--ink-tertiary)"
							}
						/>
						<circle
							className="sparkline-dot"
							cx="72"
							cy="10"
							r="2.4"
							fill={
								pendingCount > 0 ? "var(--accent-amber)" : "var(--ink-tertiary)"
							}
						/>
					</svg>
				</div>
			</div>

			<div className="metric-item">
				<div className="metric-top">
					<span className="metric-num tabular">{avgLatency ?? 0}</span>
					<span className="metric-unit">ms</span>
				</div>
				<div className="metric-foot">
					<span className="metric-label">平均网关延迟</span>
					<svg className="sparkline" viewBox="0 0 76 24" aria-hidden="true">
						<defs>
							<linearGradient id="spark-latency" x1="0" y1="0" x2="0" y2="1">
								<stop
									offset="0%"
									stopColor="var(--ink-tertiary)"
									stopOpacity="0.22"
								/>
								<stop
									offset="100%"
									stopColor="var(--ink-tertiary)"
									stopOpacity="0"
								/>
							</linearGradient>
						</defs>
						<path
							className="sparkline-area"
							d="M2 13 C18 10, 30 16, 46 11 C58 8, 66 12, 72 11 L72 24 L2 24 Z"
							fill="url(#spark-latency)"
						/>
						<path
							className="sparkline-line"
							d="M2 13 C18 10, 30 16, 46 11 C58 8, 66 12, 72 11"
							stroke="var(--ink-tertiary)"
						/>
						<circle
							className="sparkline-dot"
							cx="72"
							cy="11"
							r="2.4"
							fill="var(--ink-tertiary)"
						/>
					</svg>
				</div>
			</div>
		</section>
	);
}
