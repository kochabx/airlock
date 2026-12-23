import type { Tab } from "@/shared/lib/tabs.ts";

export function TrafficTopology({
	pendingCount,
	plansAtLimit,
	alertCount,
	okCount,
	upsLength,
	onNavigate,
}: {
	pendingCount: number;
	plansAtLimit: boolean;
	alertCount: number;
	okCount: number;
	upsLength: number;
	onNavigate: (tab: Tab) => void;
}) {
	return (
		<section
			className="flow-surface stagger"
			style={{ animationDelay: "100ms" }}
		>
			<div className="surface-head">
				<span className="surface-title">安全执行拓扑</span>
			</div>
			<div className="flow-canvas-wrap">
				<svg
					className="flow-svg"
					viewBox="0 0 960 184"
					preserveAspectRatio="none"
					aria-hidden="true"
				>
					<defs>
						<linearGradient id="flow-grad-amber" x1="0" y1="0" x2="1" y2="0">
							<stop
								offset="0%"
								stopColor="var(--accent-blue)"
								stopOpacity="0.7"
							/>
							<stop
								offset="55%"
								stopColor="var(--accent-amber)"
								stopOpacity="0.95"
							/>
							<stop
								offset="100%"
								stopColor="var(--accent-amber)"
								stopOpacity="0.85"
							/>
						</linearGradient>
						<linearGradient id="flow-grad-sage" x1="0" y1="0" x2="1" y2="0">
							<stop
								offset="0%"
								stopColor="var(--accent-sage)"
								stopOpacity="0.55"
							/>
							<stop
								offset="100%"
								stopColor="var(--accent-sage)"
								stopOpacity="0.95"
							/>
						</linearGradient>
					</defs>
					<path
						className="flow-path-base"
						d="M 154 92 L 461 92 C 565 92, 620 50, 768 50"
					/>
					<path
						className="flow-path-base"
						d="M 461 92 C 565 92, 620 134, 768 134"
					/>
					<path
						className="flow-path-active"
						stroke="url(#flow-grad-amber)"
						d="M 154 92 L 461 92 C 565 92, 620 50, 768 50"
					/>
					<path
						className="flow-path-sage"
						stroke="url(#flow-grad-sage)"
						d="M 461 92 C 565 92, 620 134, 768 134"
					/>
				</svg>

				<button
					type="button"
					className="flow-node"
					style={{ left: "16%", top: "50%" }}
					onClick={() => onNavigate("audit")}
				>
					<span>智能体 Agent</span>
				</button>
				<button
					type="button"
					className="flow-node"
					style={{ left: "48%", top: "50%" }}
					onClick={() => onNavigate("governance")}
				>
					<span>DLP 敏感脱敏</span>
					<span className="flow-node-tag sage">运行中</span>
				</button>
				<button
					type="button"
					className={
						"flow-node" +
						(pendingCount > 0 || alertCount > 0 ? " highlight-amber" : "")
					}
					style={{ left: "80%", top: "27%" }}
					onClick={() => onNavigate("approvals")}
				>
					<span>JIT 临时门禁</span>
					<span className="flow-node-tag">
						{pendingCount > 0
							? `${pendingCount}${plansAtLimit ? "+" : ""} 项待审`
							: alertCount > 0
								? `${alertCount} 告警`
								: "门禁就绪"}
					</span>
				</button>
				<button
					type="button"
					className="flow-node"
					style={{ left: "80%", top: "73%" }}
					onClick={() => onNavigate("config")}
				>
					<span>MCP 上游工具</span>
					<span className="flow-node-tag sage">
						{okCount}/{upsLength}
					</span>
				</button>
			</div>
		</section>
	);
}
