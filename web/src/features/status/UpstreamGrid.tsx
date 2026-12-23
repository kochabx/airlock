import { transportLabel } from "@/features/upstreams/upstreams.ts";
import type { GatewayStatus, UpstreamStatus } from "@/shared/lib/types.ts";
import { Icon, icons, Tooltip } from "@/shared/ui/ui.tsx";

export function UpstreamGrid({
	status,
	ups,
	selected,
	detail,
	isAdmin,
	onSelect,
	onResume,
	onCopy,
}: {
	status?: GatewayStatus;
	ups: UpstreamStatus[];
	selected: string | null;
	detail?: UpstreamStatus;
	isAdmin: boolean;
	onSelect: (name: string | null) => void;
	onResume: (u: UpstreamStatus) => void;
	onCopy: (text: string) => void;
}) {
	return (
		<>
			<section
				className="stream-section stagger"
				style={{ animationDelay: "150ms" }}
			>
				<div className="surface-head" style={{ padding: "0 6px" }}>
					<span className="surface-title">上游服务运行态</span>
				</div>
				<div className="stream-list">
					{status === undefined && (
						<div className="floating-card empty-state">正在加载上游状态…</div>
					)}
					{status && !ups.length && (
						<div className="floating-card empty-state">没有配置 upstream</div>
					)}
					{ups.map((u) => {
						const toneCls = !u.healthy
							? "rose"
							: u.driftPaused
								? "amber"
								: "sage";
						const statusLabel = !u.healthy
							? "异常"
							: u.driftPaused
								? "漂移暂停"
								: "正常";
						return (
							<button
								key={u.name}
								type="button"
								className={
									"stream-row" + (selected === u.name ? " selected" : "")
								}
								onClick={() => onSelect(selected === u.name ? null : u.name)}
							>
								<span className="col-proto">{transportLabel(u.transport)}</span>
								<span className="col-cmd">{u.name}</span>
								<span className="col-target">
									熔断 {u.circuit || "closed"}
									{u.runtime?.phase && u.runtime.phase !== "ready"
										? ` · ${u.runtime.phase}`
										: ""}
								</span>
								<span className={`status-pill tone-${toneCls}`}>
									<span className="status-dot" aria-hidden="true" />
									<span>{statusLabel}</span>
								</span>
								<span className="col-hash">
									{u.fingerprint ? (
										<Tooltip content={u.fingerprint}>
											<span>{u.fingerprint.slice(0, 12)}</span>
										</Tooltip>
									) : (
										"—"
									)}
								</span>
								<span className="col-latency">
									{isAdmin && u.driftPaused ? "需解除暂停" : ""}
								</span>
							</button>
						);
					})}
				</div>
			</section>
			{detail && (
				<>
					<button
						type="button"
						className="inspector-scrim"
						aria-label="关闭上游详情"
						tabIndex={-1}
						onClick={() => onSelect(null)}
					/>
					<aside className="inspector-sheet open" aria-label="上游服务详情">
						<div className="inspector-head">
							<div className="inspector-title">
								<span className="mono">{detail.name}</span>
							</div>
							<div style={{ display: "flex", alignItems: "center", gap: 8 }}>
								{isAdmin && detail.driftPaused && (
									<button
										type="button"
										className="btn btn-secondary btn-mini"
										onClick={() => onResume(detail)}
									>
										解除暂停
									</button>
								)}
								<button
									type="button"
									className="close-btn"
									aria-label="关闭"
									onClick={() => onSelect(null)}
								>
									<Icon d={icons.close} />
								</button>
							</div>
						</div>
						<div className="meta-grid">
							<span className="meta-k">传输协议</span>
							<span className="meta-v mono">
								{transportLabel(detail.transport)}
							</span>
							<span className="meta-k">运行状态</span>
							<span className="meta-v">
								<span
									className={`status-pill tone-${!detail.healthy ? "rose" : detail.driftPaused ? "amber" : "sage"}`}
								>
									<span className="status-dot" aria-hidden="true" />
									<span>
										{!detail.healthy
											? "异常"
											: detail.driftPaused
												? "漂移暂停"
												: "正常"}
									</span>
								</span>
							</span>
							<span className="meta-k">熔断器</span>
							<span className="meta-v mono">{detail.circuit || "closed"}</span>
							{detail.runtime?.phase && (
								<>
									<span className="meta-k">运行阶段</span>
									<span className="meta-v mono">{detail.runtime.phase}</span>
								</>
							)}
							{detail.fingerprint && (
								<>
									<span className="meta-k">指纹</span>
									<span className="meta-v mono">{detail.fingerprint}</span>
								</>
							)}
							{detail.error && (
								<>
									<span className="meta-k">错误</span>
									<span
										className="meta-v mono"
										style={{ color: "var(--accent-rose)" }}
									>
										{detail.error}
									</span>
								</>
							)}
						</div>
						{(!detail.healthy || detail.detail || detail.error) && (
							<div className="code-wrap">
								<button
									type="button"
									className="code-copy-btn"
									onClick={() =>
										onCopy(detail.detail || detail.error || "unreachable")
									}
								>
									复制
								</button>
								<pre className="code-block">
									{detail.detail || detail.error || "unreachable"}
								</pre>
							</div>
						)}
					</aside>
				</>
			)}
		</>
	);
}
