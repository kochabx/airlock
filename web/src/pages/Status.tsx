import {
	useCallback,
	useEffect,
	useLayoutEffect,
	useRef,
	useState,
} from "react";
import { useFeedback } from "../components/feedback.tsx";
import { Badge, Icon, icons, Tooltip } from "../components/ui.tsx";
import { API, get, post, resourcePath } from "../lib/api.ts";
import { eventStream } from "../lib/eventStream.ts";
import { clock, fmtTime } from "../lib/format.ts";
import { queryClient, queryKeys } from "../lib/query.ts";
import { useSession } from "../lib/session.tsx";
import { useTabNavigation } from "../lib/tabs.ts";
import type {
	AuditEvent,
	GatewayStatus,
	SyncState,
	SyncStatus,
	UpstreamStatus,
} from "../lib/types.ts";
import { transportLabel } from "../lib/upstreams.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";

// Runtime status. Subscribes automatically to GET /admin/status/stream (SSE)
// and prepends only stderr lines whose seq is newer than the last one shown.

const maxStderrLines = 500;

interface LogItem {
	key: string;
	time: string;
	src: string;
	hue: number;
	line?: string;
	gap?: number;
	fresh: boolean;
}

const ms = (t: string) => {
	const v = Date.parse(t);
	return Number.isNaN(v) ? 0 : v;
};

export function Status({
	pendingCount = 0,
	plansAtLimit = false,
}: {
	pendingCount?: number;
	plansAtLimit?: boolean;
}) {
	const { hasRole } = useSession();
	const go = useTabNavigation();
	const isAdmin = hasRole("admin");
	const canAudit = hasRole("admin") || hasRole("auditor");
	const { guard, notify, confirm, copy } = useFeedback();
	const { data: status, refetch } = useConsoleQuery({
		queryKey: queryKeys.status,
		queryFn: ({ signal }) => get<GatewayStatus>(API.status, { signal }),
	});
	const { data: auditData } = useConsoleQuery({
		queryKey: [...queryKeys.audit, "status-kpi"],
		queryFn: ({ signal }) =>
			get<{ events?: AuditEvent[] }>(API.auditRecent, { signal }),
		enabled: canAudit,
	});
	const [selected, setSelected] = useState<string | null>(null);
	const [log, setLog] = useState<LogItem[]>([]);
	const seen = useRef(new Map<string, number>());

	const merge = useCallback((upstreams: UpstreamStatus[], first: boolean) => {
		const hue = new Map(upstreams.map((u, i) => [u.name, i % 6]));
		const names = new Set(upstreams.map((u) => u.name));
		for (const name of [...seen.current.keys()])
			if (!names.has(name)) seen.current.delete(name);
		const added: LogItem[] = [];
		for (const u of upstreams) {
			const lines = u.stderr?.lines ?? [];
			const last = seen.current.get(u.name) ?? 0;
			const newer = lines.filter(
				(l) => typeof l.seq !== "number" || l.seq > last,
			);
			if (!newer.length) continue;
			const firstSeq = newer[0].seq ?? 0;
			for (let i = newer.length - 1; i >= 0; i--) {
				const l = newer[i];
				added.push({
					key: u.name + "-" + (l.seq ?? (l.time ?? "") + (l.line ?? "")),
					time: l.time ?? "",
					src: u.name,
					hue: hue.get(u.name) ?? 0,
					line: l.line,
					fresh: !first,
				});
			}
			if (last && firstSeq > last + 1 && (u.stderr?.dropped ?? 0) > 0) {
				added.push({
					key: u.name + "-gap-" + firstSeq,
					time: newer[0].time ?? "",
					src: u.name,
					hue: hue.get(u.name) ?? 0,
					gap: firstSeq - last - 1,
					fresh: !first,
				});
			}
			const lastSeq = newer[newer.length - 1].seq;
			if (typeof lastSeq === "number") seen.current.set(u.name, lastSeq);
		}
		// Compare instants, not strings: RFC 3339 omits trailing zero
		// fractions. The sort is stable, so newer lines stay above any gap marker.
		added.sort((a, b) => ms(b.time) - ms(a.time));
		setLog((prev) =>
			[
				...added,
				...prev.map((l) => (l.fresh ? { ...l, fresh: false } : l)),
			].slice(0, maxStderrLines),
		);
	}, []);

	useEffect(() => {
		if (!status) return;
		merge(status.upstreams ?? [], seen.current.size === 0);
	}, [status, merge]);
	const fetchStatus = useCallback(async () => {
		await refetch({ throwOnError: true });
	}, [refetch]);
	useEffect(() => {
		return eventStream(
			API.statusStream,
			(source) => {
				source.addEventListener("status", (event) => {
					try {
						const data = JSON.parse(
							(event as MessageEvent<string>).data,
						) as GatewayStatus;
						queryClient.setQueryData(queryKeys.status, data);
					} catch {
						// Ignore malformed frames.
					}
				});
			},
			() => {},
			() => {},
		);
	}, []);

	const resume = (u: UpstreamStatus) =>
		guard(async () => {
			if (
				!(await confirm(
					"解除暂停",
					"确认已审查「" + u.name + "」的描述变更？",
					"解除暂停",
				))
			)
				return;
			await post(resourcePath(API.upstreams, u.name) + "/resume");
			notify(u.name + " 已恢复");
			await fetchStatus();
		});

	const ups = status?.upstreams ?? [];
	const okCount = ups.filter((u) => u.healthy && !u.driftPaused).length;
	const alertCount = ups.filter((u) => !u.healthy || u.driftPaused).length;
	const sync = status?.sync;
	const syncFailed = sync?.state === "failed" || Boolean(sync?.lastError);
	const detail = ups.find((u) => u.name === selected);

	useEffect(() => {
		if (!detail) return;
		const onKey = (ev: KeyboardEvent) => {
			if (ev.key === "Escape") setSelected(null);
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [detail]);

	const events = auditData?.events;
	const dlpTotal = events
		? events.reduce(
				(sum, e) =>
					sum +
					Object.values(e.dlpFindings ?? {}).reduce(
						(inner, n) => inner + (typeof n === "number" ? n : 0),
						0,
					),
				0,
			)
		: 0;
	const latencySamples = events
		? events
				.map((e) => e.downstream_ms)
				.filter((msValue): msValue is number => typeof msValue === "number")
		: [];
	const avgLatency =
		latencySamples.length > 0
			? Math.round(
					latencySamples.reduce((sum, n) => sum + n, 0) / latencySamples.length,
				)
			: null;

	return (
		<section className="tab runtime-status">
			<div
				className="editorial-header stagger"
				style={{ animationDelay: "0ms" }}
			>
				<div>
					<h1 className="editorial-title">运行观测</h1>
				</div>
			</div>
			{sync && syncFailed && <ConfigurationSyncError sync={sync} />}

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
									? `${okCount}/${ups.length}`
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
									pendingCount > 0
										? "var(--accent-amber)"
										: "var(--ink-tertiary)"
								}
							/>
							<circle
								className="sparkline-dot"
								cx="72"
								cy="10"
								r="2.4"
								fill={
									pendingCount > 0
										? "var(--accent-amber)"
										: "var(--ink-tertiary)"
								}
							/>
						</svg>
					</div>
				</div>

				<div className="metric-item">
					<div className="metric-top">
						<span className="metric-num tabular">
							{avgLatency !== null ? avgLatency : "—"}
						</span>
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
						onClick={() => go("audit")}
					>
						<span>智能体 Agent</span>
					</button>
					<button
						type="button"
						className="flow-node"
						style={{ left: "48%", top: "50%" }}
						onClick={() => go("governance")}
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
						onClick={() => go("approvals")}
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
						onClick={() => go("config")}
					>
						<span>MCP 上游工具</span>
						<span className="flow-node-tag sage">
							{okCount}/{ups.length}
						</span>
					</button>
				</div>
			</section>

			<section
				className="stream-section stagger"
				style={{ animationDelay: "150ms" }}
			>
				<div className="surface-head" style={{ padding: "0 6px" }}>
					<span className="surface-title">上游服务运行态</span>
				</div>
				<div className="stream-list">
					{status === null && (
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
								onClick={() => setSelected(selected === u.name ? null : u.name)}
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
						onClick={() => setSelected(null)}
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
										onClick={() => void resume(detail)}
									>
										解除暂停
									</button>
								)}
								<button
									type="button"
									className="close-btn"
									aria-label="关闭"
									onClick={() => setSelected(null)}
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
										void copy(detail.detail || detail.error || "unreachable")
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
			{log.length > 0 && <Stderr log={log} />}
		</section>
	);
}

function Stderr({ log }: { log: LogItem[] }) {
	const pre = useRef<HTMLPreElement>(null);
	const stick = useRef(true);
	useLayoutEffect(() => {
		const el = pre.current;
		if (el && stick.current && log.length >= 0) el.scrollTop = 0;
	}, [log]);
	const active = log.some((l) => l.fresh);
	return (
		<div className={"card stderr-card" + (active ? " active" : "")}>
			<div className="card-head">
				<h2>
					<span className="stream-dot" />
					stderr
				</h2>
			</div>
			<pre
				ref={pre}
				className="code log"
				onScroll={(e) => {
					const el = e.currentTarget;
					stick.current = el.scrollTop < 24;
				}}
			>
				{log.map((l) =>
					l.gap ? (
						<span key={l.key} className="log-line log-gap">
							<span className={"log-src src-" + l.hue}>{l.src}</span>
							{"… 期间有 " + l.gap + " 行已滚出缓冲区"}
						</span>
					) : (
						<span
							key={l.key}
							className={"log-line" + (l.fresh ? " fresh" : "")}
						>
							<Tooltip content={fmtTime(l.time)}>
								<span className="log-time">{clock(l.time)}</span>
							</Tooltip>
							<span className={"log-src src-" + l.hue}>{l.src}</span>
							{l.line}
						</span>
					),
				)}
			</pre>
		</div>
	);
}

const syncLabels: Record<SyncState, string> = {
	synced: "已同步",
	pending: "等待同步",
	syncing: "同步中",
	failed: "同步失败",
};

function ConfigurationSyncError({ sync }: { sync: SyncStatus }) {
	return (
		<section className="card config-sync" aria-live="polite">
			<div className="config-sync-head">
				<div className="config-sync-title">
					<Badge tone="danger">{syncLabels.failed}</Badge>
					<span>
						配置同步 · {sync.syncedReplicas}/{sync.totalReplicas} 副本已同步
					</span>
				</div>
			</div>
			{sync.lastError && <p className="config-sync-error">{sync.lastError}</p>}
			{(sync.generationCount ?? 0) > 1 && (
				<p className="config-sync-error">
					副本尚未收敛，当前有 {sync.generationCount} 个生效配置版本。
				</p>
			)}
			{Boolean(sync.replicas?.length) && (
				<details open>
					<summary>副本明细</summary>
					<div className="table-card">
						<table>
							<thead>
								<tr>
									<th>副本</th>
									<th>状态</th>
									<th>配置版本</th>
									<th>同步错误</th>
								</tr>
							</thead>
							<tbody>
								{sync.replicas?.map((replica) => (
									<tr key={replica.replicaId}>
										<td className="mono">{replica.replicaId}</td>
										<td>{syncLabels[replica.state]}</td>
										<td className="mono">{replica.configVersion || "—"}</td>
										<td>{replica.lastError || "—"}</td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
				</details>
			)}
		</section>
	);
}
