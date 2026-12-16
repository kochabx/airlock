import {
	useCallback,
	useEffect,
	useLayoutEffect,
	useRef,
	useState,
} from "react";
import { useFeedback } from "../components/feedback.tsx";
import {
	Badge,
	EmptyRow,
	Icon,
	icons,
	PageHead,
	SkeletonRows,
	Tooltip,
} from "../components/ui.tsx";
import { API, get, peek, post } from "../lib/api.ts";
import { clock, fmtTime } from "../lib/format.ts";
import { useBusy, useNow } from "../lib/hooks.ts";
import { useSession } from "../lib/session.tsx";
import type {
	GatewayStatus,
	SyncState,
	SyncStatus,
	UpstreamStatus,
} from "../lib/types.ts";
import { transportLabel } from "../lib/upstreams.ts";

// Runtime status. While "实时" is on it subscribes to GET /admin/status/stream
// (SSE) and prepends only stderr lines whose seq is newer than the last one
// shown (newest first). Manual refresh calls GET /admin/status directly.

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

export function Status() {
	const { hasRole } = useSession();
	const isAdmin = hasRole("admin");
	const { guard, notify, fail, confirm, copy } = useFeedback();
	const [status, setStatus] = useState<GatewayStatus | null>(() =>
		peek<GatewayStatus>(API.status),
	);
	const [selected, setSelected] = useState<string | null>(null);
	const [live, setLive] = useState(true);
	const [at, setAt] = useState(0);
	const [log, setLog] = useState<LogItem[]>([]);
	const seen = useRef(new Map<string, number>());
	const inFlight = useRef(false);
	const statusSequence = useRef(0);
	const [requestingSync, runSync] = useBusy();
	const [acceptedSync, setAcceptedSync] = useState<SyncStatus>();
	const now = useNow(1000, live && at > 0);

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
					key: u.name + "-" + (l.seq ?? l.time + l.line),
					time: l.time,
					src: u.name,
					hue: hue.get(u.name) ?? 0,
					line: l.line,
					fresh: !first,
				});
			}
			if (last && firstSeq > last + 1) {
				added.push({
					key: u.name + "-gap-" + firstSeq,
					time: newer[0].time,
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

	const applyStatus = useCallback(
		(s: GatewayStatus) => {
			statusSequence.current++;
			setStatus(s);
			setAcceptedSync(undefined);
			setAt(Date.now());
			merge(s.upstreams ?? [], seen.current.size === 0);
		},
		[merge],
	);
	const fetchStatus = useCallback(async () => {
		if (inFlight.current) return;
		inFlight.current = true;
		try {
			applyStatus(await get<GatewayStatus>(API.status));
		} finally {
			inFlight.current = false;
		}
	}, [applyStatus]);
	useEffect(() => {
		if (!status) {
			void guard(fetchStatus);
		}
	}, [status, guard, fetchStatus]);
	useEffect(() => {
		if (!live || typeof EventSource === "undefined") return;
		const source = new EventSource(API.statusStream, {
			withCredentials: true,
		});
		source.addEventListener("status", (ev) => {
			try {
				applyStatus(JSON.parse((ev as MessageEvent).data) as GatewayStatus);
			} catch {
				// Ignore malformed frames.
			}
		});
		source.addEventListener("error", () => {
			if (source.readyState === EventSource.CLOSED) {
				setLive(false);
				fail(new Error("实时状态连接已断开，可点击恢复"));
			}
		});
		return () => source.close();
	}, [live, applyStatus, fail]);

	const syncConfiguration = () =>
		runSync(() =>
			guard(async () => {
				const before = statusSequence.current;
				const res = await post<{ sync: SyncStatus }>(API.sync);
				if (statusSequence.current === before) setAcceptedSync(res.sync);
				notify("已触发同步，后台生效中");
				if (!live) await fetchStatus();
			}),
		);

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
			await post(API.upstreams + "/" + encodeURIComponent(u.name) + "/resume");
			notify(u.name + " 已恢复");
			await fetchStatus();
		});

	const ago = at ? Math.round((now - at) / 1000) : 0;
	const ups = status?.upstreams ?? [];
	const sync = acceptedSync ?? status?.sync;
	const detail = ups.find((u) => u.name === selected && !u.healthy);
	return (
		<section className="tab runtime-status">
			<PageHead title="运行观测">
				<div className="live-group">
					<Tooltip
						content={live ? "SSE 实时推送中，点击暂停" : "点击恢复实时推送"}
					>
						<button
							type="button"
							className={"live-toggle" + (live ? " on" : "")}
							aria-pressed={live}
							onClick={() => setLive(!live)}
						>
							<i aria-hidden="true" />
							<span>{live ? "实时" : "已暂停"}</span>
							{live && at > 0 && (
								<span id="status-updated">
									{" · " + (ago < 2 ? "刚刚" : ago + " 秒前")}
								</span>
							)}
						</button>
					</Tooltip>
					<Tooltip content="立即刷新">
						<button
							type="button"
							className="ghost icon-button"
							aria-label="立即刷新"
							onClick={() => void guard(fetchStatus)}
						>
							<Icon d={icons.refresh} />
						</button>
					</Tooltip>
				</div>
				{isAdmin && (
					<Tooltip
						content={
							sync
								? `${sync.syncedReplicas}/${sync.totalReplicas} 副本已同步`
								: "同步配置"
						}
					>
						<button
							type="button"
							className="secondary"
							disabled={requestingSync}
							onClick={() => void syncConfiguration()}
						>
							{requestingSync
								? "请求中…"
								: sync?.state === "failed"
									? "重试同步"
									: "同步配置"}
						</button>
					</Tooltip>
				)}
			</PageHead>
			{sync && (sync.state !== "synced" || Boolean(sync.lastError)) && (
				<ConfigurationSyncStatus sync={sync} />
			)}

			<div className="card table-card">
				<table>
					<thead>
						<tr>
							<th>Upstream</th>
							<th>传输</th>
							<th>健康</th>
							<th>熔断</th>
							<th>漂移</th>
							<th>指纹</th>
							<th />
						</tr>
					</thead>
					<tbody>
						{ups.map((u) => (
							<tr key={u.name}>
								<td>
									<span className="mono">{u.name}</span>
								</td>
								<td>
									{transportLabel(u.transport)}
									{u.runtime?.phase && u.runtime.phase !== "ready" && (
										<span className="dim"> ({u.runtime.phase})</span>
									)}
								</td>
								<td>
									{u.healthy ? (
										<Badge tone="success">正常</Badge>
									) : (
										<Tooltip content="点击查看异常详情">
											<button
												type="button"
												className="health-btn"
												onClick={() =>
													setSelected(selected === u.name ? null : u.name)
												}
											>
												<Badge tone="danger">异常</Badge>
											</button>
										</Tooltip>
									)}
								</td>
								<td>
									<Badge value={u.circuit || "closed"} />
								</td>
								<td>
									{u.driftPaused ? (
										<Badge tone="danger">已暂停</Badge>
									) : (
										<span className="dim">—</span>
									)}
								</td>
								<td className="mono">
									{u.fingerprint ? (
										<Tooltip
											content={`${u.fingerprint}（已固定 ${u.pins ?? 0} 个工具）`}
										>
											<span>{u.fingerprint.slice(0, 12)}</span>
										</Tooltip>
									) : (
										<span className="dim">—</span>
									)}
								</td>
								<td>
									<span className="actions">
										{!u.healthy && (
											<button
												type="button"
												className="ghost"
												onClick={() =>
													setSelected(selected === u.name ? null : u.name)
												}
											>
												{selected === u.name ? "收起详情" : "查看原因"}
											</button>
										)}
										{isAdmin && u.driftPaused && (
											<button
												type="button"
												className="secondary"
												onClick={() => void resume(u)}
											>
												解除暂停
											</button>
										)}
									</span>
								</td>
							</tr>
						))}
						{status === null && <SkeletonRows cols={7} rows={3} />}
						{status && !ups.length && (
							<EmptyRow cols={7} text="没有配置 upstream" />
						)}
					</tbody>
				</table>
			</div>
			{detail && (
				<div className="card">
					<div className="card-head">
						<h2>
							<span className="mono">{detail.name}</span> 异常详情
						</h2>
						<div className="actions">
							{detail.error && <Badge tone="danger">{detail.error}</Badge>}
							<button
								type="button"
								className="ghost"
								onClick={() =>
									void copy(detail.detail || detail.error || "unreachable")
								}
							>
								复制
							</button>
							<button
								type="button"
								className="ghost"
								onClick={() => setSelected(null)}
							>
								关闭
							</button>
						</div>
					</div>
					<pre className="code">
						{detail.detail || detail.error || "unreachable"}
					</pre>
				</div>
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
	syncing: "变更同步中",
	failed: "同步失败",
};

function ConfigurationSyncStatus({ sync }: { sync: SyncStatus }) {
	const failed = sync.state === "failed";
	const summary =
		sync.state === "pending" ? syncLabels.syncing : syncLabels[sync.state];
	return (
		<section
			className={"card config-sync " + (failed ? "failed" : "syncing")}
			aria-live="polite"
		>
			<div className="config-sync-head">
				<div className="config-sync-title">
					<Badge
						tone={
							failed
								? "danger"
								: sync.state === "synced"
									? "success"
									: "warning"
						}
					>
						{summary}
					</Badge>
					<span>
						配置同步 · {sync.syncedReplicas}/{sync.totalReplicas} 副本已同步
					</span>
				</div>
			</div>
			{sync.lastError && <p className="config-sync-error">{sync.lastError}</p>}
			{Boolean(sync.replicas?.length) && (
				<details open={failed}>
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
