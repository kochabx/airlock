import { useCallback, useEffect, useRef, useState } from "react";
import { API, ApiError, get, invalidate } from "../lib/api.ts";
import { fmtTime } from "../lib/format.ts";
import { useInterval, usePending } from "../lib/hooks.ts";
import { go } from "../lib/tabs.ts";
import type { GatewayStatus } from "../lib/types.ts";
import { Tooltip } from "./Tooltip.tsx";

// GatewayCard summarizes upstream health in the sidebar (admins only).
// Polling stops only when the gateway refuses (401/403); a network blip or
// a gateway restart keeps the card retrying.
export function GatewayCard() {
	const [status, setStatus] = useState<GatewayStatus | null>(null);
	const [denied, setDenied] = useState(false);
	const request = useRef(0);
	const load = useCallback(() => {
		if (denied) return;
		const current = ++request.current;
		get<GatewayStatus>(API.status)
			.then((status) => {
				if (request.current === current) setStatus(status);
			})
			.catch((err: unknown) => {
				if (request.current !== current) return;
				setStatus(null);
				if (
					err instanceof ApiError &&
					(err.status === 401 || err.status === 403)
				)
					setDenied(true);
			});
	}, [denied]);
	useEffect(load, [load]);
	usePending("sync", () => {
		invalidate(API.status);
		load();
	});
	useInterval(load, 45000, !denied);
	const sync = status?.sync;
	const ups = status?.upstreams ?? [];
	const ok = ups.filter((u) => u.healthy && !u.driftPaused).length;
	const [cls, text] = !status
		? ["unknown", "未连接"]
		: !ups.length || ok === ups.length
			? ["", "运行中"]
			: ok === 0
				? ["down", "异常"]
				: ["degraded", "降级"];
	const versions = status
		? "配置 " +
			(status.configVersion || "—") +
			"\n策略 " +
			(status.policyVersion || "—") +
			(status.loaded ? "\n加载于 " + fmtTime(status.loaded) : "")
		: "";
	return (
		<button
			className="gw-card"
			type="button"
			aria-label="查看运行观测"
			onClick={() => go("status")}
		>
			<span className="gw-top">
				<span>网关状态</span>
				<span className={"live " + cls}>
					<i />
					<span>{text}</span>
				</span>
			</span>
			<span className="gw-bars" aria-hidden="true">
				{ups.map((u) => (
					<Tooltip
						key={u.name}
						className="gw-bar-anchor"
						content={
							u.name +
							(u.healthy
								? u.driftPaused
									? " · 漂移暂停"
									: " · 正常"
								: " · 异常")
						}
					>
						<i className={!u.healthy ? "bad" : u.driftPaused ? "paused" : ""} />
					</Tooltip>
				))}
			</span>
			<span className="gw-meta">
				<Tooltip content={versions || "查看运行观测"}>
					<span>
						{status ? (
							<>
								<b>
									{ok}/{ups.length}
								</b>{" "}
								上游正常
							</>
						) : (
							"状态不可用"
						)}
					</span>
				</Tooltip>
			</span>
			{sync && (sync.state === "pending" || sync.state === "syncing") && (
				<span className="gw-meta">
					变更同步中（{sync.syncedReplicas}/{sync.totalReplicas}）
				</span>
			)}
			{sync?.state === "failed" && (
				<span className="live down">配置同步失败（仍使用旧运行时）</span>
			)}
		</button>
	);
}
