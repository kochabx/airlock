import { useEffect, useState } from "react";
import { useResumeUpstreamMutation } from "@/features/status/queries.ts";
import { StatusKpiRow } from "@/features/status/StatusKpiRow.tsx";
import { StderrConsole } from "@/features/status/StderrConsole.tsx";
import { deriveStatusKpiSeries } from "@/features/status/sparkline.ts";
import { TrafficTopology } from "@/features/status/TrafficTopology.tsx";
import { UpstreamGrid } from "@/features/status/UpstreamGrid.tsx";
import { useStatusStream } from "@/features/status/useStatusStream.ts";
import { API, get } from "@/shared/api/client.ts";
import { useSession } from "@/shared/lib/session.tsx";
import { useTabNavigation } from "@/shared/lib/tabs.ts";
import type {
	AuditSummary,
	GatewayStatus,
	SyncState,
	SyncStatus,
	UpstreamStatus,
} from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Badge } from "@/shared/ui/ui.tsx";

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

export function Status({
	pendingCount = 0,
	plansAtLimit = false,
	streamManaged = false,
	streamFailed = false,
}: {
	pendingCount?: number;
	plansAtLimit?: boolean;
	streamManaged?: boolean;
	streamFailed?: boolean;
}) {
	const { hasRole } = useSession();
	const go = useTabNavigation();
	const isAdmin = hasRole("admin");
	const canAudit = hasRole("admin") || hasRole("auditor");
	const { confirm, copy } = useFeedback();
	const resumeMutation = useResumeUpstreamMutation();

	const [localStreamFailed, setLocalStreamFailed] = useState(
		() => typeof EventSource === "undefined",
	);
	const fallbackFetch =
		typeof EventSource === "undefined" ||
		(streamManaged ? streamFailed : localStreamFailed);
	const { data: status } = useConsoleQuery({
		queryKey: queryKeys.status,
		queryFn: ({ signal }) => get<GatewayStatus>(API.status, { signal }),
		enabled: fallbackFetch,
	});
	const { data: summary } = useConsoleQuery({
		queryKey: [...queryKeys.audit, "status-summary"],
		queryFn: ({ signal }) => get<AuditSummary>(API.auditSummary, { signal }),
		enabled: canAudit,
	});
	const [selected, setSelected] = useState<string | null>(null);
	const log = useStatusStream(status, {
		enabled: !streamManaged,
		onStreamOpen: () => setLocalStreamFailed(false),
		onStreamError: () => setLocalStreamFailed(true),
	});

	const resume = async (u: UpstreamStatus) => {
		if (
			!(await confirm(
				"解除暂停",
				"确认已审查「" + u.name + "」的描述变更？",
				"解除暂停",
			))
		)
			return;
		await resumeMutation.mutateAsync(u).catch(() => undefined);
	};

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

	const { requestsSeries, dlpSeries, tokensSeries, latencySeries } =
		deriveStatusKpiSeries(summary, ups, canAudit);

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

			<StatusKpiRow
				canAudit={canAudit}
				summary={summary}
				status={status}
				okCount={okCount}
				upsLength={ups.length}
				requestsSeries={requestsSeries}
				dlpSeries={dlpSeries}
				tokensSeries={tokensSeries}
				latencySeries={latencySeries}
			/>

			<TrafficTopology
				pendingCount={pendingCount}
				plansAtLimit={plansAtLimit}
				alertCount={alertCount}
				okCount={okCount}
				upsLength={ups.length}
				onNavigate={go}
			/>

			<UpstreamGrid
				status={status}
				ups={ups}
				selected={selected}
				detail={detail}
				isAdmin={isAdmin}
				onSelect={setSelected}
				onResume={(u) => void resume(u)}
				onCopy={(t) => void copy(t)}
			/>

			{log.length > 0 && <StderrConsole log={log} />}
		</section>
	);
}
