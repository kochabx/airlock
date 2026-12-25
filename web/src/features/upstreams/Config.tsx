import { useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useRef, useState } from "react";
import { useNavigate } from "react-router";
import {
	useDeleteUpstreamMutation,
	useRollbackUpstreamMutation,
} from "@/features/upstreams/queries.ts";
import {
	listUpstreamHistory,
	transportLabel,
} from "@/features/upstreams/upstreams.ts";
import { API, ApiError, get } from "@/shared/api/client.ts";
import { useSession } from "@/shared/lib/session.tsx";
import type {
	DynamicUpstream,
	Snapshot,
	UpstreamCapabilities,
	UpstreamHistoryEntry,
} from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import {
	Badge,
	EmptyRow,
	Modal,
	RefreshButton,
	SkeletonRows,
	Tags,
} from "@/shared/ui/ui.tsx";

const UpstreamWizard = lazy(() =>
	import("@/features/upstreams/UpstreamWizard.tsx").then((module) => ({
		default: module.UpstreamWizard,
	})),
);

interface ConfigView {
	snapshot: Snapshot;
	dynamic: DynamicUpstream[];
	managedEnabled: boolean;
}

export function Config() {
	const { hasRole } = useSession();
	const isAdmin = hasRole("admin");
	const navigate = useNavigate();
	const queryClient = useQueryClient();
	const viewKey = [...queryKeys.upstreams, isAdmin];
	const { guard, confirm, askTOTP } = useFeedback();
	const [wizardOpen, setWizardOpen] = useState(false);
	const [editing, setEditing] = useState<DynamicUpstream | null>(null);
	const [historyTarget, setHistoryTarget] = useState<string | null>(null);
	const [history, setHistory] = useState<UpstreamHistoryEntry[]>([]);
	const {
		data: view,
		isFetching: busy,
		isError,
		refetch: load,
	} = useConsoleQuery<ConfigView>({
		queryKey: viewKey,
		queryFn: async ({ signal }) => {
			const [snapshot, managed] = await Promise.all([
				get<Snapshot>(API.snapshot, { signal }),
				isAdmin
					? get<{ upstreams?: DynamicUpstream[] }>(API.upstreams, {
							signal,
						}).catch(async (error: unknown) => {
							if (error instanceof ApiError && error.status === 404)
								return null;
							if (error instanceof ApiError && error.status === 503) {
								const caps = await get<UpstreamCapabilities>(
									API.upstreamCapabilities,
									{ signal },
								);
								if (!caps.enabled) return null;
							}
							throw error;
						})
					: Promise.resolve(null),
			]);
			return {
				snapshot,
				managedEnabled: managed !== null,
				dynamic: managed?.upstreams ?? [],
			};
		},
	});
	const { snapshot, dynamic = [], managedEnabled = false } = view ?? {};
	const {
		data: caps,
		isError: capsError,
		isFetching: capsLoading,
		refetch: loadCaps,
	} = useConsoleQuery({
		queryKey: [...queryKeys.upstreams, "capabilities"],
		queryFn: ({ signal }) =>
			get<UpstreamCapabilities>(API.upstreamCapabilities, { signal }),
		enabled: isAdmin && wizardOpen,
	});
	const wizardTitle = editing ? `编辑上游：${editing.name}` : "安装动态上游";
	const wizardLoading = (
		<Modal open title={wizardTitle} onClose={() => setWizardOpen(false)}>
			<p role="status">正在加载表单…</p>
		</Modal>
	);

	const deleteMutation = useDeleteUpstreamMutation();
	const rollbackMutation = useRollbackUpstreamMutation();

	const handleDelete = (u: DynamicUpstream) =>
		void guard(async () => {
			if (
				!(await confirm(
					"删除上游",
					`确认删除动态上游「${u.name}」？关联的工具目录配置（工具、变体、资源、提示词）也将一并删除。`,
					"删除",
				))
			)
				return;
			const done = await askTOTP(
				"删除上游",
				`请输入管理员 TOTP 验证码以删除「${u.name}」`,
				(code) => deleteMutation.mutateAsync({ name: u.name, totp: code }),
				"删除",
			);
			if (done === null) return;
			await load();
		});

	const historyReqSeq = useRef(0);
	const openHistory = (name: string) =>
		void guard(async () => {
			const seq = ++historyReqSeq.current;
			const list = await listUpstreamHistory(name);
			if (seq !== historyReqSeq.current) return;
			setHistory(list);
			setHistoryTarget(name);
		});

	const handleRollback = (name: string, version: number) =>
		void guard(async () => {
			if (
				!(await confirm(
					"回滚版本",
					`确认将 ${name} 回滚至版本 ${version}？`,
					"回滚",
				))
			)
				return;
			const done = await askTOTP(
				"回滚版本",
				`请输入管理员 TOTP 验证码以将 ${name} 回滚至 v${version}`,
				(code) => rollbackMutation.mutateAsync({ name, version, totp: code }),
				"回滚",
			);
			if (done === null) return;
			setHistoryTarget(null);
			await load();
		});

	const s = snapshot ?? {};
	const effective = new Map(
		(s.upstreams ?? []).map((upstream) => [upstream.name, upstream]),
	);
	const managed = new Map(
		(isAdmin && managedEnabled ? dynamic : []).map((upstream) => [
			upstream.name,
			upstream,
		]),
	);
	const upstreamNames = [
		...new Set([...effective.keys(), ...managed.keys()]),
	].sort();
	return (
		<section className="tab">
			<div className="editorial-header">
				<div>
					<h1 className="editorial-title">上游配置</h1>
				</div>
				<div className="toolbar">
					<RefreshButton busy={busy} onClick={() => void load()} />
				</div>
			</div>
			<div className="card">
				<div className="card-head">
					<h2>上游</h2>
					{isAdmin && managedEnabled && (
						<button
							type="button"
							className="small"
							onClick={() => {
								setEditing(null);
								setWizardOpen(true);
							}}
						>
							安装上游
						</button>
					)}
				</div>
				{!upstreamNames.length && !view && !isError && (
					<div className="empty-state">正在加载上游服务…</div>
				)}
				{!view && isError && (
					<div className="empty-state">加载失败，请刷新重试</div>
				)}
				{!upstreamNames.length && view && (
					<div className="empty-state">暂无上游</div>
				)}
				{upstreamNames.length > 0 && (
					<div className="upstreams-grid">
						{upstreamNames.map((name) => {
							const active = effective.get(name);
							const u = managed.get(name);
							const source = active?.source || (active ? "yaml" : "db");
							const orphanedDynamic = Boolean(
								active && source === "db" && !u && isAdmin && managedEnabled,
							);
							const target = active
								? active.endpoint || active.image
								: u?.upstream.endpoint || u?.upstream.container?.image;
							return (
								<article key={name} className="upstream-card">
									<div className="upstream-card-head">
										<div style={{ minWidth: 0 }}>
											<div className="upstream-card-title mono">{name}</div>
											<div className="upstream-card-sub mono">
												{target || "未配置端点或镜像"}
											</div>
										</div>
										<div className="upstream-card-meta">
											{orphanedDynamic && (
												<Badge tone="warning">已删除，等待同步</Badge>
											)}
											{active && !orphanedDynamic && (
												<Badge tone="success">已生效</Badge>
											)}
											{u?.shadowed && (
												<Badge tone="warning">动态配置被覆盖</Badge>
											)}
											{!active && !u?.shadowed && (
												<Badge tone="neutral">
													{u?.enabled ? "未生效" : "已禁用"}
												</Badge>
											)}
										</div>
									</div>
									<div className="upstream-card-meta">
										<Badge tone={source === "db" ? "info" : "neutral"}>
											{source === "db" ? "动态安装" : "静态配置"}
										</Badge>
										<Badge tone="info">
											{transportLabel(
												active?.transport ?? u?.upstream.transport,
											)}
										</Badge>
										{u && <span className="tag mono">{`v${u.version}`}</span>}
										{u?.secretKeys?.length ? (
											<Tags values={u.secretKeys} />
										) : null}
									</div>
									<div className="upstream-card-foot">
										<span className="dim">
											{u ? "动态托管节点" : "静态配置节点"}
										</span>
										<span className="actions">
											<button
												type="button"
												className="ghost small"
												onClick={() =>
													void navigate(
														`/tools?upstream=${encodeURIComponent(name)}`,
													)
												}
											>
												查看工具
											</button>
											{u && (
												<>
													<button
														type="button"
														className="ghost small"
														onClick={() => {
															setEditing(u);
															setWizardOpen(true);
														}}
													>
														编辑
													</button>
													<button
														type="button"
														className="ghost small"
														onClick={() => openHistory(u.name)}
													>
														历史
													</button>
													<button
														type="button"
														className="danger-outline small"
														onClick={() => handleDelete(u)}
													>
														删除
													</button>
												</>
											)}
										</span>
									</div>
								</article>
							);
						})}
					</div>
				)}
			</div>
			{wizardOpen && (
				<Suspense fallback={wizardLoading}>
					{caps ? (
						<UpstreamWizard
							open
							caps={caps}
							editing={editing}
							onClose={() => setWizardOpen(false)}
							onSaved={(saved) => {
								queryClient.setQueryData<ConfigView>(viewKey, (current) => {
									if (!current) return current;
									return {
										...current,
										dynamic: [
											...current.dynamic.filter((u) => u.name !== saved.name),
											saved,
										],
									};
								});
								void load();
							}}
						/>
					) : capsError && !capsLoading ? (
						<Modal
							open
							title={wizardTitle}
							onClose={() => setWizardOpen(false)}
						>
							<p role="alert">无法读取上游安装能力。</p>
							<RefreshButton onClick={() => void loadCaps()} label="重试" />
						</Modal>
					) : (
						wizardLoading
					)}
				</Suspense>
			)}
			<Modal
				open={Boolean(historyTarget)}
				title={`版本历史：${historyTarget ?? ""}`}
				onClose={() => setHistoryTarget(null)}
			>
				<table>
					<thead>
						<tr>
							<th>版本</th>
							<th>更新人</th>
							<th>镜像摘要</th>
							<th />
						</tr>
					</thead>
					<tbody>
						{history.length === 0 && (
							<tr>
								<td className="empty" colSpan={4}>
									暂无版本历史
								</td>
							</tr>
						)}
						{history.map((h) => (
							<tr key={h.version}>
								<td>v{h.version}</td>
								<td>{h.updatedBy || <span className="dim">—</span>}</td>
								<td>
									{h.imageDigest ? (
										<span className="mono">
											{h.imageDigest.slice(0, 19) + "…"}
										</span>
									) : (
										<span className="dim">—</span>
									)}
								</td>
								<td>
									{historyTarget && (
										<button
											type="button"
											className="ghost small"
											onClick={() => handleRollback(historyTarget, h.version)}
										>
											回滚到此版本
										</button>
									)}
								</td>
							</tr>
						))}
					</tbody>
				</table>
			</Modal>
			<div className="card table-card">
				<div className="card-head">
					<h2>插件</h2>
				</div>
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>类型</th>
							<th>启用</th>
						</tr>
					</thead>
					<tbody>
						{(s.plugins ?? []).map((p) => (
							<tr key={p.name}>
								<td>
									<span className="mono">{p.name}</span>
								</td>
								<td>{p.kind}</td>
								<td>
									<Badge tone={p.enabled ? "success" : "neutral"}>
										{p.enabled ? "已启用" : "未启用"}
									</Badge>
								</td>
							</tr>
						))}
						{snapshot && !s.plugins?.length && (
							<EmptyRow cols={3} text="未安装插件" />
						)}
						{!view && !isError && <SkeletonRows cols={3} rows={1} />}
						{!view && isError && (
							<EmptyRow cols={3} text="加载失败，请刷新重试" />
						)}
					</tbody>
				</table>
			</div>
		</section>
	);
}
