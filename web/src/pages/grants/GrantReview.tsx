import { type ReactNode, useEffect, useMemo } from "react";
import { useFeedback } from "../../components/feedback.tsx";
import {
	Badge,
	EmptyRow,
	PageHead,
	RefreshButton,
	SkeletonRows,
	Tags,
	Tooltip,
} from "../../components/ui.tsx";
import { API, get, post, resourcePath } from "../../lib/api.ts";
import {
	byNewest,
	fmtSeconds,
	fmtTime,
	formatScopes,
	shortID,
} from "../../lib/format.ts";
import { useBusy } from "../../lib/hooks.ts";
import { queryKeys } from "../../lib/query.ts";
import type { Grant } from "../../lib/types.ts";
import { useConsoleQuery } from "../../lib/useConsoleQuery.ts";

export function GrantReview({
	toggle,
	onPending,
	embedded,
}: {
	toggle?: ReactNode;
	onPending?: (grants: Grant[]) => void;
	embedded?: boolean;
}) {
	const { guard, notify, askTOTP } = useFeedback();
	const [busy, runAction] = useBusy();
	const {
		data,
		isFetching: loading,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: [...queryKeys.grants, "review"],
		queryFn: ({ signal }) => get<{ grants?: Grant[] }>(API.grants, { signal }),
	});
	const all = useMemo(
		() => (data ? byNewest(data.grants ?? [], (g) => g.created) : null),
		[data],
	);

	useEffect(() => {
		if (all) onPending?.(all);
	}, [all, onPending]);

	const act = (g: Grant, kind: "approve" | "revoke") =>
		runAction(() =>
			guard(async () => {
				if (kind === "approve") {
					const done = await askTOTP(
						"批准 JIT 窗口",
						`${g.subject} 申请 ${fmtSeconds(g.ttlSeconds)} 写权限：${g.reason}`,
						(totp) =>
							post(`${resourcePath(API.grants, g.id)}/approve`, { totp }),
					);
					if (!done) return;
					notify("窗口已批准");
				} else {
					await post(`${resourcePath(API.grants, g.id)}/revoke`);
					notify("窗口已吊销");
				}
				await load();
			}),
		);

	const content = (
		<>
			{!embedded && (
				<PageHead title="提权审批">
					{toggle}
					<RefreshButton busy={loading} onClick={() => void load()} />
				</PageHead>
			)}
			<div className="card table-card">
				{embedded && (
					<div className="card-head">
						<h2>提权申请</h2>
						<RefreshButton busy={loading} onClick={() => void load()} />
					</div>
				)}
				<table>
					<thead>
						<tr>
							<th>窗口</th>
							<th>主体</th>
							<th>范围</th>
							<th>时长</th>
							<th>理由</th>
							<th>状态</th>
							<th>到期</th>
							<th>操作</th>
						</tr>
					</thead>
					<tbody>
						{(all ?? []).map((g) => (
							<tr key={g.id}>
								<td>
									<Tooltip content={g.id}>
										<span className="mono">{shortID(g.id)}</span>
									</Tooltip>
								</td>
								<td>{g.subject}</td>

								<td>
									<Tags values={formatScopes(g.scopes, g.upstreams)} />
								</td>
								<td>{fmtSeconds(g.ttlSeconds)}</td>
								<td>
									<Tooltip content={g.reason}>
										<span className="truncate">{g.reason}</span>
									</Tooltip>
								</td>
								<td>
									<Badge value={g.state} />
								</td>
								<td>
									<Tooltip
										content={
											g.state === "pending" ? "未批准的申请到期作废" : undefined
										}
									>
										<span>{fmtTime(g.expires)}</span>
									</Tooltip>
								</td>
								<td>
									<span className="actions">
										{g.state === "pending" && (
											<button
												type="button"
												className="success"
												disabled={busy}
												onClick={() => void act(g, "approve")}
											>
												批准
											</button>
										)}
										{(g.state === "pending" || g.state === "active") && (
											<button
												type="button"
												className="danger-outline"
												disabled={busy}
												onClick={() => void act(g, "revoke")}
											>
												吊销
											</button>
										)}
									</span>
								</td>
							</tr>
						))}
						{all === null && !isError && <SkeletonRows cols={8} rows={3} />}
						{all === null && isError && (
							<EmptyRow cols={8} text="加载失败，请刷新重试" />
						)}
						{all !== null && !all.length && (
							<EmptyRow cols={8} text="暂无 JIT 窗口" />
						)}
					</tbody>
				</table>
			</div>
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}
