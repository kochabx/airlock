import { API, api, resourcePath } from "@/shared/api/client.ts";
import { byNewest, fmtTime } from "@/shared/lib/format.ts";
import type { APIToken } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleMutation } from "@/shared/query/useConsoleMutation.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { EmptyRow } from "@/shared/ui/ui.tsx";

// TokenTable lists API tokens (the caller's own or, for admins, everyone's)
// with revoke and delete actions.
export function TokenTable({
	tokens,
	admin,
	onChanged,
}: {
	tokens: APIToken[] | null;
	admin: boolean;
	onChanged: () => Promise<unknown>;
}) {
	const { confirm } = useFeedback();
	const base = admin ? API.tokens : API.accountTokens;
	const invalidateKeys = [admin ? queryKeys.users : queryKeys.account];

	const revokeMutation = useConsoleMutation({
		mutationFn: (t: APIToken) =>
			api("POST", resourcePath(base, t.id) + "/revoke"),
		invalidateKeys,
		successMessage: "令牌已吊销",
		onSuccess: async () => {
			await onChanged();
		},
	});

	const deleteMutation = useConsoleMutation({
		mutationFn: (t: APIToken) => api("DELETE", resourcePath(base, t.id)),
		invalidateKeys,
		successMessage: "令牌已删除",
		onSuccess: async () => {
			await onChanged();
		},
	});

	const now = Date.now();
	const rows = byNewest(tokens ?? [], (t) => t.created);
	const act = async (t: APIToken, kind: "revoke" | "delete") => {
		if (kind === "revoke") {
			if (
				!(await confirm("吊销令牌", "「" + t.name + "」将立即失效。", "吊销"))
			)
				return;
			await revokeMutation.mutateAsync(t).catch(() => undefined);
		} else {
			if (
				!(await confirm(
					"删除令牌",
					"「" + t.name + "」将从列表移除，并立即失效。",
					"删除",
				))
			)
				return;
			await deleteMutation.mutateAsync(t).catch(() => undefined);
		}
	};
	return (
		<table>
			<thead>
				<tr>
					{admin && <th>属主</th>}
					<th>名称</th>
					<th>创建</th>
					<th>到期</th>
					<th>最近使用</th>
					<th>状态</th>
					<th />
				</tr>
			</thead>
			<tbody>
				{rows.map((t) => {
					const expired = Boolean(t.expires && Date.parse(t.expires) <= now);
					const [text, tone] = t.revoked
						? ["已吊销", "danger"]
						: expired
							? ["已过期", "warning"]
							: ["有效", "success"];
					return (
						<tr key={t.id}>
							{admin && <td>{t.owner}</td>}
							<td>{t.name}</td>
							<td>{fmtTime(t.created)}</td>
							<td>{fmtTime(t.expires) || "不过期"}</td>
							<td>{fmtTime(t.lastUsed) || "—"}</td>
							<td>
								<span className={"badge badge-" + tone}>{text}</span>
							</td>
							<td>
								<div className="actions">
									{!t.revoked && !expired && (
										<button
											type="button"
											className="secondary"
											disabled={
												revokeMutation.isPending || deleteMutation.isPending
											}
											onClick={() => void act(t, "revoke")}
										>
											吊销
										</button>
									)}
									<button
										type="button"
										className="danger-outline"
										disabled={
											revokeMutation.isPending || deleteMutation.isPending
										}
										onClick={() => void act(t, "delete")}
									>
										删除
									</button>
								</div>
							</td>
						</tr>
					);
				})}
				{tokens !== null && !tokens.length && (
					<EmptyRow cols={admin ? 7 : 6} text="暂无 API Token" />
				)}
			</tbody>
		</table>
	);
}

export const ttlDayOptions = [
	{ value: "7", label: "7 天" },
	{ value: "30", label: "30 天" },
	{ value: "90", label: "90 天" },
	{ value: "180", label: "180 天" },
	{ value: "365", label: "1 年" },
	{ value: "0", label: "不过期" },
];
