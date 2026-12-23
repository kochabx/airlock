import { type ReactNode, useEffect, useMemo, useState } from "react";
import {
	useBatchApproveReviewsMutation,
	useReviewDecisionMutation,
} from "@/features/registry/queries.ts";
import { API, get } from "@/shared/api/client.ts";
import {
	type DiffLine,
	diffLines,
	pretty,
	summarize,
} from "@/shared/lib/diff.ts";
import { byNewest, fmtTime, type Tone } from "@/shared/lib/format.ts";
import type { ToolReview } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import {
	Badge,
	EmptyRow,
	PageHead,
	RefreshButton,
	Select,
	SkeletonRows,
	Tooltip,
} from "@/shared/ui/ui.tsx";

// Tool review. Approvers accept the downstream descriptors that exposure
// rules match; the detail panel shows a pending descriptor against the
// version currently approved for the same tool.

const approvable = (r: ToolReview) =>
	r.state === "pending" || r.state === "rejected";
const key = (r: ToolReview) => r.upstream + "/" + r.tool;
const accessLabels: Record<string, [string, Tone]> = {
	deny: ["永不暴露", "danger"],
	read: ["只读", "success"],
	write: ["写", "warning"],
};
const accessLabel = (a: string): [string, Tone] =>
	accessLabels[a] ?? [a, "neutral"];

const states = [
	{ value: "pending", label: "待审核" },
	{ value: "approved", label: "已批准" },
	{ value: "rejected", label: "已拒绝" },
	{ value: "superseded", label: "已被替代" },
	{ value: "", label: "全部" },
];

function RuleCell({ r }: { r: ToolReview }) {
	if (!r.rule) {
		return <Badge tone="neutral">未命中规则</Badge>;
	}
	const [text, t] = accessLabel(r.rule.access);
	const renamed =
		r.rule.access !== "deny" && r.rule.exposed !== key(r).replace("/", ".");
	const tip = [
		r.rule.name ? "规则 " + r.rule.name : "",
		renamed ? "暴露为 " + r.rule.exposed : "",
	]
		.filter(Boolean)
		.join(" · ");
	return (
		<Tooltip content={tip || undefined}>
			<span className="rule-cell">
				<span className="mono">{"#" + r.rule.index}</span>{" "}
				<Badge tone={t}>{text}</Badge>
				{r.rule.approval && (
					<>
						{" "}
						<Badge tone="violet">需审批</Badge>
					</>
				)}
			</span>
		</Tooltip>
	);
}

export function Exports({
	onPending,
	toggle,
	embedded,
}: {
	onPending: (n: number) => void;
	toggle?: ReactNode;
	embedded?: boolean;
}) {
	const { notify, fail, askTOTP } = useFeedback();
	const batchMutation = useBatchApproveReviewsMutation();
	const decisionMutation = useReviewDecisionMutation();
	const busy = batchMutation.isPending || decisionMutation.isPending;
	const [state, setState] = useState("pending");
	const path =
		API.exports + (state ? "?state=" + encodeURIComponent(state) : "");
	const approvedPath = API.exports + "?state=approved";
	const {
		data,
		isFetching: loading,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: [...queryKeys.exports, state],
		queryFn: async ({ signal }) => {
			const shownRequest = get<{ reviews?: ToolReview[] }>(path, { signal });
			const liveRequest =
				state === "approved"
					? shownRequest
					: get<{ reviews?: ToolReview[] }>(approvedPath, { signal });
			const [shown, live] = await Promise.all([shownRequest, liveRequest]);
			return { shown, live };
		},
	});
	const [selected, setSelected] = useState<Set<string>>(new Set());
	const [detailID, setDetailID] = useState<string | null>(null);
	const list = useMemo(
		() => byNewest(data?.shown.reviews ?? [], (r) => r.decided || r.discovered),
		[data],
	);
	const approved = useMemo(
		() => new Map((data?.live.reviews ?? []).map((r) => [key(r), r])),
		[data],
	);
	const detail = list.find((r) => r.id === detailID);
	useEffect(() => {
		if (!data) return;
		const present = new Set(list.filter(approvable).map((r) => r.id));
		setSelected((ids) => new Set([...ids].filter((id) => present.has(id))));
		if (state === "pending") onPending(list.length);
	}, [data, list, state, onPending]);
	const changeState = (value: string) => {
		setState(value);
		setSelected(new Set());
		setDetailID(null);
	};

	const candidates = list.filter(approvable);
	const allChecked =
		candidates.length > 0 && candidates.every((r) => selected.has(r.id));

	const finish = async (message: string, partial = false) => {
		setDetailID(null);
		await load();
		if (partial) fail(new Error(message));
		else notify(message);
	};

	const approveSelected = async () => {
		const picked = list.filter((r) => selected.has(r.id));
		if (!picked.length) return;
		const flagged = picked.filter((r) => r.signals?.length);
		let description =
			"将批准以下 " +
			picked.length +
			" 个工具版本：\n" +
			picked.map(key).join("\n");
		if (flagged.length)
			description +=
				"\n\n⚠ 以下描述命中注入检测，请先人工核对：\n" +
				flagged
					.map((r) => key(r) + "（" + r.signals!.join(", ") + "）")
					.join("\n");
		const res = await askTOTP("批准选中的工具", description, (totp) =>
			batchMutation.mutateAsync({ ids: picked.map((r) => r.id), totp }),
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!res || typeof res !== "object") return;
		setSelected(new Set());
		const failed = Object.keys(res.failed ?? {}).length;
		let message = "已批准 " + res.approved.length + " 个工具";
		if (failed) message += "；" + failed + " 个工具未批准";
		if (res.live === false && res.approved.length) message += "，后台同步中";
		await finish(message, failed > 0);
	};

	const act = async (r: ToolReview, kind: "approve" | "reject") => {
		let res: { live?: boolean } | true | symbol | null = null;
		if (kind === "approve") {
			const description = r.signals?.length
				? "⚠ 该描述命中注入检测（" +
					r.signals.join(", ") +
					"），请先人工核对工具描述。"
				: "批准后该版本会暴露给 Agent。";
			res = await askTOTP("批准 " + key(r), description, (totp) =>
				decisionMutation.mutateAsync({ id: r.id, kind, totp }),
			).catch((err) => {
				fail(err);
				return null;
			});
			if (!res) return;
		} else {
			res = await decisionMutation
				.mutateAsync({ id: r.id, kind })
				.catch((err) => {
					fail(err);
					return null;
				});
			if (!res) return;
		}
		const done =
			kind === "approve"
				? "已批准 " + key(r)
				: "已" + (r.state === "approved" ? "撤回 " : "拒绝 ") + key(r);
		await finish(
			typeof res === "object" && res?.live === false
				? done + "，后台同步中"
				: done,
		);
	};

	const content = (
		<>
			{!embedded && (
				<PageHead title="工具版本审核">
					{toggle}
					<Select
						label="审核状态"
						value={state}
						options={states}
						onChange={changeState}
					/>
					<RefreshButton busy={loading} onClick={() => void load()} />
				</PageHead>
			)}
			<div className="card table-card">
				<div className="card-head">
					<h2>工具描述</h2>
					<span className="toolbar">
						{embedded && (
							<>
								<Select
									label="审核状态"
									value={state}
									options={states}
									onChange={changeState}
								/>
								<RefreshButton busy={loading} onClick={() => void load()} />
							</>
						)}
						<button
							type="button"
							className="success"
							disabled={busy || selected.size === 0}
							onClick={() => void approveSelected()}
						>
							{selected.size ? "批准选中（" + selected.size + "）" : "批准选中"}
						</button>
					</span>
				</div>
				<table>
					<thead>
						<tr>
							<th className="check-col">
								<input
									type="checkbox"
									aria-label="全选可批准的工具"
									disabled={!candidates.length}
									checked={allChecked}
									ref={(el) => {
										if (el) el.indeterminate = selected.size > 0 && !allChecked;
									}}
									onChange={(e) =>
										setSelected(
											e.target.checked
												? new Set(candidates.map((r) => r.id))
												: new Set(),
										)
									}
								/>
							</th>
							<th>工具</th>
							<th>命中规则</th>
							<th>指纹</th>
							<th>注入检测</th>
							<th>状态</th>
							<th>发现时间</th>
							<th>操作</th>
						</tr>
					</thead>
					<tbody>
						{list.map((r) => (
							<tr key={r.id} className={detail?.id === r.id ? "selected" : ""}>
								<td>
									<input
										type="checkbox"
										aria-label={"选择 " + key(r)}
										disabled={!approvable(r)}
										checked={selected.has(r.id)}
										onChange={(e) =>
											setSelected((s) => {
												const next = new Set(s);
												if (e.target.checked) next.add(r.id);
												else next.delete(r.id);
												return next;
											})
										}
									/>
								</td>
								<td>
									<button
										type="button"
										className="link mono"
										onClick={() => setDetailID(r.id)}
									>
										{key(r)}
									</button>
								</td>
								<td>
									<RuleCell r={r} />
								</td>
								<td>
									<span className="mono">{r.sha256.slice(0, 12)}</span>
								</td>
								<td>
									{r.signals?.length ? (
										<Tooltip content={r.signals.join(", ")}>
											<Badge tone="danger">可疑</Badge>
										</Tooltip>
									) : (
										<span className="dim">—</span>
									)}
								</td>
								<td>
									<Badge
										value={r.state}
										tone={r.state === "superseded" ? "neutral" : undefined}
									/>
									{r.state === "pending" && approved.has(key(r)) && (
										<>
											{" "}
											<Badge tone="warning">变更</Badge>
										</>
									)}
								</td>
								<td>{fmtTime(r.discovered)}</td>
								<td>
									<span className="actions">
										{approvable(r) && (
											<button
												type="button"
												className="success"
												disabled={busy}
												onClick={() => void act(r, "approve")}
											>
												批准
											</button>
										)}
										{(r.state === "pending" || r.state === "approved") && (
											<button
												type="button"
												className="danger-outline"
												disabled={busy}
												onClick={() => void act(r, "reject")}
											>
												{r.state === "approved" ? "撤回" : "拒绝"}
											</button>
										)}
									</span>
								</td>
							</tr>
						))}
						{!data && !isError && <SkeletonRows cols={8} rows={4} />}
						{!data && isError && (
							<EmptyRow cols={8} text="加载失败，请刷新重试" />
						)}
						{data && !list.length && (
							<EmptyRow
								cols={8}
								text={state === "pending" ? "没有待审核的工具" : "暂无记录"}
							/>
						)}
					</tbody>
				</table>
			</div>
			{detail && (
				<ReviewDetail review={detail} current={approved.get(key(detail))} />
			)}
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}

function ReviewDetail({
	review: r,
	current,
}: {
	review: ToolReview;
	current?: ToolReview;
}) {
	const compare = current && current.id !== r.id ? current : null;
	const lines = useMemo(() => {
		const all: DiffLine[] = compare
			? diffLines(pretty(compare.descriptor), pretty(r.descriptor))
			: pretty(r.descriptor).map((l) => [" ", l] as DiffLine);
		const summarized = compare
			? summarize(all)
			: summarize(all, Number.MAX_SAFE_INTEGER);
		return summarized.map((line, i) => ({
			key:
				"skipped" in line
					? `hunk-${i}-${line.skipped}`
					: `diff-${i}-${line[0]}`,
			line,
		}));
	}, [r, compare]);
	const policy = r.rule
		? "规则 #" +
			r.rule.index +
			(r.rule.name ? "（" + r.rule.name + "）" : "") +
			" · " +
			accessLabel(r.rule.access)[0] +
			(r.rule.approval ? " · 需审批" : "") +
			" · 暴露为 " +
			r.rule.exposed +
			" · "
		: "未命中任何规则 · ";
	const hint =
		policy +
		(compare
			? "对比当前批准版本 " +
				compare.sha256.slice(0, 12) +
				" → " +
				r.sha256.slice(0, 12)
			: "指纹 " +
				r.sha256.slice(0, 12) +
				(r.decidedBy ? " · " + r.decidedBy + " 于 " + fmtTime(r.decided) : ""));
	return (
		<div className="card">
			<div className="card-head">
				<h2>{key(r)}</h2>
			</div>
			<p className="detail-line">{hint}</p>
			{r.signals?.length ? (
				<div className="callout warn">
					描述里有像是给模型下指令的文字（{r.signals.join(", ")}
					），批准前请逐字核对。
				</div>
			) : null}
			<pre className="code diff">
				{lines.map(({ key: lineKey, line }) =>
					"skipped" in line ? (
						<span key={lineKey} className="hunk">
							{"… " + line.skipped + " 行未变更"}
						</span>
					) : (
						<span
							key={lineKey}
							className={line[0] === "+" ? "add" : line[0] === "-" ? "del" : ""}
						>
							{line[0] + " " + line[1]}
						</span>
					),
				)}
			</pre>
		</div>
	);
}
