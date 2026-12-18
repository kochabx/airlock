import { useQuery } from "@tanstack/react-query";
import { Badge } from "../../components/ui.tsx";
import { type EgressConfig, getEgressRules } from "../../lib/governance.ts";
import { usePending } from "../../lib/hooks.ts";

function readDraft(
	text: string | null,
	config: EgressConfig,
): EgressConfig | null {
	if (text === null) return config;
	try {
		const draft = JSON.parse(text) as EgressConfig;
		if (!draft || typeof draft !== "object" || Array.isArray(draft))
			return null;
		const disabled = draft.disabledRules;
		if (
			disabled !== undefined &&
			(!Array.isArray(disabled) ||
				disabled.some((id) => typeof id !== "string"))
		)
			return null;
		return draft;
	} catch {
		return null;
	}
}

export function EgressRules({
	config,
	version = 0,
	conflict = false,
	draftText,
	setDraftText,
	saveEgress,
	readOnly,
	busy,
}: {
	config: EgressConfig;
	version?: number;
	conflict?: boolean;
	draftText: string | null;
	setDraftText: (text: string) => void;
	saveEgress: (draft: EgressConfig) => void;
	readOnly: boolean;
	busy: boolean;
}) {
	const { data, isPending, isError, isFetching, refetch } = useQuery({
		queryKey: ["governance", "egress", "rules"],
		queryFn: ({ signal }) => getEgressRules(signal),
	});
	usePending("sync", () => void refetch());
	const rules = data?.rules ?? [];
	const draft = readDraft(draftText, config);
	const savedDisabled = new Set(config.disabledRules ?? []);
	const draftDisabled = new Set(
		draft?.disabledRules ?? config.disabledRules ?? [],
	);
	const hasChanges =
		savedDisabled.size !== draftDisabled.size ||
		[...draftDisabled].some((id) => !savedDisabled.has(id));

	const toggle = (id: string) => {
		if (!draft || readOnly || busy) return;
		const next = new Set(draftDisabled);
		if (next.has(id)) next.delete(id);
		else next.add(id);
		setDraftText(
			JSON.stringify({ ...draft, disabledRules: [...next] }, null, 2),
		);
	};

	return (
		<section className="card table-card">
			<div className="card-head">
				<h2>检测规则</h2>
				<button
					type="button"
					className="secondary small"
					disabled={isFetching}
					onClick={() => void refetch()}
				>
					刷新状态
				</button>
			</div>
			{data && !isError && (
				<p
					className="dim"
					role={data.syncState === "failed" ? "alert" : "status"}
				>
					已保存版本 {version} · 当前副本生效版本 {data.appliedVersion}
					{data.syncState === "failed"
						? ` · 热加载失败${data.syncError ? `：${data.syncError}` : ""}`
						: version !== data.appliedVersion
							? " · 等待热加载"
							: ""}
				</p>
			)}
			{isPending && (
				<p className="dim" role="status">
					正在加载生效的检测规则…
				</p>
			)}
			{isError && (
				<div className="card-foot">
					<p role="alert">无法读取当前生效的检测规则。</p>
					<button
						type="button"
						className="secondary small"
						disabled={isFetching}
						onClick={() => void refetch()}
					>
						重试
					</button>
				</div>
			)}
			{!isPending && !isError && (
				<table aria-label="当前生效的检测规则配置">
					<thead>
						<tr>
							<th scope="col">规则 ID</th>
							<th scope="col">信息类型</th>
							<th scope="col">来源</th>
							<th scope="col">生效状态</th>
							{!readOnly && <th scope="col">操作</th>}
						</tr>
					</thead>
					<tbody>
						{rules.map((rule) => (
							<tr key={rule.id}>
								<td className="mono">{rule.id}</td>
								<td className="mono">{rule.infoType}</td>
								<td>{rule.source === "builtin" ? "内置" : "自定义"}</td>
								<td>
									<Badge tone={rule.enabled ? "success" : "neutral"}>
										{rule.enabled ? "已启用" : "已禁用"}
									</Badge>
								</td>
								{!readOnly && (
									<td>
										<div className="actions">
											{draftDisabled.has(rule.id) !==
											savedDisabled.has(rule.id) ? (
												<Badge tone="warning">
													{draftDisabled.has(rule.id)
														? "待保存禁用"
														: "待保存启用"}
												</Badge>
											) : (
												rule.enabled === savedDisabled.has(rule.id) && (
													<Badge
														tone={
															data?.syncState === "failed" ? "warning" : "info"
														}
													>
														{data?.syncState === "failed"
															? "已保存，未生效"
															: "已保存，待生效"}
													</Badge>
												)
											)}
											<button
												type="button"
												className="secondary small"
												disabled={busy || !draft}
												onClick={() => toggle(rule.id)}
												aria-label={`${draftDisabled.has(rule.id) ? "启用" : "禁用"} ${rule.id}`}
											>
												{draftDisabled.has(rule.id) ? "启用" : "禁用"}
											</button>
										</div>
									</td>
								)}
							</tr>
						))}
						{rules.length === 0 && (
							<tr>
								<td colSpan={readOnly ? 4 : 5}>当前没有检测规则。</td>
							</tr>
						)}
					</tbody>
				</table>
			)}
			{!readOnly && !isPending && !isError && (
				<div className="card-foot">
					{!draft && (
						<p role="status">
							修正配置草稿中的 JSON 或 disabledRules 后可切换规则。
						</p>
					)}
					<button
						type="button"
						disabled={busy || conflict || !draft || !hasChanges}
						onClick={() => {
							if (draft) saveEgress(draft);
						}}
					>
						保存脱敏配置
					</button>
				</div>
			)}
		</section>
	);
}
