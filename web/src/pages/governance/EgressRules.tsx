import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Select } from "../../components/Select.tsx";
import { Badge, Modal } from "../../components/ui.tsx";
import {
	type DLPFinding,
	type EgressConfig,
	getEgressRules,
} from "../../lib/governance.ts";
import { usePending } from "../../lib/hooks.ts";
import {
	actionLabels,
	profileNames,
	ruleAction,
	setRuleAction,
} from "./egressProfiles.ts";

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
			draft.profiles !== undefined &&
			(!draft.profiles ||
				typeof draft.profiles !== "object" ||
				Array.isArray(draft.profiles) ||
				Object.values(draft.profiles).some(
					(profile) =>
						!profile ||
						typeof profile !== "object" ||
						Array.isArray(profile) ||
						(profile.actions !== undefined &&
							(!profile.actions ||
								typeof profile.actions !== "object" ||
								Array.isArray(profile.actions))),
				))
		)
			return null;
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
	const [selectedID, setSelectedID] = useState<string | null>(null);
	const selectedRule = rules.find((rule) => rule.id === selectedID);
	const draft = readDraft(draftText, config);
	const draftConfig = draft ?? config;
	const defaultProfile = draftConfig.defaultProfile || "standard";
	const [editingProfile, setEditingProfile] = useState("");
	const names = profileNames(draftConfig);
	const profileName = names.includes(editingProfile)
		? editingProfile
		: defaultProfile;
	const overrides = draftConfig.profiles?.[profileName]?.actions ?? {};
	const selectedOverride =
		selectedRule && Object.hasOwn(overrides, selectedRule.id)
			? (overrides[selectedRule.id]?.kind ?? "")
			: "";
	const savedDisabled = new Set(config.disabledRules ?? []);
	const draftDisabled = new Set(
		draft?.disabledRules ?? config.disabledRules ?? [],
	);
	const disabledChanged =
		savedDisabled.size !== draftDisabled.size ||
		[...draftDisabled].some((id) => !savedDisabled.has(id));
	const hasChanges =
		draftText !== null &&
		draft !== null &&
		(disabledChanged ||
			JSON.stringify({ ...draft, disabledRules: undefined }) !==
				JSON.stringify({ ...config, disabledRules: undefined }));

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
		<section className="card table-card egress-rules">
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
					className="egress-rules-status"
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
				<p className="egress-rules-status" role="status">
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
							<th scope="col">
								默认 Profile 动作{" "}
								<small className="egress-profile-name">
									{defaultProfile}
									{draftText !== null && " · 草稿"}
								</small>
							</th>
							{!readOnly && <th scope="col">操作</th>}
						</tr>
					</thead>
					<tbody>
						{rules.map((rule) => (
							<tr key={rule.id}>
								<td>
									<button
										type="button"
										className="ghost small mono egress-rule-link"
										aria-haspopup="dialog"
										onClick={() => setSelectedID(rule.id)}
									>
										{rule.id}
									</button>
								</td>
								<td className="mono">{rule.infoType}</td>
								<td>{rule.source === "builtin" ? "内置" : "自定义"}</td>
								<td>
									<Badge tone={rule.enabled ? "success" : "neutral"}>
										{rule.enabled ? "已启用" : "已禁用"}
									</Badge>
								</td>
								<td>
									{ruleAction(
										draftConfig,
										data?.builtinProfiles,
										defaultProfile,
										rule,
									)}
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
								<td colSpan={readOnly ? 5 : 6}>当前没有检测规则。</td>
							</tr>
						)}
					</tbody>
				</table>
			)}
			{!readOnly && !isPending && !isError && (
				<div className="card-foot">
					{!draft && <p role="status">修正高级配置中的 JSON 后可修改规则。</p>}
					{draft && hasChanges && <p role="status">草稿待保存</p>}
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
			{selectedRule && (
				<Modal
					open
					title={`规则详情 · ${selectedRule.id}`}
					onClose={() => {
						setSelectedID(null);
						setEditingProfile("");
					}}
				>
					<div className="form-stack">
						<div className="actions">
							<Badge tone="neutral">
								{selectedRule.source === "builtin" ? "内置" : "自定义"}
							</Badge>
							<Badge tone={selectedRule.enabled ? "success" : "neutral"}>
								{selectedRule.enabled ? "已启用" : "已禁用"}
							</Badge>
						</div>
						<section className="egress-action-editor">
							<h3>Profile 动作</h3>
							<div className="egress-action-fields">
								<div className="field">
									规则 Profile
									<Select
										label="规则 Profile"
										value={profileName}
										options={[...new Set([...names, defaultProfile])].map(
											(name) => ({
												value: name,
												label: `${name}${name === defaultProfile ? "（默认）" : ""}`,
											}),
										)}
										onChange={setEditingProfile}
									/>
								</div>
								<div className="field">
									命中动作
									<Select
										label="命中动作"
										value={selectedOverride}
										disabled={readOnly || busy || !draft}
										options={[
											{ value: "", label: "继承 Profile 动作" },
											...Object.entries(actionLabels).map(([kind, label]) => ({
												value: kind,
												label,
											})),
										]}
										onChange={(value) => {
											if (!draft) return;
											const kind = value as DLPFinding["action"] | "";
											setDraftText(
												JSON.stringify(
													setRuleAction(
														draft,
														profileName,
														selectedRule.id,
														kind,
													),
													null,
													2,
												),
											);
										}}
									/>
								</div>
							</div>
							<p>
								草稿动作：
								{ruleAction(
									draftConfig,
									data?.builtinProfiles,
									profileName,
									selectedRule,
								)}
								。路径动作优先。
							</p>
						</section>
						<p>
							信息类型 <code>{selectedRule.infoType}</code>
						</p>
						{selectedRule.confidence !== undefined && (
							<p>
								规则置信度{" "}
								{new Intl.NumberFormat("zh-CN", {
									style: "percent",
									maximumFractionDigits: 2,
								}).format(selectedRule.confidence)}
							</p>
						)}
						<div className="field">
							<span>匹配正则（Go RE2）</span>
							{selectedRule.pattern ? (
								<pre className="code">{selectedRule.pattern}</pre>
							) : (
								<p>当前服务未提供匹配正则。</p>
							)}
						</div>
						{Boolean(selectedRule.keywords?.length) && (
							<p>
								预筛选关键词 <code>{selectedRule.keywords?.join("、")}</code>
							</p>
						)}
						{selectedRule.validator && (
							<p>
								校验器 <code>{selectedRule.validator}</code>
							</p>
						)}
						{Boolean(selectedRule.capture) && (
							<p>捕获组 {selectedRule.capture}</p>
						)}
						{Boolean(selectedRule.minDigits) && (
							<p>最少连续数字 {selectedRule.minDigits}</p>
						)}
						<div className="actions">
							<button
								type="button"
								className="secondary"
								onClick={() => {
									setSelectedID(null);
									setEditingProfile("");
								}}
							>
								完成
							</button>
							{!readOnly && (
								<button
									type="button"
									disabled={busy || conflict || !draft || !hasChanges}
									onClick={() => {
										if (!draft) return;
										setSelectedID(null);
										setEditingProfile("");
										saveEgress(draft);
									}}
								>
									保存
								</button>
							)}
						</div>
					</div>
				</Modal>
			)}
		</section>
	);
}
