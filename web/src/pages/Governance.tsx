import { useCallback, useEffect, useState } from "react";
import { SegmentedSwitch } from "../components/SegmentedSwitch.tsx";
import { useFeedback } from "../components/feedback.tsx";
import {
	Badge,
	EmptyRow,
	PageHead,
	RefreshButton,
	Select,
} from "../components/ui.tsx";
import { copyText } from "../lib/format.ts";
import { useBusy, useLatest } from "../lib/hooks.ts";
import {
	deleteNamed,
	deletePolicy,
	getEgress,
	getLimits,
	getNotify,
	listNamed,
	listPolicies,
	parseCSVList,
	previewEgress,
	putEgress,
	putLimits,
	putNamed,
	putNotify,
	putPolicy,
	testNotify,
	type CustomPolicyRecord,
	type EgressConfig,
	type EgressRule,
	type LimitsConfig,
	type NamedJSONRecord,
	type NotifyDTO,
} from "../lib/governance.ts";

import { ExamplePopover } from "./governance/ExamplePopover.tsx";
import { LimitsPanel } from "./governance/LimitsPanel.tsx";

type ExtensionKind = "llm/routes" | "a2a/agents" | "composites";

type Section = "egress" | "limits" | "notify" | "policies" | "extensions";

const sections: { value: Section; label: string }[] = [
	{ value: "egress", label: "出站脱敏" },
	{ value: "limits", label: "限流防护" },
	{ value: "notify", label: "审批通知" },
	{ value: "policies", label: "OPA 策略" },
	{ value: "extensions", label: "扩展路由" },
];

type KeyedEgressRule = EgressRule & { _key: string };
type KeyedNotifyDTO = NotifyDTO & { _key: string; _mode: "store" | "ref" };

let govRowSeq = 1;
const nextGovKey = () => `gov-${govRowSeq++}`;

const notifyTypeOptions = [
	{ value: "lark", label: "Lark" },
	{ value: "slack", label: "Slack" },
	{ value: "telegram", label: "Telegram" },
	{ value: "dingtalk", label: "钉钉" },
	{ value: "wecom", label: "企业微信" },
	{ value: "webhook", label: "Webhook" },
];

const notifyCredentialModes = [
	{ value: "store", label: "加密存储" },
	{ value: "ref", label: "外部引用" },
];

const notifyEventOptions = [
	{ value: "approval_requested", label: "待审批" },
	{ value: "break_glass", label: "破窗" },
	{ value: "approved", label: "已批准" },
	{ value: "rejected", label: "已拒绝" },
	{ value: "expired", label: "已过期" },
	{ value: "succeeded", label: "执行成功" },
	{ value: "failed", label: "执行失败" },
	{ value: "unknown", label: "状态未知" },
];

const egressRuleExample = JSON.stringify(
	[
		{ name: "corp_token", pattern: "CORP-[0-9]{4}" },
		{
			name: "card_no",
			pattern: "(\\b[0-9]{4})[0-9]{4}([0-9]{4}\\b)",
			replace: "$1****$2",
		},
	],
	null,
	2,
);

const notifyExample = JSON.stringify(
	[
		{
			type: "lark",
			urlEnv: "LARK_WEBHOOK_URL",
			secretEnv: "LARK_WEBHOOK_SECRET",
			events: ["approval_requested", "break_glass"],
		},
		{
			type: "slack",
			urlEnv: "SLACK_WEBHOOK_URL",
			events: ["approval_requested", "break_glass"],
		},
		{
			type: "telegram",
			secretEnv: "TG_BOT_TOKEN",
			chatId: "-1001234567890",
			events: ["approval_requested", "break_glass"],
		},
	],
	null,
	2,
);

const policyExample = `package airlock.custom.require_ticket

import rego.v1

default decision := {"decision": "allow", "reasons": [], "obligations": {}}

decision := {"decision": "deny", "reasons": ["写操作必须附带工单号"], "obligations": {}} if {
  input.tool.access == "write"
  not input.args.ticketId
}`;

const extExamples: Record<
	"llm/routes" | "a2a/agents" | "composites",
	{ fields: { name: string; desc: string }[]; code: string }
> = {
	"llm/routes": {
		fields: [
			{ name: "roles", desc: "允许调用该路由的角色列表" },
			{ name: "targets", desc: "后端 Provider 列表与权重/优先级" },
		],
		code: JSON.stringify(
			{
				roles: ["dev"],
				targets: [{ provider: "openai", model: "gpt-4o", weight: 100 }],
			},
			null,
			2,
		),
	},
	"a2a/agents": {
		fields: [
			{ name: "endpoint", desc: "下游 Agent 服务地址" },
			{ name: "access", desc: "访问级别：read 或 write" },
			{ name: "roles", desc: "允许委派调用的角色列表" },
		],
		code: JSON.stringify(
			{
				endpoint: "http://127.0.0.1:9000/a2a",
				access: "read",
				roles: ["sre"],
			},
			null,
			2,
		),
	},
	composites: {
		fields: [
			{ name: "description", desc: "暴露给模型的工具描述" },
			{ name: "steps", desc: "只读工具步骤列表，支持 $ref 参数引用" },
		],
		code: JSON.stringify(
			{
				description: "查询 Pod 详情并拉取近期事件",
				inputSchema: {
					type: "object",
					properties: { name: { type: "string" } },
					required: ["name"],
				},
				steps: [
					{
						id: "pod",
						tool: "k8s.pods_get",
						arguments: { name: { $ref: "/input/name" } },
					},
					{ id: "events", tool: "k8s.events_list", dependsOn: ["pod"] },
				],
			},
			null,
			2,
		),
	},
};

export function Governance({ readOnly = false }: { readOnly?: boolean }) {
	const { guard, notify, askTOTP } = useFeedback();
	const [section, setSection] = useState<Section>("egress");
	const [saving, submit] = useBusy();
	const [busy, run] = useLatest();

	const [egress, setEgress] = useState<EgressConfig>({});
	const [allowKeysText, setAllowKeysText] = useState("");
	const [egressRules, setEgressRules] = useState<KeyedEgressRule[]>([]);
	const [previewInput, setPreviewInput] = useState("password=secret-value-123");
	const [previewOutput, setPreviewOutput] = useState<string | null>(null);

	const [limits, setLimits] = useState<LimitsConfig>({});

	const [notifyTargets, setNotifyTargets] = useState<KeyedNotifyDTO[]>([]);
	const [notifyMsg, setNotifyMsg] = useState("Airlock 控制台测试通知");

	const [policies, setPolicies] = useState<CustomPolicyRecord[]>([]);
	const [polDraft, setPolDraft] = useState<CustomPolicyRecord>({
		name: "",
		rego: 'package airlock.custom.rule\nimport rego.v1\ndefault decision := {"decision": "allow", "reasons": [], "obligations": {}}\n',
		testRego: "",
		mode: "shadow",
		enabled: true,
	});

	const [extKind, setExtKind] = useState<ExtensionKind>("llm/routes");
	const [extensions, setExtensions] = useState<
		Partial<Record<ExtensionKind, NamedJSONRecord[]>>
	>({});
	const [drafts, setDrafts] = useState<
		Partial<Record<ExtensionKind, { name: string; spec: string }>>
	>({});
	const extItems = extensions[extKind] ?? [];
	const { name: extName, spec: extSpec } = drafts[extKind] ?? {
		name: "",
		spec: "{}",
	};
	const setExtName = (name: string) =>
		setDrafts((current) => ({
			...current,
			[extKind]: { spec: current[extKind]?.spec ?? "{}", name },
		}));
	const setExtSpec = (spec: string) =>
		setDrafts((current) => ({
			...current,
			[extKind]: { name: current[extKind]?.name ?? "", spec },
		}));

	const load = useCallback(
		() =>
			guard(() =>
				run(async (signal) => {
					const [eg, lim, ntf, pols] = await Promise.all([
						getEgress(),
						getLimits(),
						getNotify(),
						listPolicies(),
					]);
					if (signal.aborted) return;
					setEgress(eg);
					setAllowKeysText((eg.allowKeys ?? []).join(", "));
					setEgressRules(
						(eg.customRules ?? []).map((r) => ({ ...r, _key: nextGovKey() })),
					);
					setLimits(lim);
					setNotifyTargets(
						ntf.map((n) => ({
							...n,
							type: n.type === "feishu" ? "lark" : n.type,
							_mode: n.urlEnv || n.secretEnv ? "ref" : "store",
							_key: nextGovKey(),
						})),
					);
					setPolicies(pols);
				}),
			),
		[run, guard],
	);
	const [loadingExtensions, runExtensions] = useLatest();
	const loadExtensions = useCallback(
		(kind: ExtensionKind) =>
			guard(() =>
				runExtensions(async (signal) => {
					const items = await listNamed(kind);
					if (!signal.aborted)
						setExtensions((current) => ({ ...current, [kind]: items }));
				}),
			),
		[guard, runExtensions],
	);

	useEffect(() => {
		void load();
	}, [load]);

	const activeExtension = section === "extensions" ? extKind : null;
	useEffect(() => {
		if (activeExtension) void loadExtensions(activeExtension);
	}, [activeExtension, loadExtensions]);

	const saveEgress = () =>
		void submit(() =>
			guard(async () => {
				const customRules = egressRules
					.filter((r) => r.name.trim() && r.pattern.trim())
					.map(({ _key: _, profile: _p, replace, ...rest }) => {
						const tpl = replace?.trim();
						return tpl ? { ...rest, replace: tpl } : rest;
					});
				const saved = await askTOTP(
					"保存脱敏规则",
					"请输入管理员 TOTP 验证码",
					(code) =>
						putEgress(
							{
								...egress,
								customRules,
								allowKeys: parseCSVList(allowKeysText),
							},
							code,
						),
					"保存",
				);
				if (!saved) return;
				notify("已更新出站脱敏配置并重载");
			}),
		);

	const runPreview = () =>
		void guard(async () => {
			const res = await previewEgress(previewInput);
			setPreviewOutput(res.scrubbed);
		});

	const saveLimits = () =>
		void submit(() =>
			guard(async () => {
				if (
					Object.values(limits).some(
						(value) =>
							typeof value === "number" &&
							(!Number.isSafeInteger(value) || value < 0),
					) ||
					(limits.repeatFailureLimit ?? 0) > 100
				)
					throw new Error("限额必须为非负整数，连续失败阈值最多为 100");
				const saved = await askTOTP(
					"保存限流配置",
					"请输入管理员 TOTP 验证码",
					(code) => putLimits(limits, code),
					"保存",
				);
				if (!saved) return;
				notify("已更新限流与循环防护配置并重载");
			}),
		);

	const saveNotify = () =>
		void submit(() =>
			guard(async () => {
				const payload: NotifyDTO[] = notifyTargets.map(
					({
						_key: _,
						_mode: mode,
						id,
						type,
						url,
						urlEnv,
						hasUrl,
						secret,
						secretEnv,
						hasSecret,
						chatId,
						events,
					}) => {
						const base: NotifyDTO = { ...(id ? { id } : {}), type, events };
						if (mode === "store") {
							if (type === "slack") {
								return {
									...base,
									...(url?.trim() ? { url: url.trim() } : {}),
									...(hasUrl ? { hasUrl: true } : {}),
								};
							}
							if (type === "telegram") {
								return {
									...base,
									...(secret?.trim() ? { secret: secret.trim() } : {}),
									...(hasSecret ? { hasSecret: true } : {}),
									chatId: chatId?.trim(),
									...(url?.trim() ? { url: url.trim() } : {}),
									...(hasUrl ? { hasUrl: true } : {}),
								};
							}
							return {
								...base,
								...(url?.trim() ? { url: url.trim() } : {}),
								...(hasUrl ? { hasUrl: true } : {}),
								...(secret?.trim() ? { secret: secret.trim() } : {}),
								...(hasSecret ? { hasSecret: true } : {}),
							};
						}
						if (type === "slack") {
							return { ...base, urlEnv: urlEnv?.trim() };
						}
						if (type === "telegram") {
							return {
								...base,
								secretEnv: secretEnv?.trim(),
								chatId: chatId?.trim(),
								...(urlEnv?.trim() ? { urlEnv: urlEnv.trim() } : {}),
							};
						}
						return {
							...base,
							urlEnv: urlEnv?.trim(),
							...(secretEnv?.trim() ? { secretEnv: secretEnv.trim() } : {}),
						};
					},
				);
				const saved = await askTOTP(
					"保存通知配置",
					"请输入管理员 TOTP 验证码",
					(code) => putNotify(payload, code),
					"保存",
				);
				if (!saved || saved === true) return;
				setNotifyTargets(
					saved.map((n) => ({
						...n,
						_mode: n.urlEnv || n.secretEnv ? "ref" : "store",
						_key: nextGovKey(),
					})),
				);
				notify("已热更新审批通知目标");
			}),
		);

	const sendNotifyTest = () =>
		void submit(() =>
			guard(async () => {
				const res = await askTOTP(
					"发送测试通知",
					"请输入管理员 TOTP 验证码",
					(code) => testNotify(notifyMsg, code),
					"发送",
				);
				if (!res || res === true) return;
				notify(
					`测试通知已发送 ${res.sent} 条${res.errors?.length ? `，失败：${res.errors.join("; ")}` : ""}`,
				);
			}),
		);

	const savePolicy = () =>
		void submit(() =>
			guard(async () => {
				const name = polDraft.name.trim();
				if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(name) || !polDraft.rego.trim())
					throw new Error("请输入有效的策略名称和 Rego 源码");
				const saved = await askTOTP(
					"保存自定义策略",
					"请输入管理员 TOTP 验证码",
					(code) => putPolicy(name, { ...polDraft, name }, code),
					"保存",
				);
				if (!saved || saved === true) return;
				setPolDraft((current) => (current === polDraft ? saved : current));
				notify(`策略 ${saved.name} 编译测试通过并已保存 (v${saved.version})`);
				setPolicies(await listPolicies());
			}),
		);

	const saveExt = () =>
		void submit(() =>
			guard(async () => {
				const name = extName.trim();
				if (
					!name ||
					(extKind === "composites" &&
						!/^gateway\.composite\.[A-Za-z0-9_.-]+$/.test(name))
				) {
					throw new Error(
						extKind === "composites"
							? "请输入有效的 gateway.composite.* 名称"
							: "请输入名称",
					);
				}
				const spec: unknown = JSON.parse(extSpec);
				if (!spec || typeof spec !== "object" || Array.isArray(spec))
					throw new Error("配置必须为 JSON 对象");
				const saved = await askTOTP(
					"保存扩展项",
					"请输入管理员 TOTP 验证码",
					(code) => putNamed(extKind, name, spec, code),
					"保存",
				);
				if (!saved || saved === true) return;
				setExtensions((current) => ({
					...current,
					[extKind]: [
						...(current[extKind] ?? []).filter((item) => item.name !== name),
						saved,
					],
				}));
				notify(`已保存 ${extName}`);
				setExtName("");
			}),
		);

	return (
		<section className="tab">
			<PageHead title="运行治理">
				<RefreshButton
					busy={busy || saving || loadingExtensions}
					onClick={() =>
						void (activeExtension ? loadExtensions(activeExtension) : load())
					}
				/>
			</PageHead>

			<div className="panel">
				<div className="panel-head">
					<SegmentedSwitch
						label="治理模块"
						value={section}
						options={sections}
						onChange={setSection}
					/>
				</div>
			</div>

			{section === "egress" && (
				<div className="gov-grid">
					<div className="card">
						<div className="card-head">
							<h2>出站脱敏规则</h2>
							<ExamplePopover
								title="脱敏规则示例"
								fields={[
									{ name: "name", desc: "规则标识，用于审计与脱敏标记" },
									{
										name: "pattern",
										desc: "Go RE2 正则表达式，支持用 () 定义捕获分组",
									},
									{
										name: "replace",
										desc: "可选，分组替换模板，如 $1****$2；留空则整段替换为 [redacted:secret]",
									},
								]}
								code={egressRuleExample}
								tip="保存后可在右侧实时脱敏预览输入 112399992345 验证输出 1123****2345"
								onApply={() =>
									setEgressRules((prev) => [
										...prev,
										{
											_key: nextGovKey(),
											name: "card_no",
											pattern: "(\\b[0-9]{4})[0-9]{4}([0-9]{4}\\b)",
											replace: "$1****$2",
										},
									])
								}
								onCopy={() =>
									void guard(async () => {
										await copyText(egressRuleExample);
										notify("已复制规则示例");
									})
								}
							/>
						</div>
						<div className="form-stack">
							<label className="field">
								跳过高熵检测的键名
								<input
									value={allowKeysText}
									placeholder="例如 build_id, artifact_id"
									onChange={(e) => setAllowKeysText(e.target.value)}
								/>
							</label>
							<div className="subcard">
								<div className="card-head">
									<h2>自定义规则</h2>
									<button
										type="button"
										className="secondary small"
										onClick={() =>
											setEgressRules((prev) => [
												...prev,
												{ _key: nextGovKey(), name: "", pattern: "" },
											])
										}
									>
										添加规则
									</button>
								</div>
								{egressRules.map((rule, idx) => (
									<div className="rule-item" key={rule._key}>
										<div className="inline-row">
											<input
												placeholder="规则名称"
												value={rule.name}
												onChange={(e) =>
													setEgressRules((prev) =>
														prev.map((r, i) =>
															i === idx ? { ...r, name: e.target.value } : r,
														),
													)
												}
											/>
											<input
												className="mono"
												placeholder="替换模板（留空替换为 [redacted:secret]，如 $1****$2）"
												value={rule.replace ?? ""}
												onChange={(e) =>
													setEgressRules((prev) =>
														prev.map((r, i) =>
															i === idx ? { ...r, replace: e.target.value } : r,
														),
													)
												}
											/>
											<button
												type="button"
												className="danger-outline small"
												onClick={() =>
													setEgressRules((prev) =>
														prev.filter((_, i) => i !== idx),
													)
												}
											>
												删除
											</button>
										</div>
										<input
											className="mono"
											placeholder="正则表达式（支持分组，如 (\b[0-9]{4})[0-9]{4}([0-9]{4}\b)）"
											value={rule.pattern}
											onChange={(e) =>
												setEgressRules((prev) =>
													prev.map((r, i) =>
														i === idx ? { ...r, pattern: e.target.value } : r,
													),
												)
											}
										/>
									</div>
								))}
								{egressRules.length === 0 && (
									<p className="dim">暂无自定义规则</p>
								)}
							</div>
						</div>
						<div className="card-foot">
							<button
								type="button"
								disabled={readOnly || busy || saving}
								onClick={saveEgress}
							>
								保存
							</button>
						</div>
					</div>

					<div className="card">
						<div className="card-head">
							<h2>实时脱敏预览</h2>
						</div>
						<div className="form-stack">
							<label className="field">
								测试输入文本
								<textarea
									rows={4}
									className="mono"
									value={previewInput}
									onChange={(e) => setPreviewInput(e.target.value)}
								/>
							</label>
							{previewOutput !== null && (
								<div className="field">
									脱敏输出
									<pre className="code">{previewOutput}</pre>
								</div>
							)}
						</div>
						<div className="card-foot">
							<button
								type="button"
								className="secondary"
								disabled={readOnly}
								onClick={runPreview}
							>
								测试脱敏效果
							</button>
						</div>
					</div>
				</div>
			)}

			{section === "limits" && (
				<LimitsPanel
					limits={limits}
					setLimits={setLimits}
					saveLimits={saveLimits}
					readOnly={readOnly}
					busy={busy || saving}
				/>
			)}

			{section === "notify" && (
				<div className="gov-grid">
					<div className="card">
						<div className="card-head">
							<h2>审批通知目标</h2>
							<div className="example-panel-actions">
								<Badge tone="neutral">{notifyTargets.length} 项</Badge>
								<ExamplePopover
									title="通知目标示例"
									fields={[
										{
											name: "加密存储",
											desc: "直接输入 Webhook URL / Bot Token，使用网关 secretKey 加密存库（编辑留空保持不变）",
										},
										{
											name: "外部引用",
											desc: "填写宿主环境变量名（如 LARK_WEBHOOK_URL、TG_BOT_TOKEN）",
										},
										{
											name: "lark / slack / telegram",
											desc: "分别配置各自所需的 Webhook、签名密钥或 Bot Token + Chat ID",
										},
										{ name: "events", desc: "订阅的审批生命周期事件列表" },
									]}
									code={notifyExample}
									tip="加密存储与外部引用可按渠道自由切换，密文绝不会在界面明文回显"
									onApply={() =>
										setNotifyTargets((prev) => [
											...prev,
											{
												_key: nextGovKey(),
												_mode: "store",
												type: "lark",
												url: "",
												secret: "",
												events: ["approval_requested", "break_glass"],
											},
										])
									}
									onCopy={() =>
										void guard(async () => {
											await copyText(notifyExample);
											notify("已复制通知配置示例");
										})
									}
								/>
								<button
									type="button"
									className="secondary small"
									onClick={() =>
										setNotifyTargets((prev) => [
											...prev,
											{
												_key: nextGovKey(),
												_mode: "store",
												type: "lark",
												url: "",
												secret: "",
												events: ["approval_requested", "break_glass"],
											},
										])
									}
								>
									添加渠道
								</button>
							</div>
						</div>
						<div className="form-stack">
							{notifyTargets.map((target, idx) => (
								<div className="subcard" key={target._key}>
									<div className="inline-row">
										<Select
											label="渠道类型"
											value={target.type || "lark"}
											options={notifyTypeOptions}
											onChange={(v) =>
												setNotifyTargets((prev) =>
													prev.map((t, i) =>
														i === idx ? { ...t, type: v } : t,
													),
												)
											}
										/>
										<Select
											label="凭据来源"
											value={target._mode}
											options={notifyCredentialModes}
											onChange={(v) =>
												setNotifyTargets((prev) =>
													prev.map((t, i) =>
														i === idx
															? { ...t, _mode: v as "store" | "ref" }
															: t,
													),
												)
											}
										/>
										<button
											type="button"
											className="danger-outline small"
											onClick={() =>
												setNotifyTargets((prev) =>
													prev.filter((_, i) => i !== idx),
												)
											}
										>
											删除
										</button>
									</div>
									<div className="form-grid">
										{target._mode === "store" ? (
											target.type === "telegram" ? (
												<>
													<label className="field">
														Bot Token
														<input
															type="password"
															placeholder={
																target.hasSecret
																	? "已加密保存（留空保持不变）"
																	: "输入 Telegram Bot Token"
															}
															value={target.secret ?? ""}
															onChange={(e) =>
																setNotifyTargets((prev) =>
																	prev.map((t, i) =>
																		i === idx
																			? { ...t, secret: e.target.value }
																			: t,
																	),
																)
															}
														/>
													</label>
													<label className="field">
														Chat ID
														<input
															className="mono"
															placeholder="例如 -1001234567890"
															value={target.chatId ?? ""}
															onChange={(e) =>
																setNotifyTargets((prev) =>
																	prev.map((t, i) =>
																		i === idx
																			? { ...t, chatId: e.target.value }
																			: t,
																	),
																)
															}
														/>
													</label>
													<label className="field">
														API 地址（可选）
														<input
															className="mono"
															placeholder={
																target.hasUrl
																	? "已加密保存（留空保持不变）"
																	: "留空默认官方 API"
															}
															value={target.url ?? ""}
															onChange={(e) =>
																setNotifyTargets((prev) =>
																	prev.map((t, i) =>
																		i === idx
																			? { ...t, url: e.target.value }
																			: t,
																	),
																)
															}
														/>
													</label>
												</>
											) : target.type === "slack" ? (
												<label className="field">
													Webhook URL
													<input
														type="password"
														placeholder={
															target.hasUrl
																? "已加密保存（留空保持不变）"
																: "输入 Slack Webhook URL"
														}
														value={target.url ?? ""}
														onChange={(e) =>
															setNotifyTargets((prev) =>
																prev.map((t, i) =>
																	i === idx ? { ...t, url: e.target.value } : t,
																),
															)
														}
													/>
												</label>
											) : (
												<>
													<label className="field">
														Webhook URL
														<input
															type="password"
															placeholder={
																target.hasUrl
																	? "已加密保存（留空保持不变）"
																	: "输入 Lark Webhook URL"
															}
															value={target.url ?? ""}
															onChange={(e) =>
																setNotifyTargets((prev) =>
																	prev.map((t, i) =>
																		i === idx
																			? { ...t, url: e.target.value }
																			: t,
																	),
																)
															}
														/>
													</label>
													<label className="field">
														签名密钥（可选）
														<input
															type="password"
															placeholder={
																target.hasSecret
																	? "已加密保存（留空保持不变）"
																	: "留空表示不启用签名"
															}
															value={target.secret ?? ""}
															onChange={(e) =>
																setNotifyTargets((prev) =>
																	prev.map((t, i) =>
																		i === idx
																			? { ...t, secret: e.target.value }
																			: t,
																	),
																)
															}
														/>
													</label>
												</>
											)
										) : target.type === "telegram" ? (
											<>
												<label className="field">
													Bot Token 环境变量名
													<input
														className="mono"
														placeholder="TG_BOT_TOKEN"
														value={target.secretEnv ?? ""}
														onChange={(e) =>
															setNotifyTargets((prev) =>
																prev.map((t, i) =>
																	i === idx
																		? { ...t, secretEnv: e.target.value }
																		: t,
																),
															)
														}
													/>
												</label>
												<label className="field">
													Chat ID
													<input
														className="mono"
														placeholder="例如 -1001234567890"
														value={target.chatId ?? ""}
														onChange={(e) =>
															setNotifyTargets((prev) =>
																prev.map((t, i) =>
																	i === idx
																		? { ...t, chatId: e.target.value }
																		: t,
																),
															)
														}
													/>
												</label>
												<label className="field">
													API 地址环境变量名（可选）
													<input
														className="mono"
														placeholder="TG_API_BASE"
														value={target.urlEnv ?? ""}
														onChange={(e) =>
															setNotifyTargets((prev) =>
																prev.map((t, i) =>
																	i === idx
																		? { ...t, urlEnv: e.target.value }
																		: t,
																),
															)
														}
													/>
												</label>
											</>
										) : target.type === "slack" ? (
											<label className="field">
												Webhook URL 环境变量名
												<input
													className="mono"
													placeholder="SLACK_WEBHOOK_URL"
													value={target.urlEnv ?? ""}
													onChange={(e) =>
														setNotifyTargets((prev) =>
															prev.map((t, i) =>
																i === idx
																	? { ...t, urlEnv: e.target.value }
																	: t,
															),
														)
													}
												/>
											</label>
										) : (
											<>
												<label className="field">
													Webhook URL 环境变量名
													<input
														className="mono"
														placeholder="LARK_WEBHOOK_URL"
														value={target.urlEnv ?? ""}
														onChange={(e) =>
															setNotifyTargets((prev) =>
																prev.map((t, i) =>
																	i === idx
																		? { ...t, urlEnv: e.target.value }
																		: t,
																),
															)
														}
													/>
												</label>
												<label className="field">
													签名密钥环境变量名（可选）
													<input
														className="mono"
														placeholder="LARK_WEBHOOK_SECRET"
														value={target.secretEnv ?? ""}
														onChange={(e) =>
															setNotifyTargets((prev) =>
																prev.map((t, i) =>
																	i === idx
																		? { ...t, secretEnv: e.target.value }
																		: t,
																),
															)
														}
													/>
												</label>
											</>
										)}
									</div>
									<div className="inline-row">
										{notifyEventOptions.map((ev) => {
											const active = (target.events ?? []).includes(ev.value);
											return (
												<button
													key={ev.value}
													type="button"
													className={`small ${active ? "chip-on" : "ghost"}`}
													onClick={() =>
														setNotifyTargets((prev) =>
															prev.map((t, i) => {
																if (i !== idx) return t;
																const cur = t.events ?? [];
																const next = cur.includes(ev.value)
																	? cur.filter((x) => x !== ev.value)
																	: [...cur, ev.value];
																return { ...t, events: next };
															}),
														)
													}
												>
													{ev.label}
												</button>
											);
										})}
									</div>
								</div>
							))}
							{notifyTargets.length === 0 && (
								<p className="dim">暂无通知渠道，点击右上角「添加渠道」配置</p>
							)}
						</div>
						<div className="card-foot">
							<button
								type="button"
								disabled={readOnly || busy || saving}
								onClick={saveNotify}
							>
								保存
							</button>
						</div>
					</div>

					<div className="card">
						<div className="card-head">
							<h2>发送测试通知</h2>
						</div>
						<div className="form-stack">
							<label className="field">
								测试消息内容
								<input
									value={notifyMsg}
									onChange={(e) => setNotifyMsg(e.target.value)}
								/>
							</label>
						</div>
						<div className="card-foot">
							<button
								type="button"
								className="secondary"
								disabled={readOnly || saving}
								onClick={sendNotifyTest}
							>
								发送测试通知
							</button>
						</div>
					</div>
				</div>
			)}

			{section === "policies" && (
				<>
					<div className="card">
						<div className="card-head">
							<h2>自定义 OPA 策略</h2>
							<ExamplePopover
								title="Rego 策略示例"
								fields={[
									{
										name: "package",
										desc: "必须以 airlock.custom.<名称> 声明",
									},
									{
										name: "decision",
										desc: "返回 allow / deny、reasons 与 obligations",
									},
									{
										name: "input",
										desc: "包含 tool、args、principal、environment 等上下文",
									},
								]}
								code={policyExample}
								tip="支持影子模式观测差异，确认无误再切到强制模式"
								onApply={() =>
									setPolDraft({
										...polDraft,
										name: polDraft.name || "require_ticket",
										rego: policyExample,
									})
								}
								onCopy={() =>
									void guard(async () => {
										await copyText(policyExample);
										notify("已复制策略示例");
									})
								}
							/>
						</div>
						<div className="form-stack">
							<div className="form-grid">
								<label className="field">
									策略名称
									<input
										placeholder="例如 require_ticket"
										value={polDraft.name}
										onChange={(e) => {
											const name = e.target.value;
											setPolDraft({
												...polDraft,
												name,
												version:
													name.trim() === polDraft.name.trim()
														? polDraft.version
														: undefined,
											});
										}}
									/>
								</label>
								<div className="field">
									执行模式
									<Select
										label="执行模式"
										value={polDraft.mode}
										options={[
											{ value: "shadow", label: "影子模式" },
											{ value: "enforce", label: "强制模式" },
										]}
										onChange={(v) =>
											setPolDraft({
												...polDraft,
												mode: v as "enforce" | "shadow",
											})
										}
									/>
								</div>
								<label className="choice toggle">
									<input
										type="checkbox"
										checked={polDraft.enabled}
										onChange={(e) =>
											setPolDraft({ ...polDraft, enabled: e.target.checked })
										}
									/>
									启用该策略
								</label>
							</div>
							<div className="form-pair">
								<label className="field">
									Rego 策略源码
									<textarea
										rows={8}
										className="mono"
										value={polDraft.rego}
										onChange={(e) =>
											setPolDraft({ ...polDraft, rego: e.target.value })
										}
									/>
								</label>
								<label className="field">
									单元测试
									<textarea
										rows={8}
										className="mono"
										value={polDraft.testRego ?? ""}
										onChange={(e) =>
											setPolDraft({ ...polDraft, testRego: e.target.value })
										}
									/>
								</label>
							</div>
						</div>
						<div className="card-foot">
							<button
								type="button"
								disabled={readOnly || busy || saving}
								onClick={savePolicy}
							>
								保存
							</button>
						</div>
					</div>

					<div className="card table-card">
						<div className="card-head">
							<h2>已保存的自定义策略</h2>
						</div>
						<table>
							<thead>
								<tr>
									<th>名称</th>
									<th>模式</th>
									<th>状态</th>
									<th>版本</th>
									<th />
								</tr>
							</thead>
							<tbody>
								{policies.map((p) => (
									<tr key={p.name}>
										<td className="mono">{p.name}</td>
										<td>
											<Badge tone={p.mode === "shadow" ? "warning" : "info"}>
												{p.mode}
											</Badge>
										</td>
										<td>
											{p.enabled ? (
												<Badge tone="success">启用</Badge>
											) : (
												<Badge tone="neutral">禁用</Badge>
											)}
										</td>
										<td>v{p.version ?? 1}</td>
										<td>
											<span className="actions">
												<button
													type="button"
													className="ghost small"
													onClick={() => setPolDraft(p)}
												>
													编辑
												</button>
												<button
													type="button"
													className="danger-outline small"
													disabled={readOnly || saving}
													onClick={() =>
														void guard(async () => {
															if (
																await askTOTP(
																	"删除策略",
																	`请输入管理员 TOTP 验证码以删除「${p.name}」`,
																	(code) => deletePolicy(p.name, code),
																	"删除",
																)
															) {
																setPolicies((current) =>
																	current.filter(
																		(item) => item.name !== p.name,
																	),
																);
															}
														})
													}
												>
													删除
												</button>
											</span>
										</td>
									</tr>
								))}
								{!policies.length && (
									<EmptyRow cols={5} text="暂无自定义 OPA 策略" />
								)}
							</tbody>
						</table>
					</div>
				</>
			)}

			{section === "extensions" && (
				<div className="gov-grid">
					<div className="card">
						<div className="card-head">
							<h2>编辑扩展配置</h2>
							<ExamplePopover
								title="扩展配置示例"
								fields={extExamples[extKind].fields}
								code={extExamples[extKind].code}
								onApply={() => setExtSpec(extExamples[extKind].code)}
								onCopy={() =>
									void guard(async () => {
										await copyText(extExamples[extKind].code);
										notify("已复制扩展配置示例");
									})
								}
							/>
						</div>
						<div className="form-stack">
							<div className="form-pair">
								<div className="field">
									扩展类型
									<Select
										label="扩展类型"
										value={extKind}
										options={[
											{ value: "llm/routes", label: "LLM 路由" },
											{ value: "a2a/agents", label: "A2A Agent" },
											{ value: "composites", label: "组合工具" },
										]}
										onChange={(v) => setExtKind(v as typeof extKind)}
									/>
								</div>
								<label className="field">
									名称 / ID
									<input
										placeholder={
											extKind === "composites"
												? "gateway.composite.pod_details"
												: "例如 default"
										}
										value={extName}
										onChange={(e) => setExtName(e.target.value)}
									/>
								</label>
							</div>
							<label className="field">
								配置 JSON
								<textarea
									rows={7}
									className="mono"
									value={extSpec}
									onChange={(e) => setExtSpec(e.target.value)}
								/>
							</label>
						</div>
						<div className="card-foot">
							<button
								type="button"
								disabled={readOnly || busy || saving}
								onClick={saveExt}
							>
								保存
							</button>
						</div>
					</div>

					<div className="card table-card">
						<div className="card-head">
							<h2>已配置的扩展项</h2>
						</div>
						<table>
							<thead>
								<tr>
									<th>名称</th>
									<th>更新人</th>
									<th />
								</tr>
							</thead>
							<tbody>
								{extItems.map((item) => (
									<tr key={item.name}>
										<td className="mono">{item.name}</td>
										<td>{item.updatedBy || <span className="dim">—</span>}</td>
										<td>
											<span className="actions">
												<button
													type="button"
													className="ghost small"
													onClick={() => {
														setExtName(item.name);
														setExtSpec(JSON.stringify(item.spec, null, 2));
													}}
												>
													编辑
												</button>
												<button
													type="button"
													className="danger-outline small"
													disabled={readOnly || saving}
													onClick={() =>
														void guard(async () => {
															if (
																await askTOTP(
																	"删除扩展项",
																	`请输入管理员 TOTP 验证码以删除「${item.name}」`,
																	(code) =>
																		deleteNamed(extKind, item.name, code),
																	"删除",
																)
															) {
																setExtensions((current) => ({
																	...current,
																	[extKind]: (current[extKind] ?? []).filter(
																		(record) => record.name !== item.name,
																	),
																}));
															}
														})
													}
												>
													删除
												</button>
											</span>
										</td>
									</tr>
								))}
								{!extItems.length && <EmptyRow cols={3} text="暂无记录" />}
							</tbody>
						</table>
					</div>
				</div>
			)}
		</section>
	);
}
