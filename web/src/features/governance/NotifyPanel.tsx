import type { NotifyDTO } from "@/features/governance/governance.ts";
import { copyText } from "@/shared/lib/format.ts";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Badge, Select } from "@/shared/ui/ui.tsx";

export type KeyedNotifyDTO = NotifyDTO & {
	_key: string;
	_mode: "store" | "ref";
};

const notifyTypeOptions = [
	{ value: "lark", label: "Lark" },
	{ value: "feishu", label: "飞书 (Feishu)" },
	{ value: "slack", label: "Slack" },
	{ value: "telegram", label: "Telegram" },
	{ value: "dingtalk", label: "钉钉 (DingTalk)" },
	{ value: "wecom", label: "企业微信 (WeCom)" },
	{ value: "webhook", label: "通用 Webhook" },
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

const defaultNotifyEvents = ["approval_requested", "break_glass"] as const;

const notifyExample = JSON.stringify(
	[
		{
			type: "lark",
			urlEnv: "LARK_WEBHOOK_URL",
			secretEnv: "LARK_WEBHOOK_SECRET",
			events: [...defaultNotifyEvents],
		},
		{
			type: "slack",
			urlEnv: "SLACK_WEBHOOK_URL",
			events: [...defaultNotifyEvents],
		},
		{
			type: "telegram",
			secretEnv: "TG_BOT_TOKEN",
			chatId: "-1001234567890",
			events: [...defaultNotifyEvents],
		},
	],
	null,
	2,
);

type CredentialField = {
	key: "url" | "urlEnv" | "secret" | "secretEnv" | "chatId";
	label: string;
	placeholder: string;
	password?: boolean;
	mono?: boolean;
};

function fieldsForTarget(target: KeyedNotifyDTO): CredentialField[] {
	const kept = (has: boolean | undefined, fallback: string) =>
		has ? "已加密保存（留空保持不变）" : fallback;
	if (target._mode === "store") {
		if (target.type === "telegram") {
			return [
				{
					key: "secret",
					label: "Bot Token",
					password: true,
					placeholder: kept(target.hasSecret, "输入 Telegram Bot Token"),
				},
				{
					key: "chatId",
					label: "Chat ID",
					mono: true,
					placeholder: "例如 -1001234567890",
				},
				{
					key: "url",
					label: "API 地址（可选）",
					mono: true,
					placeholder: kept(target.hasUrl, "留空默认官方 API"),
				},
			];
		}
		if (target.type === "slack" || target.type === "wecom") {
			return [
				{
					key: "url",
					label: "Webhook URL",
					password: true,
					placeholder: kept(
						target.hasUrl,
						target.type === "wecom"
							? "输入企业微信 Webhook URL"
							: "输入 Slack Webhook URL",
					),
				},
			];
		}
		return [
			{
				key: "url",
				label: "Webhook URL",
				password: true,
				placeholder: kept(target.hasUrl, "输入 Webhook URL"),
			},
			{
				key: "secret",
				label: "签名密钥（可选）",
				password: true,
				placeholder: kept(target.hasSecret, "留空表示不启用签名"),
			},
		];
	}
	if (target.type === "telegram") {
		return [
			{
				key: "secretEnv",
				label: "Bot Token 环境变量名",
				mono: true,
				placeholder: "TG_BOT_TOKEN",
			},
			{
				key: "chatId",
				label: "Chat ID",
				mono: true,
				placeholder: "例如 -1001234567890",
			},
			{
				key: "urlEnv",
				label: "API 地址环境变量名（可选）",
				mono: true,
				placeholder: "TG_API_BASE",
			},
		];
	}
	if (target.type === "slack" || target.type === "wecom") {
		return [
			{
				key: "urlEnv",
				label: "Webhook URL 环境变量名",
				mono: true,
				placeholder:
					target.type === "wecom" ? "WECOM_WEBHOOK_URL" : "SLACK_WEBHOOK_URL",
			},
		];
	}
	return [
		{
			key: "urlEnv",
			label: "Webhook URL 环境变量名",
			mono: true,
			placeholder: "LARK_WEBHOOK_URL",
		},
		{
			key: "secretEnv",
			label: "签名密钥环境变量名（可选）",
			mono: true,
			placeholder: "LARK_WEBHOOK_SECRET",
		},
	];
}

export function NotifyPanel({
	notifyTargets,
	setNotifyTargets,
	nextKey,
	notifyMsg,
	setNotifyMsg,
	saveNotify,
	sendNotifyTest,
	readOnly,
	busy,
	saving,
}: {
	notifyTargets: KeyedNotifyDTO[];
	setNotifyTargets: React.Dispatch<React.SetStateAction<KeyedNotifyDTO[]>>;
	nextKey: () => string;
	notifyMsg: string;
	setNotifyMsg: (v: string) => void;
	saveNotify: () => void;
	sendNotifyTest: () => void;
	readOnly: boolean;
	busy: boolean;
	saving: boolean;
}) {
	const { guard, notify } = useFeedback();

	const addTarget = () =>
		setNotifyTargets((prev) => [
			...prev,
			{
				_key: nextKey(),
				_mode: "store",
				type: "lark",
				url: "",
				secret: "",
				events: [...defaultNotifyEvents],
			},
		]);

	const patchTarget = (idx: number, patch: Partial<KeyedNotifyDTO>) =>
		setNotifyTargets((prev) =>
			prev.map((t, i) => (i === idx ? { ...t, ...patch } : t)),
		);

	return (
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
							onApply={readOnly ? undefined : addTarget}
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
							disabled={readOnly}
							onClick={addTarget}
						>
							添加渠道
						</button>
					</div>
				</div>
				<fieldset
					disabled={readOnly}
					className="form-stack"
					style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
				>
					{notifyTargets.map((target, idx) => (
						<div className="subcard" key={target._key}>
							<div className="inline-row">
								<Select
									label="渠道类型"
									value={target.type || "lark"}
									options={notifyTypeOptions}
									onChange={(v) =>
										patchTarget(idx, { type: v as NotifyDTO["type"] })
									}
								/>
								<Select
									label="凭据来源"
									value={target._mode}
									options={notifyCredentialModes}
									onChange={(v) =>
										patchTarget(idx, { _mode: v as "store" | "ref" })
									}
								/>
								<button
									type="button"
									className="danger-outline small"
									onClick={() =>
										setNotifyTargets((prev) => prev.filter((_, i) => i !== idx))
									}
								>
									删除
								</button>
							</div>
							<div className="form-grid">
								{fieldsForTarget(target).map((field) => (
									<label className="field" key={field.key}>
										{field.label}
										<input
											type={field.password ? "password" : undefined}
											className={field.mono ? "mono" : undefined}
											placeholder={field.placeholder}
											value={target[field.key] ?? ""}
											onChange={(e) =>
												patchTarget(idx, { [field.key]: e.target.value })
											}
										/>
									</label>
								))}
							</div>
							<div className="inline-row">
								{notifyEventOptions.map((ev) => {
									const effectiveEvents =
										target.events && target.events.length > 0
											? target.events
											: [...defaultNotifyEvents];
									const active = effectiveEvents.includes(ev.value);
									return (
										<button
											key={ev.value}
											type="button"
											className={`small ${active ? "chip-on" : "ghost"}`}
											onClick={() => {
												const next = effectiveEvents.includes(ev.value)
													? effectiveEvents.filter((x) => x !== ev.value)
													: [...effectiveEvents, ev.value];
												patchTarget(idx, { events: next });
											}}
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
				</fieldset>
				<div className="card-foot">
					<button
						type="button"
						disabled={readOnly || busy}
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
							disabled={readOnly}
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
	);
}
