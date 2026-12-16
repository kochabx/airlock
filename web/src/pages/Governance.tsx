import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { SegmentedSwitch } from "../components/SegmentedSwitch.tsx";
import { PageHead, RefreshButton } from "../components/ui.tsx";
import {
	type CustomPolicyRecord,
	deleteNamed,
	deletePolicy,
	type EgressConfig,
	getEgress,
	getLimits,
	getNotify,
	type LimitsConfig,
	listNamed,
	listPolicies,
	type NamedJSONRecord,
	type NotifyDTO,
	parseCSVList,
	previewEgress,
	putEgress,
	putLimits,
	putNamed,
	putNotify,
	putPolicy,
	testNotify,
} from "../lib/governance.ts";
import { useBusy, useLatest } from "../lib/hooks.ts";
import { queryKeys } from "../lib/query.ts";
import {
	EgressPanel,
	type KeyedEgressRule,
} from "./governance/EgressPanel.tsx";
import {
	type ExtensionKind,
	ExtensionsPanel,
} from "./governance/ExtensionsPanel.tsx";
import { LimitsPanel } from "./governance/LimitsPanel.tsx";
import { type KeyedNotifyDTO, NotifyPanel } from "./governance/NotifyPanel.tsx";
import { PoliciesPanel } from "./governance/PoliciesPanel.tsx";

type Section = "egress" | "limits" | "notify" | "policies" | "extensions";

const sections: { value: Section; label: string }[] = [
	{ value: "egress", label: "出站脱敏" },
	{ value: "limits", label: "限流防护" },
	{ value: "notify", label: "审批通知" },
	{ value: "policies", label: "OPA 策略" },
	{ value: "extensions", label: "扩展路由" },
];

let govRowSeq = 1;
const nextGovKey = () => `gov-${govRowSeq++}`;

function toNotifyPayload(targets: KeyedNotifyDTO[]): NotifyDTO[] {
	return targets.map(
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
			if (type === "slack") return { ...base, urlEnv: urlEnv?.trim() };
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
}

export function Governance({ readOnly = false }: { readOnly?: boolean }) {
	const { guard, notify, askTOTP } = useFeedback();
	const queryClient = useQueryClient();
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
		setDrafts((cur) => ({
			...cur,
			[extKind]: { spec: cur[extKind]?.spec ?? "{}", name },
		}));
	const setExtSpec = (spec: string) =>
		setDrafts((cur) => ({
			...cur,
			[extKind]: { name: cur[extKind]?.name ?? "", spec },
		}));

	const load = useCallback(
		(force = true) =>
			guard(() =>
				run(async (signal) => {
					const [eg, lim, ntf, pols] = await queryClient.fetchQuery({
						queryKey: [...queryKeys.governance, "settings"],
						staleTime: force ? 0 : undefined,
						queryFn: () =>
							Promise.all([
								getEgress(),
								getLimits(),
								getNotify(),
								listPolicies(),
							]),
					});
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
		[run, guard, queryClient],
	);
	const [loadingExtensions, runExtensions] = useLatest();
	const loadExtensions = useCallback(
		(kind: ExtensionKind, force = true) =>
			guard(() =>
				runExtensions(async (signal) => {
					const items = await queryClient.fetchQuery({
						queryKey: [...queryKeys.governance, kind],
						staleTime: force ? 0 : undefined,
						queryFn: () => listNamed(kind),
					});
					if (!signal.aborted)
						setExtensions((cur) => ({ ...cur, [kind]: items }));
				}),
			),
		[guard, runExtensions, queryClient],
	);

	useEffect(() => {
		void load(false);
	}, [load]);

	const activeExtension = section === "extensions" ? extKind : null;
	useEffect(() => {
		if (activeExtension) void loadExtensions(activeExtension, false);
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
				if (saved) notify("出站脱敏配置已保存，后台同步中");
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
						(v) => typeof v === "number" && (!Number.isSafeInteger(v) || v < 0),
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
				if (saved) notify("限流与循环防护配置已保存，后台同步中");
			}),
		);

	const saveNotify = () =>
		void submit(() =>
			guard(async () => {
				const payload = toNotifyPayload(notifyTargets);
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
				notify("审批通知目标已保存，后台同步中");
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
				setPolDraft((cur) => (cur === polDraft ? saved : cur));
				notify(
					`策略 ${saved.name} 编译测试通过并已保存（v${saved.version}），后台同步中`,
				);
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
				setExtensions((cur) => ({
					...cur,
					[extKind]: [
						...(cur[extKind] ?? []).filter((item) => item.name !== name),
						saved,
					],
				}));
				notify(`已保存 ${extName}，后台同步中`);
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
				<EgressPanel
					egress={egress}
					allowKeysText={allowKeysText}
					setAllowKeysText={setAllowKeysText}
					egressRules={egressRules}
					setEgressRules={setEgressRules}
					nextKey={nextGovKey}
					previewInput={previewInput}
					setPreviewInput={setPreviewInput}
					previewOutput={previewOutput}
					runPreview={runPreview}
					saveEgress={saveEgress}
					readOnly={readOnly}
					busy={busy || saving}
				/>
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
				<NotifyPanel
					notifyTargets={notifyTargets}
					setNotifyTargets={setNotifyTargets}
					nextKey={nextGovKey}
					notifyMsg={notifyMsg}
					setNotifyMsg={setNotifyMsg}
					saveNotify={saveNotify}
					sendNotifyTest={sendNotifyTest}
					readOnly={readOnly}
					busy={busy || saving}
					saving={saving}
				/>
			)}
			{section === "policies" && (
				<PoliciesPanel
					policies={policies}
					polDraft={polDraft}
					setPolDraft={setPolDraft}
					savePolicy={savePolicy}
					onDeletePolicy={(name) =>
						void guard(async () => {
							if (
								await askTOTP(
									"删除策略",
									`请输入管理员 TOTP 验证码以删除「${name}」`,
									(code) => deletePolicy(name, code),
									"删除",
								)
							) {
								setPolicies((cur) => cur.filter((item) => item.name !== name));
							}
						})
					}
					readOnly={readOnly}
					busy={busy || saving}
					saving={saving}
				/>
			)}
			{section === "extensions" && (
				<ExtensionsPanel
					extKind={extKind}
					setExtKind={setExtKind}
					extName={extName}
					setExtName={setExtName}
					extSpec={extSpec}
					setExtSpec={setExtSpec}
					extItems={extItems}
					saveExt={saveExt}
					onDeleteExt={(name) =>
						void guard(async () => {
							if (
								await askTOTP(
									"删除扩展项",
									`请输入管理员 TOTP 验证码以删除「${name}」`,
									(code) => deleteNamed(extKind, name, code),
									"删除",
								)
							) {
								setExtensions((cur) => ({
									...cur,
									[extKind]: (cur[extKind] ?? []).filter(
										(record) => record.name !== name,
									),
								}));
							}
						})
					}
					readOnly={readOnly}
					busy={busy || saving}
					saving={saving}
				/>
			)}
		</section>
	);
}
