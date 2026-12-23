import { useQueryClient } from "@tanstack/react-query";
import {
	lazy,
	Suspense,
	useCallback,
	useEffect,
	useRef,
	useState,
} from "react";
import { useFeedback } from "../components/feedback.tsx";
import { SegmentedSwitch } from "../components/SegmentedSwitch.tsx";
import { RefreshButton } from "../components/ui.tsx";
import { ApiError } from "../lib/api.ts";
import {
	type CustomPolicyRecord,
	deleteNamed,
	deletePolicy,
	type EgressConfig,
	type EgressPreviewRequest,
	type EgressPreviewResult,
	type EgressSettings,
	getEgress,
	getLimits,
	getNotify,
	type LimitsConfig,
	listNamed,
	listPolicies,
	type NamedJSONRecord,
	type NotifyDTO,
	previewEgress,
	putEgress,
	putLimits,
	putNamed,
	putNotify,
	putPolicy,
	testNotify,
} from "../lib/governance.ts";
import { useBusy, useLatest, usePending } from "../lib/hooks.ts";
import { queryKeys } from "../lib/query.ts";
import type { ExtensionKind } from "./governance/ExtensionsPanel.tsx";
import type { KeyedNotifyDTO } from "./governance/NotifyPanel.tsx";

const EgressPanel = lazy(() =>
	import("./governance/EgressPanel.tsx").then((module) => ({
		default: module.EgressPanel,
	})),
);
const EgressRules = lazy(() =>
	import("./governance/EgressRules.tsx").then((module) => ({
		default: module.EgressRules,
	})),
);
const ExtensionsPanel = lazy(() =>
	import("./governance/ExtensionsPanel.tsx").then((module) => ({
		default: module.ExtensionsPanel,
	})),
);
const LimitsPanel = lazy(() =>
	import("./governance/LimitsPanel.tsx").then((module) => ({
		default: module.LimitsPanel,
	})),
);
const NotifyPanel = lazy(() =>
	import("./governance/NotifyPanel.tsx").then((module) => ({
		default: module.NotifyPanel,
	})),
);
const PoliciesPanel = lazy(() =>
	import("./governance/PoliciesPanel.tsx").then((module) => ({
		default: module.PoliciesPanel,
	})),
);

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
			const base: NotifyDTO = {
				...(id ? { id } : {}),
				type: type === "feishu" ? "lark" : type,
				events,
			};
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
	const loadedSections = useRef(new Set<Section>());
	const [saving, submit] = useBusy();
	const [busy, run] = useLatest();

	const [egress, setEgress] = useState<EgressSettings>({
		config: {},
		version: 0,
	});
	const [egressLoaded, setEgressLoaded] = useState(false);
	const [egressDraft, setEgressDraft] = useState<{
		text: string;
		version: number;
	} | null>(null);
	const [egressConflict, setEgressConflict] = useState(false);
	const conflict =
		egressConflict ||
		(egressDraft !== null && egressDraft.version !== egress.version);
	const updateEgressDraft = (text: string | null) => {
		setEgressDraft((current) =>
			text === null
				? null
				: { text, version: current?.version ?? egress.version },
		);
		if (text === null) setEgressConflict(false);
	};
	const [preview, setPreview] = useState<{
		input: string;
		result: EgressPreviewResult;
		draftKey: string | null;
		profile: string;
	} | null>(null);
	const [previewing, submitPreview] = useBusy();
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
		(force = true) => {
			if (
				section === "extensions" ||
				(!force && loadedSections.current.has(section))
			)
				return;
			return guard(() =>
				run(async (signal) => {
					const fetchOptions = {
						queryKey: [...queryKeys.governance, section],
						staleTime: force ? 0 : undefined,
					};
					switch (section) {
						case "egress": {
							const eg = await queryClient.fetchQuery({
								...fetchOptions,
								queryFn: ({ signal: querySignal }) => getEgress(querySignal),
							});
							if (!signal.aborted) {
								setEgress((current) =>
									eg.version >= current.version ? eg : current,
								);
								setEgressLoaded(true);
							}
							break;
						}
						case "limits": {
							const limits = await queryClient.fetchQuery({
								...fetchOptions,
								queryFn: ({ signal: querySignal }) => getLimits(querySignal),
							});
							if (!signal.aborted) setLimits(limits);
							break;
						}
						case "notify": {
							const rawTargets = await queryClient.fetchQuery({
								...fetchOptions,
								queryFn: ({ signal: querySignal }) => getNotify(querySignal),
							});
							const targets = Array.isArray(rawTargets) ? rawTargets : [];
							if (!signal.aborted)
								setNotifyTargets(
									targets.map((n) => ({
										...n,
										type: n.type === "feishu" ? "lark" : n.type,
										_mode: n.urlEnv || n.secretEnv ? "ref" : "store",
										_key: nextGovKey(),
									})),
								);
							break;
						}
						case "policies": {
							const policies = await queryClient.fetchQuery({
								...fetchOptions,
								queryFn: ({ signal: querySignal }) => listPolicies(querySignal),
							});
							if (!signal.aborted) setPolicies(policies);
							break;
						}
					}
					if (!signal.aborted) loadedSections.current.add(section);
				}),
			);
		},
		[run, guard, queryClient, section],
	);

	const [loadingExtensions, runExtensions] = useLatest();
	const loadExtensions = useCallback(
		(kind: ExtensionKind, force = true) =>
			guard(() =>
				runExtensions(async (signal) => {
					const items = await queryClient.fetchQuery({
						queryKey: [...queryKeys.governance, kind],
						staleTime: force ? 0 : undefined,
						queryFn: ({ signal: querySignal }) => listNamed(kind, querySignal),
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

	const reloadEgress = async () => {
		const next = await getEgress();
		setEgress((current) => (next.version >= current.version ? next : current));
		setEgressLoaded(true);
	};
	usePending("sync", () => {
		if (section === "egress")
			void reloadEgress().catch(() => {
				/* The page refresh action can retry. */
			});
	});

	const saveEgress = (draft: EgressConfig) =>
		void submit(() =>
			guard(async () => {
				if (!egressLoaded || conflict) return;
				const request = {
					config: draft,
					version: egressDraft?.version ?? egress.version,
				};
				const saved = await askTOTP(
					"保存脱敏规则",
					"请输入管理员 TOTP 验证码",
					async (code) => {
						try {
							return await putEgress(request, code);
						} catch (error) {
							if (!(error instanceof ApiError) || error.status !== 409)
								throw error;
							setEgressDraft(
								(current) =>
									current ?? {
										text: JSON.stringify(request.config, null, 2),
										version: request.version,
									},
							);
							setEgressConflict(true);
							return "conflict" as const;
						}
					},
					"保存",
				);
				if (saved === null || saved === true) return;
				if (saved === "conflict") {
					await reloadEgress();
					return;
				}
				setEgress((current) =>
					saved.version >= current.version ? saved : current,
				);
				setEgressDraft(null);
				notify("出站脱敏配置已保存，后台同步中");
			}),
		);

	const runPreview = (request: EgressPreviewRequest) =>
		void submitPreview(() =>
			guard(async () => {
				setPreview(null);
				const result = await previewEgress(request);
				setPreview({
					input: request.text,
					result,
					draftKey: egressDraft?.text ?? null,
					profile:
						request.profile || request.draft?.defaultProfile || "standard",
				});
			}),
		);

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
			<div className="editorial-header">
				<div>
					<h1 className="editorial-title">运行治理</h1>
				</div>
				<RefreshButton
					busy={busy || saving || loadingExtensions}
					onClick={() =>
						void (activeExtension ? loadExtensions(activeExtension) : load())
					}
				/>
			</div>

			<div className="gov-tabs">
				<SegmentedSwitch
					label="治理模块"
					value={section}
					options={sections}
					onChange={setSection}
				/>
			</div>

			<Suspense fallback={<div className="view-loading" aria-busy="true" />}>
				{section === "egress" && (
					<EgressPanel
						egress={egress.config}
						conflict={conflict}
						draftText={egressDraft?.text ?? null}
						setDraftText={updateEgressDraft}
						preview={
							preview?.draftKey === (egressDraft?.text ?? null) ? preview : null
						}
						runPreview={runPreview}
						saveEgress={saveEgress}
						readOnly={readOnly}
						busy={!egressLoaded || busy || saving || previewing}
						rulesSlot={
							<EgressRules
								config={egress.config}
								version={egress.version}
								conflict={conflict}
								draftText={egressDraft?.text ?? null}
								setDraftText={updateEgressDraft}
								saveEgress={saveEgress}
								readOnly={readOnly}
								busy={!egressLoaded || busy || saving || previewing}
							/>
						}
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
									setPolicies((cur) =>
										cur.filter((item) => item.name !== name),
									);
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
			</Suspense>
		</section>
	);
}
