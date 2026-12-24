import { useEffect, useRef, useState } from "react";
import type { ExtensionKind } from "@/features/governance/ExtensionsPanel.tsx";
import type {
	CustomPolicyRecord,
	EgressConfig,
	EgressPreviewRequest,
	EgressPreviewResult,
	EgressSettings,
	LimitsConfig,
	NotifyDTO,
} from "@/features/governance/governance.ts";
import type { KeyedNotifyDTO } from "@/features/governance/NotifyPanel.tsx";
import {
	useDeleteNamedMutation,
	useDeletePolicyMutation,
	useEgressQuery,
	useLimitsQuery,
	useNamedExtensionsQuery,
	useNotifyQuery,
	usePoliciesQuery,
	usePreviewEgressMutation,
	useSaveEgressMutation,
	useSaveLimitsMutation,
	useSaveNamedMutation,
	useSaveNotifyMutation,
	useSavePolicyMutation,
	useTestNotifyMutation,
} from "@/features/governance/queries.ts";
import { ApiError } from "@/shared/api/client.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export type GovernanceSection =
	| "egress"
	| "limits"
	| "notify"
	| "policies"
	| "extensions";

let govRowSeq = 1;
export const nextGovKey = () => `gov-${govRowSeq++}`;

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

export function useGovernanceState() {
	const { notify, fail, askTOTP } = useFeedback();
	const [section, setSection] = useState<GovernanceSection>("egress");

	const egressQ = useEgressQuery(section === "egress");
	const limitsQ = useLimitsQuery(section === "limits");
	const notifyQ = useNotifyQuery(section === "notify");
	const policiesQ = usePoliciesQuery(section === "policies");
	const [extKind, setExtKind] = useState<ExtensionKind>("llm/routes");
	const extQ = useNamedExtensionsQuery(extKind, section === "extensions");

	const saveEgressMut = useSaveEgressMutation();
	const previewEgressMut = usePreviewEgressMutation();
	const saveLimitsMut = useSaveLimitsMutation();
	const saveNotifyMut = useSaveNotifyMutation();
	const testNotifyMut = useTestNotifyMutation();
	const savePolicyMut = useSavePolicyMutation();
	const deletePolicyMut = useDeletePolicyMutation();
	const saveExtMut = useSaveNamedMutation(extKind);
	const deleteExtMut = useDeleteNamedMutation(extKind);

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

	const [limitsDraft, setLimitsDraft] = useState<LimitsConfig | null>(null);
	const limits = limitsDraft ?? limitsQ.data ?? {};
	const setLimits = (
		next: LimitsConfig | ((prev: LimitsConfig) => LimitsConfig),
	) => {
		setLimitsDraft((prev) =>
			typeof next === "function" ? next(prev ?? limitsQ.data ?? {}) : next,
		);
	};

	const [notifyDraft, setNotifyDraft] = useState<KeyedNotifyDTO[] | null>(null);
	const [notifySynced, setNotifySynced] = useState<KeyedNotifyDTO[] | null>(
		null,
	);
	useEffect(() => {
		if (!notifyQ.data) return;
		const targets = Array.isArray(notifyQ.data) ? notifyQ.data : [];
		setNotifySynced(
			targets.map((n) => ({
				...n,
				type: n.type === "feishu" ? "lark" : n.type,
				_mode: n.urlEnv || n.secretEnv ? "ref" : "store",
				_key: nextGovKey(),
			})),
		);
	}, [notifyQ.data]);
	const notifyTargets = notifyDraft ?? notifySynced ?? [];
	const setNotifyTargets = (
		next: KeyedNotifyDTO[] | ((prev: KeyedNotifyDTO[]) => KeyedNotifyDTO[]),
	) => {
		setNotifyDraft((prev) =>
			typeof next === "function" ? next(prev ?? notifySynced ?? []) : next,
		);
	};
	const [notifyMsg, setNotifyMsg] = useState("Airlock 控制台测试通知");

	const [polDraft, setPolDraft] = useState<CustomPolicyRecord>({
		name: "",
		rego: 'package airlock.custom.rule\nimport rego.v1\ndefault decision := {"decision": "allow", "reasons": [], "obligations": {}}\n',
		testRego: "",
		mode: "shadow",
		enabled: true,
	});
	const policies = policiesQ.data ?? [];

	const [drafts, setDrafts] = useState<
		Partial<Record<ExtensionKind, { name: string; spec: string }>>
	>({});
	const extItems = extQ.data ?? [];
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

	useEffect(() => {
		if (!egressQ.data) return;
		const eg = egressQ.data;
		setEgress((current) => (eg.version >= current.version ? eg : current));
		setEgressLoaded(true);
	}, [egressQ.data]);

	const reloadCurrent = () => {
		if (section === "egress") void egressQ.refetch();
		else if (section === "limits") void limitsQ.refetch();
		else if (section === "notify") void notifyQ.refetch();
		else if (section === "policies") void policiesQ.refetch();
		else void extQ.refetch();
	};

	const busy =
		egressQ.isFetching ||
		limitsQ.isFetching ||
		notifyQ.isFetching ||
		policiesQ.isFetching;
	const loadingExtensions = extQ.isFetching;
	const previewing = previewEgressMut.isPending;
	const saving =
		saveEgressMut.isPending ||
		saveLimitsMut.isPending ||
		saveNotifyMut.isPending ||
		testNotifyMut.isPending ||
		savePolicyMut.isPending ||
		deletePolicyMut.isPending ||
		saveExtMut.isPending ||
		deleteExtMut.isPending;

	const saveEgress = async (draft: EgressConfig) => {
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
					return await saveEgressMut.mutateAsync({
						settings: request,
						totp: code,
					});
				} catch (error) {
					if (!(error instanceof ApiError) || error.status !== 409) throw error;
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
		).catch((err) => {
			fail(err);
			return null;
		});
		if (saved === null || saved === true || typeof saved === "symbol") return;
		if (saved === "conflict") {
			void egressQ.refetch();
			return;
		}
		setEgress((current) =>
			saved.version >= current.version ? saved : current,
		);
		setEgressDraft(null);
		notify("出站脱敏配置已保存，后台同步中");
	};

	const previewReqSeq = useRef(0);
	const runPreview = (request: EgressPreviewRequest) => {
		const seq = ++previewReqSeq.current;
		setPreview(null);
		void previewEgressMut
			.mutateAsync(request)
			.then((result) => {
				if (seq !== previewReqSeq.current || typeof result !== "object") return;
				setPreview({
					input: request.text,
					result,
					draftKey: egressDraft?.text ?? null,
					profile:
						request.profile || request.draft?.defaultProfile || "standard",
				});
			})
			.catch(() => undefined);
	};

	const saveLimits = async () => {
		if (
			Object.values(limits).some(
				(v) => typeof v === "number" && (!Number.isSafeInteger(v) || v < 0),
			) ||
			(limits.repeatFailureLimit ?? 0) > 100
		) {
			fail(new Error("限额必须为非负整数，连续失败阈值最多为 100"));
			return;
		}
		const saved = await askTOTP(
			"保存限流配置",
			"请输入管理员 TOTP 验证码",
			(code) => saveLimitsMut.mutateAsync({ cfg: limits, totp: code }),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (saved) setLimitsDraft(null);
	};

	const saveNotify = async () => {
		const payload = toNotifyPayload(notifyTargets);
		const saved = await askTOTP(
			"保存通知配置",
			"请输入管理员 TOTP 验证码",
			(code) => saveNotifyMut.mutateAsync({ targets: payload, totp: code }),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!saved || typeof saved !== "object") return;
		setNotifyDraft(null);
		setNotifySynced(
			saved.map((n) => ({
				...n,
				_mode: n.urlEnv || n.secretEnv ? "ref" : "store",
				_key: nextGovKey(),
			})),
		);
	};

	const sendNotifyTest = async () => {
		const res = await askTOTP(
			"发送测试通知",
			"请输入管理员 TOTP 验证码",
			(code) => testNotifyMut.mutateAsync({ message: notifyMsg, totp: code }),
			"发送",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!res || typeof res !== "object") return;
		notify(
			`测试通知已发送 ${res.sent} 条${res.errors?.length ? `，失败：${res.errors.join("; ")}` : ""}`,
		);
	};

	const savePolicy = async () => {
		const name = polDraft.name.trim();
		if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(name) || !polDraft.rego.trim()) {
			fail(new Error("请输入有效的策略名称和 Rego 源码"));
			return;
		}
		const saved = await askTOTP(
			"保存自定义策略",
			"请输入管理员 TOTP 验证码",
			(code) =>
				savePolicyMut.mutateAsync({
					name,
					rec: { ...polDraft, name },
					totp: code,
				}),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!saved || typeof saved !== "object") return;
		setPolDraft((cur) => (cur === polDraft ? saved : cur));
		notify(
			`策略 ${saved.name} 编译测试通过并已保存（v${saved.version}），后台同步中`,
		);
	};

	const deletePolicy = (name: string) =>
		void askTOTP(
			"删除策略",
			`请输入管理员 TOTP 验证码以删除「${name}」`,
			(code) => deletePolicyMut.mutateAsync({ name, totp: code }),
			"删除",
		).catch((err) => fail(err));

	const saveExt = async () => {
		const name = extName.trim();
		if (
			!name ||
			(extKind === "composites" &&
				!/^gateway\.composite\.[A-Za-z0-9_.-]+$/.test(name))
		) {
			fail(
				new Error(
					extKind === "composites"
						? "请输入有效的 gateway.composite.* 名称"
						: "请输入名称",
				),
			);
			return;
		}
		let spec: unknown;
		try {
			spec = JSON.parse(extSpec);
		} catch {
			fail(new Error("配置必须为有效的 JSON"));
			return;
		}
		if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
			fail(new Error("配置必须为 JSON 对象"));
			return;
		}
		const saved = await askTOTP(
			"保存扩展项",
			"请输入管理员 TOTP 验证码",
			(code) => saveExtMut.mutateAsync({ name, spec, totp: code }),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!saved || typeof saved !== "object") return;
		setExtName("");
	};

	const deleteExt = (name: string) =>
		void askTOTP(
			"删除扩展项",
			`请输入管理员 TOTP 验证码以删除「${name}」`,
			(code) => deleteExtMut.mutateAsync({ name, totp: code }),
			"删除",
		).catch((err) => fail(err));

	return {
		section,
		setSection,
		egress,
		egressLoaded,
		egressDraft,
		conflict,
		updateEgressDraft,
		preview,
		runPreview,
		saveEgress,
		limits,
		setLimits,
		saveLimits,
		notifyTargets,
		setNotifyTargets,
		notifyMsg,
		setNotifyMsg,
		saveNotify,
		sendNotifyTest,
		policies,
		polDraft,
		setPolDraft,
		savePolicy,
		deletePolicy,
		extKind,
		setExtKind,
		extName,
		setExtName,
		extSpec,
		setExtSpec,
		extItems,
		saveExt,
		deleteExt,
		reloadCurrent,
		busy,
		saving,
		loadingExtensions,
		previewing,
	};
}
