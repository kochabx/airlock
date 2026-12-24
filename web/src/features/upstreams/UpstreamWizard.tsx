import { type FormEvent, useEffect, useReducer, useRef } from "react";
import { StepAuth } from "@/features/upstreams/StepAuth.tsx";
import { StepTransportHTTP } from "@/features/upstreams/StepTransportHTTP.tsx";
import { StepTransportOpenAPI } from "@/features/upstreams/StepTransportOpenAPI.tsx";
import { StepTransportStdio } from "@/features/upstreams/StepTransportStdio.tsx";
import {
	buildUpstreamConfig,
	createUpstream,
	draftFromRecord,
	emptyDraft,
	formatKVLines,
	parseKVLines,
	transportOptions,
	type UpstreamDraft,
	type UpstreamMount,
	updateUpstream,
} from "@/features/upstreams/upstreams.ts";
import {
	type EnvRow,
	initHttpAuth,
	initMountRows,
	initSecretEnvRows,
	type MountRow,
	nextRowKey,
	type SecretEnvRow,
	validateWizardDraft,
	type WizardTab,
} from "@/features/upstreams/wizardSchema.ts";
import type {
	DynamicUpstream,
	UpstreamCapabilities,
	UpstreamRule,
} from "@/shared/lib/types.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { SegmentedSwitch } from "@/shared/ui/SegmentedSwitch.tsx";
import { Badge, Modal, Select } from "@/shared/ui/ui.tsx";

interface Props {
	open: boolean;
	onClose: () => void;
	onSaved: (rec: DynamicUpstream) => void;
	caps: UpstreamCapabilities | null;
	editing?: DynamicUpstream | null;
	initialDraft?: Partial<UpstreamDraft>;
}

interface WizardState {
	draft: UpstreamDraft;
	envRows: EnvRow[];
	mountRows: MountRow[];
	secretEnvRows: SecretEnvRow[];
	initialStoreKeys: string[];
	httpAuthMode: "none" | "store" | "ref";
	httpStoreKey: string;
	httpHasSaved: boolean;
	httpSecretValue: string;
	httpExternalRef: string;
	operationKeys: string[];
	busy: boolean;
	readingSpec: boolean;
	tab: WizardTab;
	validationMessage: string;
}

type WizardAction =
	| {
			type: "setDraft";
			key: keyof UpstreamDraft;
			value: UpstreamDraft[keyof UpstreamDraft];
	  }
	| { type: "setEnvRows"; next: EnvRow[] | ((prev: EnvRow[]) => EnvRow[]) }
	| {
			type: "setMountRows";
			next: MountRow[] | ((prev: MountRow[]) => MountRow[]);
	  }
	| {
			type: "setSecretEnvRows";
			next: SecretEnvRow[] | ((prev: SecretEnvRow[]) => SecretEnvRow[]);
	  }
	| { type: "setHttpAuthMode"; mode: "none" | "store" | "ref" }
	| { type: "setHttpSecretValue"; value: string }
	| { type: "setHttpExternalRef"; value: string }
	| {
			type: "setOperationKeys";
			next: string[] | ((prev: string[]) => string[]);
	  }
	| { type: "setBusy"; busy: boolean }
	| { type: "setReadingSpec"; reading: boolean }
	| { type: "setTab"; tab: WizardTab }
	| { type: "setValidation"; tab?: WizardTab; message: string };

function initWizardState({
	editing,
	initialDraft,
}: {
	editing?: DynamicUpstream | null;
	initialDraft?: Partial<UpstreamDraft>;
}): WizardState {
	const draft = editing
		? draftFromRecord(editing)
		: { ...emptyDraft(), ...initialDraft };
	const envRows = Object.entries(parseKVLines(draft.envText)).map(
		([key, value]) => ({
			id: nextRowKey(),
			key,
			value,
		}),
	);
	const secretEnvRows = initSecretEnvRows(
		draft.secretEnvText,
		draft.name,
		editing?.secretKeys,
	);
	const initialStoreKeys = secretEnvRows
		.filter(
			(r): r is SecretEnvRow & { storeKey: string } =>
				r.mode === "store" && r.hasSaved && Boolean(r.storeKey),
		)
		.map((r) => r.storeKey);
	const initHttp = initHttpAuth(
		draft.secretRef,
		draft.name,
		editing?.secretKeys,
		editing?.hasSecret,
	);
	return {
		draft,
		envRows,
		mountRows: initMountRows(draft.mounts),
		secretEnvRows,
		initialStoreKeys,
		httpAuthMode: initHttp.mode,
		httpStoreKey: initHttp.storeKey,
		httpHasSaved: initHttp.hasSaved,
		httpSecretValue: "",
		httpExternalRef: initHttp.externalRef,
		operationKeys: draft.openapiOperations.map(() => nextRowKey()),
		busy: false,
		readingSpec: false,
		tab: "basic",
		validationMessage: "",
	};
}

function wizardReducer(state: WizardState, action: WizardAction): WizardState {
	switch (action.type) {
		case "setDraft":
			return {
				...state,
				validationMessage: "",
				draft: { ...state.draft, [action.key]: action.value },
			};
		case "setEnvRows":
			return {
				...state,
				envRows:
					typeof action.next === "function"
						? action.next(state.envRows)
						: action.next,
			};
		case "setMountRows":
			return {
				...state,
				validationMessage: "",
				mountRows:
					typeof action.next === "function"
						? action.next(state.mountRows)
						: action.next,
			};
		case "setSecretEnvRows":
			return {
				...state,
				secretEnvRows:
					typeof action.next === "function"
						? action.next(state.secretEnvRows)
						: action.next,
			};
		case "setHttpAuthMode":
			return { ...state, validationMessage: "", httpAuthMode: action.mode };
		case "setHttpSecretValue":
			return { ...state, httpSecretValue: action.value };
		case "setHttpExternalRef":
			return { ...state, httpExternalRef: action.value };
		case "setOperationKeys":
			return {
				...state,
				operationKeys:
					typeof action.next === "function"
						? action.next(state.operationKeys)
						: action.next,
			};
		case "setBusy":
			return { ...state, busy: action.busy };
		case "setReadingSpec":
			return { ...state, readingSpec: action.reading };
		case "setTab":
			return { ...state, tab: action.tab };
		case "setValidation":
			return {
				...state,
				tab: action.tab ?? state.tab,
				validationMessage: action.message,
			};
	}
}

export function UpstreamWizard({ open, ...props }: Props) {
	return open ? <UpstreamForm key={props.editing?.name} {...props} /> : null;
}

function UpstreamForm({
	onClose,
	onSaved,
	caps,
	editing,
	initialDraft,
}: Omit<Props, "open">) {
	const { notify, fail, guard, askTOTP } = useFeedback();
	const [state, dispatch] = useReducer(
		wizardReducer,
		{ editing, initialDraft },
		initWizardState,
	);
	const submitting = useRef(false);
	const modalBodyRef = useRef<HTMLDivElement>(null);
	const {
		draft,
		envRows,
		mountRows,
		secretEnvRows,
		initialStoreKeys,
		httpAuthMode,
		httpStoreKey,
		httpHasSaved,
		httpSecretValue,
		httpExternalRef,
		operationKeys,
		busy,
		readingSpec,
		tab,
		validationMessage,
	} = state;

	useEffect(() => {
		if (validationMessage) {
			modalBodyRef.current?.scrollTo?.({ top: 0, behavior: "smooth" });
		}
	}, [validationMessage]);

	const set = <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) => {
		dispatch({ type: "setDraft", key: k, value: v });
	};

	const handleSubmit = (e: FormEvent) => {
		e.preventDefault();
		if (submitting.current || readingSpec) return;
		dispatch({ type: "setValidation", message: "" });
		const validationErr = validateWizardDraft(
			draft,
			Boolean(editing),
			httpAuthMode !== "none",
		);
		if (validationErr) {
			dispatch({
				type: "setValidation",
				tab: validationErr.tab,
				message: validationErr.message,
			});
			return;
		}
		const upstreamName = draft.name.trim();
		const secretsMap: Record<string, string> = {};
		const secretDeletes: string[] = [];
		const submitDraft: UpstreamDraft = { ...draft };

		if (draft.transport === "stdio") {
			const envMap: Record<string, string> = {};
			for (const row of envRows) {
				const k = row.key.trim();
				if (k) envMap[k] = row.value;
			}
			submitDraft.envText = formatKVLines(envMap);
			const mounts: UpstreamMount[] = [];
			const seenMountPaths = new Set<string>();
			for (const row of mountRows) {
				const name = row.name.trim();
				const mountPath = row.mountPath.trim();
				const key = row.key.trim();
				if (!name && !mountPath && !key) continue;
				if (!name || !mountPath) {
					dispatch({
						type: "setValidation",
						tab: "basic",
						message: "请填写卷挂载的资源名称和容器挂载路径",
					});
					return;
				}
				if (name.startsWith("airlock-")) {
					dispatch({
						type: "setValidation",
						tab: "basic",
						message: `挂载资源名称 ${name} 不能使用保留前缀 airlock-`,
					});
					return;
				}
				if (!mountPath.startsWith("/")) {
					dispatch({
						type: "setValidation",
						tab: "basic",
						message: `容器挂载路径 ${mountPath} 必须以 / 开头`,
					});
					return;
				}
				if (seenMountPaths.has(mountPath)) {
					dispatch({
						type: "setValidation",
						tab: "basic",
						message: `容器挂载路径 ${mountPath} 重复`,
					});
					return;
				}
				seenMountPaths.add(mountPath);
				mounts.push({
					kind: row.kind,
					name,
					mountPath,
					...(key ? { key } : {}),
				});
			}
			submitDraft.mounts = mounts;
			const secretEnvMap: Record<string, string> = {};
			const activeStoreKeys = new Set<string>();
			for (const row of secretEnvRows) {
				const envName = row.envName.trim();
				if (!envName) continue;
				if (row.mode === "store") {
					if (!row.hasSaved && !row.value) {
						dispatch({ type: "setTab", tab: "auth" });
						fail(new Error(`请输入加密环境变量 ${envName} 的凭据值`));
						return;
					}
					const key = row.storeKey || envName;
					secretEnvMap[envName] = `store:${upstreamName}#${key}`;
					activeStoreKeys.add(key);
					if (row.value) secretsMap[key] = row.value;
				} else {
					if (!row.externalRef.trim()) {
						dispatch({ type: "setTab", tab: "auth" });
						fail(new Error(`请输入环境变量 ${envName} 的外部凭据引用`));
						return;
					}
					secretEnvMap[envName] = row.externalRef.trim();
				}
			}
			submitDraft.secretEnvText = formatKVLines(secretEnvMap);
			for (const oldKey of initialStoreKeys) {
				if (!activeStoreKeys.has(oldKey)) secretDeletes.push(oldKey);
			}
			if (httpHasSaved && httpStoreKey && !activeStoreKeys.has(httpStoreKey)) {
				secretDeletes.push(httpStoreKey);
			}
		} else {
			if (httpAuthMode === "store") {
				if (!httpHasSaved && !httpSecretValue) {
					dispatch({ type: "setTab", tab: "auth" });
					fail(new Error("请输入鉴权凭据值"));
					return;
				}
				const key = httpStoreKey || "token";
				submitDraft.secretRef = `store:${upstreamName}#${key}`;
				if (httpSecretValue) secretsMap[key] = httpSecretValue;
				for (const oldKey of initialStoreKeys) {
					if (oldKey !== key) secretDeletes.push(oldKey);
				}
			} else if (httpAuthMode === "ref") {
				if (!httpExternalRef.trim()) {
					dispatch({ type: "setTab", tab: "auth" });
					fail(new Error("请输入外部凭据引用"));
					return;
				}
				submitDraft.secretRef = httpExternalRef.trim();
				if (httpHasSaved && httpStoreKey) secretDeletes.push(httpStoreKey);
				for (const oldKey of initialStoreKeys) secretDeletes.push(oldKey);
			} else {
				submitDraft.secretRef = "";
				if (httpHasSaved && httpStoreKey) secretDeletes.push(httpStoreKey);
				for (const oldKey of initialStoreKeys) secretDeletes.push(oldKey);
			}
		}

		if (Object.keys(secretsMap).length > 0 && caps && !caps.encryptionEnabled) {
			dispatch({ type: "setTab", tab: "auth" });
			fail(new Error("网关未配置 secretKey，无法加密存储动态凭据"));
			return;
		}

		submitting.current = true;
		dispatch({ type: "setBusy", busy: true });
		void guard(async () => {
			try {
				const upstream = buildUpstreamConfig(submitDraft, editing?.upstream);
				const rules = draft.rules.map((r) => {
					const scope = (r.scope?.trim() || undefined) as UpstreamRule["scope"];
					const scopeArg = scope ? r.scopeArg?.trim() || undefined : undefined;
					return { ...r, upstream: upstreamName, scope, scopeArg };
				});
				let saved: DynamicUpstream | true | null;
				if (editing) {
					saved = await askTOTP(
						"保存上游变更",
						`请输入管理员 TOTP 验证码以保存「${editing.name}」的更改`,
						(code) =>
							updateUpstream(
								editing.name,
								{
									enabled: draft.enabled,
									version: editing.version,
									upstream,
									rules,
									secretAction: "keep",
									secrets:
										Object.keys(secretsMap).length > 0 ? secretsMap : undefined,
									secretDeletes:
										secretDeletes.length > 0 ? secretDeletes : undefined,
								},
								code,
							),
						"保存",
					);
					if (saved && saved !== true) {
						notify(
							`已更新上游 ${saved.name}（版本 ${saved.version}），后台同步中`,
						);
					}
				} else {
					saved = await askTOTP(
						"安装动态上游",
						`请输入管理员 TOTP 验证码以安装「${upstreamName}」`,
						(code) =>
							createUpstream(
								{
									name: upstreamName,
									enabled: draft.enabled,
									upstream,
									rules,
									secrets:
										Object.keys(secretsMap).length > 0 ? secretsMap : undefined,
								},
								code,
							),
						"安装",
					);
					if (saved && saved !== true) {
						notify(
							`已安装上游 ${saved.name}，后台同步中；同步完成后请前往「工具目录」审核暴露工具`,
						);
					}
				}
				if (saved && saved !== true) {
					onSaved(saved);
					onClose();
				}
			} finally {
				submitting.current = false;
				dispatch({ type: "setBusy", busy: false });
			}
		});
	};

	return (
		<Modal
			open
			raw
			title={editing ? `编辑上游：${editing.name}` : "安装动态上游"}
			onClose={onClose}
		>
			<form className="modal-form" noValidate onSubmit={handleSubmit}>
				<div className="modal-body" ref={modalBodyRef}>
					{validationMessage && <p role="alert">{validationMessage}</p>}
					<div className="inline-row">
						<SegmentedSwitch
							label="配置步骤"
							value={tab}
							onChange={(v) =>
								dispatch({ type: "setTab", tab: v as WizardTab })
							}
							options={[
								{ value: "basic", label: "基础配置" },
								{ value: "auth", label: "鉴权凭据" },
							]}
						/>
						{draft.transport === "stdio" &&
							caps?.containerEnabled &&
							caps.runnerDriver && (
								<Badge tone="info">执行器: {caps.runnerDriver}</Badge>
							)}
					</div>

					{tab === "basic" && (
						<div className="form-stack">
							{editing && draft.rules.length > 0 && (
								<div className="inline-row">
									<span className="dim">
										该上游包含 {draft.rules.length}{" "}
										条旧版暴露规则（建议迁移至「工具目录」统一管理）
									</span>
									<button
										type="button"
										className="ghost small"
										onClick={() => set("rules", [])}
									>
										清除旧规则
									</button>
								</div>
							)}
							<div className="form-grid">
								<label className="field">
									上游名称
									<input
										value={draft.name}
										disabled={Boolean(editing)}
										placeholder="例如 github-mcp"
										onChange={(e) => set("name", e.target.value)}
									/>
								</label>
								<div className="field">
									传输协议
									<Select
										label="传输协议"
										value={draft.transport}
										options={transportOptions}
										onChange={(v) =>
											set("transport", v as UpstreamDraft["transport"])
										}
									/>
								</div>
								<label className="choice toggle">
									<input
										type="checkbox"
										checked={draft.enabled}
										onChange={(e) => set("enabled", e.target.checked)}
									/>
									启用该上游
								</label>
							</div>
							{draft.transport === "stdio" && (
								<StepTransportStdio
									draft={draft}
									set={set}
									caps={caps}
									envRows={envRows}
									setEnvRows={(next) => dispatch({ type: "setEnvRows", next })}
									mountRows={mountRows}
									setMountRows={(next) =>
										dispatch({ type: "setMountRows", next })
									}
								/>
							)}
							{(draft.transport === "http" ||
								draft.transport === "openapi") && (
								<div className="form-stack">
									<StepTransportHTTP draft={draft} set={set} />
									{draft.transport === "openapi" && (
										<StepTransportOpenAPI
											draft={draft}
											set={set}
											operationKeys={operationKeys}
											setOperationKeys={(next) =>
												dispatch({ type: "setOperationKeys", next })
											}
											readingSpec={readingSpec}
											setReadingSpec={(reading) =>
												dispatch({ type: "setReadingSpec", reading })
											}
										/>
									)}
								</div>
							)}
						</div>
					)}

					{tab === "auth" && (
						<StepAuth
							transport={draft.transport}
							caps={caps}
							secretEnvRows={secretEnvRows}
							setSecretEnvRows={(next) =>
								dispatch({ type: "setSecretEnvRows", next })
							}
							httpAuthMode={httpAuthMode}
							setHttpAuthMode={(mode) =>
								dispatch({ type: "setHttpAuthMode", mode })
							}
							httpHasSaved={httpHasSaved}
							httpSecretValue={httpSecretValue}
							setHttpSecretValue={(value) =>
								dispatch({ type: "setHttpSecretValue", value })
							}
							httpExternalRef={httpExternalRef}
							setHttpExternalRef={(value) =>
								dispatch({ type: "setHttpExternalRef", value })
							}
						/>
					)}
				</div>

				<div className="modal-foot">
					<button type="button" className="ghost" onClick={onClose}>
						取消
					</button>
					<button type="submit" disabled={busy || readingSpec}>
						{busy ? "保存中…" : editing ? "保存" : "安装"}
					</button>
				</div>
			</form>
		</Modal>
	);
}
