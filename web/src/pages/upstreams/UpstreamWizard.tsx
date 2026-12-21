import { type FormEvent, useRef, useState } from "react";
import { useFeedback } from "../../components/feedback.tsx";
import { SegmentedSwitch } from "../../components/SegmentedSwitch.tsx";
import { Badge, Modal, Select } from "../../components/ui.tsx";
import type {
	DynamicUpstream,
	UpstreamCapabilities,
	UpstreamRule,
} from "../../lib/types.ts";
import {
	buildUpstreamConfig,
	createUpstream,
	draftFromRecord,
	emptyDraft,
	formatKVLines,
	parseKVLines,
	transportOptions,
	type UpstreamDraft,
	updateUpstream,
} from "../../lib/upstreams.ts";
import { StepAuth } from "./StepAuth.tsx";
import { StepTransportHTTP } from "./StepTransportHTTP.tsx";
import { StepTransportOpenAPI } from "./StepTransportOpenAPI.tsx";
import { StepTransportStdio } from "./StepTransportStdio.tsx";
import {
	type EnvRow,
	initHttpAuth,
	initSecretEnvRows,
	nextRowKey,
	type SecretEnvRow,
	validateWizardDraft,
	type WizardTab,
} from "./wizardSchema.ts";

interface Props {
	open: boolean;
	onClose: () => void;
	onSaved: (rec: DynamicUpstream) => void;
	caps: UpstreamCapabilities | null;
	editing?: DynamicUpstream | null;
	initialDraft?: Partial<UpstreamDraft>;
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
	const [draft, setDraft] = useState<UpstreamDraft>(() =>
		editing ? draftFromRecord(editing) : { ...emptyDraft(), ...initialDraft },
	);
	const [envRows, setEnvRows] = useState<EnvRow[]>(() =>
		Object.entries(parseKVLines(draft.envText)).map(([key, value]) => ({
			id: nextRowKey(),
			key,
			value,
		})),
	);
	const [secretEnvRows, setSecretEnvRows] = useState<SecretEnvRow[]>(() =>
		initSecretEnvRows(draft.secretEnvText, draft.name, editing?.secretKeys),
	);
	const [initialStoreKeys] = useState<string[]>(() =>
		initSecretEnvRows(draft.secretEnvText, draft.name, editing?.secretKeys)
			.filter(
				(r): r is SecretEnvRow & { storeKey: string } =>
					r.mode === "store" && r.hasSaved && Boolean(r.storeKey),
			)
			.map((r) => r.storeKey),
	);
	const initHttp = initHttpAuth(
		draft.secretRef,
		draft.name,
		editing?.secretKeys,
	);
	const [httpAuthMode, setHttpAuthMode] = useState<"none" | "store" | "ref">(
		initHttp.mode,
	);
	const [httpStoreKey] = useState<string>(initHttp.storeKey);
	const [httpHasSaved] = useState<boolean>(initHttp.hasSaved);
	const [httpSecretValue, setHttpSecretValue] = useState<string>("");
	const [httpExternalRef, setHttpExternalRef] = useState<string>(
		initHttp.externalRef,
	);
	const [operationKeys, setOperationKeys] = useState(() =>
		draft.openapiOperations.map(() => nextRowKey()),
	);
	const [busy, setBusy] = useState(false);
	const submitting = useRef(false);
	const [readingSpec, setReadingSpec] = useState(false);
	const [tab, setTab] = useState<WizardTab>("basic");
	const [validationMessage, setValidationMessage] = useState("");

	const set = <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) => {
		setValidationMessage("");
		setDraft((d) => ({ ...d, [k]: v }));
	};

	const handleSubmit = (e: FormEvent) => {
		e.preventDefault();
		if (submitting.current || readingSpec) return;
		setValidationMessage("");
		const validationErr = validateWizardDraft(
			draft,
			Boolean(editing),
			httpAuthMode !== "none",
		);
		if (validationErr) {
			setTab(validationErr.tab);
			setValidationMessage(validationErr.message);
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
			const secretEnvMap: Record<string, string> = {};
			const activeStoreKeys = new Set<string>();
			for (const row of secretEnvRows) {
				const envName = row.envName.trim();
				if (!envName) continue;
				if (row.mode === "store") {
					if (!row.hasSaved && !row.value) {
						setTab("auth");
						fail(new Error(`请输入加密环境变量 ${envName} 的凭据值`));
						return;
					}
					const key = row.storeKey || envName;
					secretEnvMap[envName] = `store:${upstreamName}#${key}`;
					activeStoreKeys.add(key);
					if (row.value) secretsMap[key] = row.value;
				} else {
					if (!row.externalRef.trim()) {
						setTab("auth");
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
					setTab("auth");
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
					setTab("auth");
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
			setTab("auth");
			fail(new Error("网关未配置 secretKey，无法加密存储动态凭据"));
			return;
		}

		submitting.current = true;
		setBusy(true);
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
				setBusy(false);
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
				<div className="modal-body">
					{validationMessage && <p role="alert">{validationMessage}</p>}
					<div className="inline-row">
						<SegmentedSwitch
							label="配置步骤"
							value={tab}
							onChange={(v) => setTab(v as WizardTab)}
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
									setEnvRows={setEnvRows}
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
											setOperationKeys={setOperationKeys}
											readingSpec={readingSpec}
											setReadingSpec={setReadingSpec}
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
							setSecretEnvRows={setSecretEnvRows}
							httpAuthMode={httpAuthMode}
							setHttpAuthMode={(mode) => {
								setValidationMessage("");
								setHttpAuthMode(mode);
							}}
							httpHasSaved={httpHasSaved}
							httpSecretValue={httpSecretValue}
							setHttpSecretValue={setHttpSecretValue}
							httpExternalRef={httpExternalRef}
							setHttpExternalRef={setHttpExternalRef}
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
