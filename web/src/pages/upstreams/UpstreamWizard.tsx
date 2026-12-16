import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { SegmentedSwitch } from "../../components/SegmentedSwitch.tsx";
import { useFeedback } from "../../components/feedback.tsx";
import { Badge, Modal, Select } from "../../components/ui.tsx";
import { API, get } from "../../lib/api.ts";
import type {
	DynamicUpstream,
	RegistryView,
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
	updateUpstream,
	validateUpstreamName,
	type UpstreamDraft,
} from "../../lib/upstreams.ts";

interface Props {
	open: boolean;
	onClose: () => void;
	onSaved: (rec: DynamicUpstream) => void;
	caps: UpstreamCapabilities | null;
	editing?: DynamicUpstream | null;
	initialDraft?: Partial<UpstreamDraft>;
}

const accessOptions = [
	{ value: "read", label: "只读 (read)" },
	{ value: "write", label: "写入 (write)" },
	{ value: "deny", label: "拒绝 (deny)" },
];

let rowSeq = 1;
const nextRowKey = () => `row-${rowSeq++}`;

interface EnvRow {
	id: string;
	key: string;
	value: string;
}

interface SecretEnvRow {
	id: string;
	envName: string;
	mode: "store" | "ref";
	storeKey?: string;
	hasSaved: boolean;
	value: string;
	externalRef: string;
}

function initSecretEnvRows(
	secretEnvText: string,
	upstreamName: string,
	savedKeys?: string[],
): SecretEnvRow[] {
	const storePrefix = upstreamName ? `store:${upstreamName}#` : "";
	return Object.entries(parseKVLines(secretEnvText)).map(
		([envName, refVal]) => {
			if (storePrefix && refVal.startsWith(storePrefix)) {
				const storeKey = refVal.slice(storePrefix.length);
				return {
					id: nextRowKey(),
					envName,
					mode: "store",
					storeKey,
					hasSaved: Boolean(savedKeys?.includes(storeKey)),
					value: "",
					externalRef: "",
				};
			}
			return {
				id: nextRowKey(),
				envName,
				mode: "ref",
				hasSaved: false,
				value: "",
				externalRef: refVal,
			};
		},
	);
}

function initHttpAuth(
	secretRef: string,
	upstreamName: string,
	savedKeys?: string[],
) {
	const trimmed = secretRef.trim();
	const storePrefix = upstreamName ? `store:${upstreamName}#` : "";
	if (!trimmed) {
		return {
			mode: "none" as const,
			storeKey: "token",
			hasSaved: false,
			externalRef: "",
		};
	}
	if (storePrefix && trimmed.startsWith(storePrefix)) {
		const storeKey = trimmed.slice(storePrefix.length) || "token";
		return {
			mode: "store" as const,
			storeKey,
			hasSaved: Boolean(savedKeys?.includes(storeKey)),
			externalRef: "",
		};
	}
	return {
		mode: "ref" as const,
		storeKey: "token",
		hasSaved: false,
		externalRef: trimmed,
	};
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
	const [ruleKeys, setRuleKeys] = useState<string[]>(() =>
		draft.rules.map(() => nextRowKey()),
	);
	const [matchInputs, setMatchInputs] = useState<Record<string, string>>({});
	const [busy, setBusy] = useState(false);
	const submitting = useRef(false);
	const specPicker = useRef<HTMLInputElement>(null);
	const specFileStatus = useId();
	const [specFileName, setSpecFileName] = useState("");
	const [readingSpec, setReadingSpec] = useState(false);
	const [tab, setTab] = useState<"basic" | "auth" | "rules">("basic");
	const [upstreamTools, setUpstreamTools] = useState<string[]>([]);

	useEffect(() => {
		if (!editing) {
			setUpstreamTools([]);
			return;
		}
		const ac = new AbortController();
		void get<RegistryView>(API.registry, { signal: ac.signal })
			.then((view) => {
				const prefix = `${editing.name}.`;
				const names = [
					...new Set(
						(view.tools ?? [])
							.filter((t) => t.upstream === editing.name)
							.map((t) =>
								t.name.startsWith(prefix)
									? t.name.slice(prefix.length)
									: t.name,
							),
					),
				].sort();
				setUpstreamTools(names);
			})
			.catch(() => {});
		return () => ac.abort();
	}, [editing]);

	const set = <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) =>
		setDraft((d) => ({ ...d, [k]: v }));

	const addSecretEnv = () =>
		setSecretEnvRows((prev) => [
			...prev,
			{
				id: nextRowKey(),
				envName: "",
				mode: "store",
				hasSaved: false,
				value: "",
				externalRef: "",
			},
		]);

	const addRule = () => {
		setRuleKeys((prev) => [...prev, nextRowKey()]);
		set("rules", [
			...draft.rules,
			{
				name: `${draft.name || "upstream"}-rule-${draft.rules.length + 1}`,
				upstream: draft.name,
				match: ["*"],
				access: "read",
				approval: false,
			},
		]);
	};

	const updateRule = (idx: number, patch: Partial<UpstreamRule>) =>
		set(
			"rules",
			draft.rules.map((r, i) => (i === idx ? { ...r, ...patch } : r)),
		);

	const removeRule = (idx: number) => {
		setRuleKeys((prev) => prev.filter((_, i) => i !== idx));
		set(
			"rules",
			draft.rules.filter((_, i) => i !== idx),
		);
	};

	const handleOpenAPIFile = async (file: File | undefined) => {
		if (!file) return;
		setReadingSpec(true);
		try {
			set("openapiSpecData", await file.text());
			setSpecFileName(file.name);
		} catch {
			fail(new Error("无法读取 OpenAPI 文件，请重新选择文件或粘贴规范内容。"));
		} finally {
			setReadingSpec(false);
		}
	};

	const handleSubmit = (e: FormEvent) => {
		e.preventDefault();
		if (submitting.current || readingSpec) return;
		const upstreamName = draft.name.trim();
		if (!editing) {
			const nameErr = validateUpstreamName(upstreamName);
			if (nameErr) {
				setTab("basic");
				fail(new Error(nameErr));
				return;
			}
		}
		if (draft.transport === "stdio") {
			if (!draft.image.trim()) {
				setTab("basic");
				fail(new Error("请输入 OCI 镜像地址"));
				return;
			}
			if (
				!Number.isFinite(draft.memoryMb) ||
				draft.memoryMb < 64 ||
				draft.memoryMb > 8192
			) {
				setTab("basic");
				fail(new Error("内存上限须在 64 ~ 8192 MB 之间"));
				return;
			}
			if (!Number.isFinite(draft.cpus) || draft.cpus < 0.1 || draft.cpus > 16) {
				setTab("basic");
				fail(new Error("CPU 核数须在 0.1 ~ 16 之间"));
				return;
			}
			if (
				!Number.isFinite(draft.pidsLimit) ||
				draft.pidsLimit < 16 ||
				draft.pidsLimit > 4096
			) {
				setTab("basic");
				fail(new Error("PID 上限须在 16 ~ 4096 之间"));
				return;
			}
		} else {
			if (!draft.endpoint.trim()) {
				setTab("basic");
				fail(new Error("请输入 Endpoint URL"));
				return;
			}
			if (draft.transport === "openapi") {
				if (!draft.openapiSpecData.trim()) {
					setTab("basic");
					fail(new Error("请提供 OpenAPI 规范内容"));
					return;
				}
				if (
					draft.openapiOperations.length === 0 ||
					draft.openapiOperations.some((op) => !op.id.trim())
				) {
					setTab("basic");
					fail(new Error("请至少配置一条有效的 OpenAPI 操作（如 GET /pets）"));
					return;
				}
			}
		}
		for (let i = 0; i < draft.rules.length; i++) {
			const r = draft.rules[i];
			if (!r.name.trim()) {
				setTab("rules");
				fail(new Error(`第 ${i + 1} 条规则缺少名称`));
				return;
			}
			if (r.match.length === 0) {
				setTab("rules");
				fail(new Error(`规则「${r.name}」至少需要匹配一个工具`));
				return;
			}
			if (r.access === "write" && !r.impact?.trim()) {
				setTab("rules");
				fail(new Error(`写规则「${r.name}」必须填写影响说明（impact）`));
				return;
			}
			const scopeVal = r.scope?.trim() ?? "";
			if (scopeVal && !/^[a-z][a-z0-9_-]{0,63}$/.test(scopeVal)) {
				setTab("rules");
				fail(
					new Error(
						`规则「${r.name}」的 scope 只能包含小写字母、数字、_、-，且以字母开头`,
					),
				);
				return;
			}
		}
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
				const upstream = buildUpstreamConfig(submitDraft);
				const rules = draft.rules.map((r) => {
					const scope = r.scope?.trim() || undefined;
					const scopeArg = scope ? r.scopeArg?.trim() || undefined : undefined;
					return {
						...r,
						upstream: upstreamName,
						scope,
						scopeArg,
					};
				});
				let saved: DynamicUpstream | true | null;
				if (editing) {
					const hasUpdates =
						Object.keys(secretsMap).length > 0 || secretDeletes.length > 0;
					const secretAction = hasUpdates ? "set" : "keep";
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
									secretAction,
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
						notify(`已安装上游 ${saved.name}，后台同步中`);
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

	const networkOptions = [
		{ value: "none", label: "none（无网络，推荐）" },
		...(caps?.isolatedNetwork
			? [{ value: "isolated", label: "isolated（隔离网络）" }]
			: []),
		...(caps?.allowHostNetwork
			? [{ value: "host", label: "host（宿主机网络）" }]
			: []),
	];

	return (
		<Modal
			open
			raw
			title={editing ? `编辑上游：${editing.name}` : "安装动态上游"}
			onClose={onClose}
		>
			<form className="modal-form" noValidate onSubmit={handleSubmit}>
				<div className="modal-body">
					<div className="inline-row">
						<SegmentedSwitch
							label="配置步骤"
							value={tab}
							onChange={(v) => setTab(v as "basic" | "auth" | "rules")}
							options={[
								{ value: "basic", label: "基础配置" },
								{ value: "auth", label: "鉴权凭据" },
								{ value: "rules", label: `暴露规则 (${draft.rules.length})` },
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
								<div className="form-stack">
									{caps && !caps.containerEnabled && (
										<div className="callout warn">
											<p>
												容器型 MCP 需要启用 Airlock Runner（设置
												AIRLOCK_RUNNER_ENDPOINT 或 Helm runner.enabled=true）。
											</p>
										</div>
									)}
									<div className="form-pair">
										<label className="field">
											OCI 镜像
											<input
												value={draft.image}
												placeholder="ghcr.io/modelcontextprotocol/server-github:latest"
												onChange={(e) => set("image", e.target.value)}
											/>
										</label>
										<label className="field">
											启动参数
											<input
												value={draft.argsText}
												placeholder="--stdio"
												onChange={(e) => set("argsText", e.target.value)}
											/>
										</label>
									</div>
									<details className="disclosure">
										<summary>资源与网络</summary>
										<div className="form-grid">
											<div className="field">
												容器网络
												<Select
													label="容器网络"
													value={draft.network}
													options={networkOptions}
													onChange={(v) =>
														set("network", v as UpstreamDraft["network"])
													}
												/>
											</div>
											<label className="field">
												内存上限 (MB)
												<input
													type="number"
													min={64}
													max={8192}
													value={draft.memoryMb}
													onChange={(e) =>
														set("memoryMb", Number(e.target.value))
													}
												/>
											</label>
											<label className="field">
												CPU 核数
												<input
													type="number"
													step="0.25"
													min={0.1}
													max={16}
													value={draft.cpus}
													onChange={(e) => set("cpus", Number(e.target.value))}
												/>
											</label>
											<label className="field">
												PID 上限
												<input
													type="number"
													min={16}
													max={4096}
													value={draft.pidsLimit}
													onChange={(e) =>
														set("pidsLimit", Number(e.target.value))
													}
												/>
											</label>
										</div>
									</details>
									<div className="subcard">
										<div className="card-head">
											<h2>环境变量</h2>
											<button
												type="button"
												className="secondary small"
												onClick={() =>
													setEnvRows((prev) => [
														...prev,
														{ id: nextRowKey(), key: "", value: "" },
													])
												}
											>
												添加变量
											</button>
										</div>
										{envRows.length === 0 ? (
											<p className="dim">暂无普通环境变量</p>
										) : (
											envRows.map((row) => (
												<div className="inline-row" key={row.id}>
													<input
														placeholder="变量名（如 LOG_LEVEL）"
														value={row.key}
														onChange={(e) =>
															setEnvRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, key: e.target.value }
																		: r,
																),
															)
														}
													/>
													<input
														placeholder="变量值"
														value={row.value}
														onChange={(e) =>
															setEnvRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, value: e.target.value }
																		: r,
																),
															)
														}
													/>
													<button
														type="button"
														className="ghost small"
														onClick={() =>
															setEnvRows((prev) =>
																prev.filter((r) => r.id !== row.id),
															)
														}
													>
														移除
													</button>
												</div>
											))
										)}
									</div>
								</div>
							)}

							{(draft.transport === "http" ||
								draft.transport === "openapi") && (
								<div className="form-stack">
									<div className="form-grid">
										<label className="field">
											Endpoint URL
											<input
												value={draft.endpoint}
												placeholder="https://k8s-mcp.prod.svc:8443/mcp"
												onChange={(e) => set("endpoint", e.target.value)}
											/>
										</label>
									</div>
									<details className="disclosure">
										<summary>连接选项</summary>
										<div className="form-stack">
											<label className="field">
												自定义鉴权 Header
												<input
													value={draft.header}
													placeholder="Authorization"
													onChange={(e) => set("header", e.target.value)}
												/>
											</label>
											<label className="choice toggle">
												<input
													type="checkbox"
													checked={draft.allowPrivateNetwork}
													onChange={(e) =>
														set("allowPrivateNetwork", e.target.checked)
													}
												/>
												允许连接内网服务
											</label>
										</div>
									</details>
									{draft.transport === "openapi" && (
										<fieldset className="spec-import">
											<legend>OpenAPI 规范</legend>
											<div className="spec-import-picker">
												<button
													type="button"
													className="secondary small"
													aria-describedby={specFileStatus}
													disabled={readingSpec}
													onClick={() => specPicker.current?.click()}
												>
													{specFileName ? "更换文件" : "选择文件"}
												</button>
												<span
													id={specFileStatus}
													className="spec-import-status"
													role="status"
												>
													{readingSpec
														? "正在读取…"
														: specFileName || "支持 .json、.yaml、.yml"}
												</span>
												<input
													ref={specPicker}
													hidden
													type="file"
													accept=".json,.yaml,.yml"
													onChange={(e) => {
														const file = e.currentTarget.files?.[0];
														e.currentTarget.value = "";
														void handleOpenAPIFile(file);
													}}
												/>
											</div>
											<label className="field">
												规范内容
												<textarea
													rows={4}
													className="mono"
													placeholder="可直接粘贴 JSON 或 YAML"
													value={draft.openapiSpecData}
													readOnly={readingSpec}
													onChange={(e) =>
														set("openapiSpecData", e.target.value)
													}
												/>
											</label>
											<div className="subcard">
												<div className="card-head">
													<h2>暴露操作 (operations)</h2>
													<button
														type="button"
														className="secondary small"
														onClick={() => {
															const key = nextRowKey();
															setOperationKeys((keys) => [...keys, key]);
															set("openapiOperations", [
																...draft.openapiOperations,
																{ id: "", name: "", readOnly: true },
															]);
														}}
													>
														添加操作
													</button>
												</div>
												{draft.openapiOperations.length === 0 && (
													<p className="dim">
														至少添加一条操作（例如 GET /pets）
													</p>
												)}
												{draft.openapiOperations.map((op, i) => (
													<div className="rule-row" key={operationKeys[i]}>
														<input
															className="rule-tool"
															placeholder="操作 ID 或 METHOD /path"
															value={op.id}
															onChange={(e) => {
																const next = [...draft.openapiOperations];
																next[i] = { ...op, id: e.target.value };
																set("openapiOperations", next);
															}}
														/>
														<input
															className="rule-name"
															placeholder="工具名（可选）"
															value={op.name ?? ""}
															onChange={(e) => {
																const next = [...draft.openapiOperations];
																next[i] = { ...op, name: e.target.value };
																set("openapiOperations", next);
															}}
														/>
														<label className="choice toggle">
															<input
																type="checkbox"
																checked={Boolean(op.readOnly)}
																onChange={(e) => {
																	const next = [...draft.openapiOperations];
																	next[i] = {
																		...op,
																		readOnly: e.target.checked,
																	};
																	set("openapiOperations", next);
																}}
															/>
															只读
														</label>
														<button
															type="button"
															className="danger-outline small"
															onClick={() => {
																setOperationKeys((keys) =>
																	keys.filter((_, index) => index !== i),
																);
																set(
																	"openapiOperations",
																	draft.openapiOperations.filter(
																		(_, index) => index !== i,
																	),
																);
															}}
														>
															删除
														</button>
													</div>
												))}
											</div>
										</fieldset>
									)}
								</div>
							)}
						</div>
					)}

					{tab === "auth" && (
						<div className="form-stack">
							{draft.transport === "stdio" ? (
								<div className="subcard">
									<div className="card-head">
										<h2>环境变量凭据</h2>
										{caps && !caps.encryptionEnabled && (
											<Badge tone="warning">未配置 secretKey</Badge>
										)}
										<button
											type="button"
											className="secondary small"
											onClick={addSecretEnv}
										>
											添加变量
										</button>
									</div>
									{secretEnvRows.length === 0 ? (
										<p className="dim">暂无环境变量凭据</p>
									) : (
										secretEnvRows.map((row) => (
											<div className="inline-row" key={row.id}>
												<input
													aria-label="凭据环境变量名"
													placeholder="变量名（如 DATABASE_URI）"
													value={row.envName}
													onChange={(e) =>
														setSecretEnvRows((prev) =>
															prev.map((r) =>
																r.id === row.id
																	? { ...r, envName: e.target.value }
																	: r,
															),
														)
													}
												/>
												<Select
													label="凭据来源"
													value={row.mode}
													options={[
														{ value: "store", label: "加密存储" },
														{ value: "ref", label: "外部引用" },
													]}
													onChange={(v) =>
														setSecretEnvRows((prev) =>
															prev.map((r) =>
																r.id === row.id
																	? { ...r, mode: v as "store" | "ref" }
																	: r,
															),
														)
													}
												/>
												{row.mode === "store" ? (
													<input
														type="password"
														placeholder={
															row.hasSaved
																? "已加密保存（留空保持不变）"
																: "输入凭据值"
														}
														value={row.value}
														onChange={(e) =>
															setSecretEnvRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, value: e.target.value }
																		: r,
																),
															)
														}
													/>
												) : (
													<input
														aria-label="外部凭据引用"
														placeholder="例如 env:PG_STDIO_TEST_DSN"
														value={row.externalRef}
														onChange={(e) =>
															setSecretEnvRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, externalRef: e.target.value }
																		: r,
																),
															)
														}
													/>
												)}
												<button
													type="button"
													className="ghost small"
													onClick={() =>
														setSecretEnvRows((prev) =>
															prev.filter((r) => r.id !== row.id),
														)
													}
												>
													移除
												</button>
											</div>
										))
									)}
								</div>
							) : (
								<div className="subcard">
									<div className="card-head">
										<h2>鉴权凭据</h2>
										{caps && !caps.encryptionEnabled && (
											<Badge tone="warning">未配置 secretKey</Badge>
										)}
									</div>
									<div className="field">
										凭据来源
										<Select
											label="凭据来源"
											value={httpAuthMode}
											options={[
												{ value: "none", label: "无鉴权" },
												{ value: "store", label: "加密存储" },
												{ value: "ref", label: "外部引用" },
											]}
											onChange={(v) =>
												setHttpAuthMode(v as "none" | "store" | "ref")
											}
										/>
									</div>
									{httpAuthMode === "store" && (
										<label className="field">
											凭据值（Token / API Key）
											<input
												type="password"
												placeholder={
													httpHasSaved
														? "已加密保存（留空保持不变）"
														: "输入 Token 或 API Key"
												}
												value={httpSecretValue}
												onChange={(e) => setHttpSecretValue(e.target.value)}
											/>
										</label>
									)}
									{httpAuthMode === "ref" && (
										<label className="field">
											外部凭据引用
											<input
												placeholder="例如 env:API_TOKEN 或 oauth:github"
												value={httpExternalRef}
												onChange={(e) => setHttpExternalRef(e.target.value)}
											/>
										</label>
									)}
								</div>
							)}
						</div>
					)}

					{tab === "rules" && (
						<div className="form-stack">
							<div className="subcard">
								<div className="card-head">
									<h2>暴露规则</h2>
									<button
										type="button"
										className="secondary small"
										onClick={addRule}
									>
										添加规则
									</button>
								</div>
								{draft.rules.length === 0 && (
									<p className="dim">暂无暴露规则</p>
								)}
								{draft.rules.map((r, idx) => (
									<div className="rule-item" key={ruleKeys[idx] ?? r.name}>
										<div className="rule-row">
											<input
												className="rule-name"
												placeholder="规则名"
												value={r.name}
												onChange={(e) =>
													updateRule(idx, { name: e.target.value })
												}
											/>
											{upstreamTools.length > 0 ? (
												<div className="rule-tool">
													<Select
														label="选择工具"
														value=""
														options={[
															{ value: "", label: "添加工具…" },
															{ value: "*", label: "*（全部工具）" },
															...upstreamTools
																.filter((name) => !r.match.includes(name))
																.map((name) => ({ value: name, label: name })),
														]}
														onChange={(v) => {
															if (!v) return;
															if (v === "*") {
																updateRule(idx, { match: ["*"] });
																return;
															}
															const next = r.match.filter((m) => m !== "*");
															if (!next.includes(v))
																updateRule(idx, { match: [...next, v] });
														}}
													/>
												</div>
											) : (
												<input
													className="rule-tool"
													placeholder="匹配工具（* 或逗号分隔）"
													value={
														matchInputs[ruleKeys[idx] ?? String(idx)] ??
														r.match.join(", ")
													}
													onChange={(e) => {
														const key = ruleKeys[idx] ?? String(idx);
														const raw = e.target.value;
														setMatchInputs((prev) => ({ ...prev, [key]: raw }));
														updateRule(idx, {
															match: raw
																.split(",")
																.map((s) => s.trim())
																.filter(Boolean),
														});
													}}
												/>
											)}
											<div className="rule-access">
												<Select
													label="权限"
													value={r.access}
													options={accessOptions}
													onChange={(v) =>
														updateRule(idx, {
															access: v as UpstreamRule["access"],
														})
													}
												/>
											</div>
											<label className="choice toggle">
												<input
													type="checkbox"
													checked={Boolean(r.approval)}
													onChange={(e) =>
														updateRule(idx, { approval: e.target.checked })
													}
												/>
												需审批
											</label>
											<button
												type="button"
												className="danger-outline small"
												onClick={() => removeRule(idx)}
											>
												删除
											</button>
										</div>
										{r.access === "write" && (
											<label className="field">
												写操作影响说明 (impact，必填)
												<input
													placeholder="例如：修改生产副本数或写入数据库"
													value={r.impact ?? ""}
													onChange={(e) =>
														updateRule(idx, { impact: e.target.value })
													}
												/>
											</label>
										)}
										{r.access !== "deny" && (
											<div className="form-pair">
												<label className="field">
													作用域维度 (scope，可选)
													<input
														maxLength={64}
														placeholder="留空即不限，如 namespace / database"
														value={r.scope ?? ""}
														onChange={(e) => {
															const nextScope = e.target.value;
															updateRule(idx, {
																scope: nextScope,
																scopeArg: nextScope.trim()
																	? r.scopeArg
																	: undefined,
															});
														}}
													/>
												</label>
												{Boolean(r.scope?.trim()) && (
													<label className="field">
														参数名 (scopeArg，可选)
														<input
															maxLength={64}
															placeholder="默认同 scope，如 dbname"
															value={r.scopeArg ?? ""}
															onChange={(e) =>
																updateRule(idx, { scopeArg: e.target.value })
															}
														/>
													</label>
												)}
											</div>
										)}
										{upstreamTools.length > 0 && r.match.length > 0 && (
											<div className="rule-chips">
												{r.match.map((m) => (
													<button
														key={m}
														type="button"
														className="secondary small mono"
														onClick={() =>
															updateRule(idx, {
																match: r.match.filter((x) => x !== m),
															})
														}
													>
														{m} ×
													</button>
												))}
											</div>
										)}
									</div>
								))}
							</div>
						</div>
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
