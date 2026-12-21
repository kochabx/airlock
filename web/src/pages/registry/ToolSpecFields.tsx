import { useState } from "react";
import { CodeEditor } from "../../components/CodeEditor.tsx";
import { ExamplePopover } from "../../components/ExamplePopover.tsx";
import { useFeedback } from "../../components/feedback.tsx";
import {
	SuggestInput,
	type SuggestOption,
} from "../../components/SuggestInput.tsx";
import { TagInput } from "../../components/TagInput.tsx";
import { Select } from "../../components/ui.tsx";
import type { CanonicalSpec, ToolAccess, ToolSpec } from "../../lib/exports.ts";

const accessOptions: { value: ToolAccess; label: string }[] = [
	{ value: "read", label: "只读 (read)" },
	{ value: "write", label: "写操作 (write)" },
	{ value: "destructive", label: "高危破坏 (destructive)" },
	{ value: "deny", label: "永不暴露 (deny)" },
];

const scopeSuggestions: SuggestOption[] = [
	{ value: "namespace", hint: "Kubernetes 命名空间" },
	{ value: "database", hint: "数据库实例 / 库名" },
	{ value: "cluster", hint: "集群维度" },
	{ value: "upstream", hint: "仅按上游粒度控制" },
];

const canonicalKinds = [
	{ value: "", label: "不启用" },
	{ value: "promql", label: "PromQL" },
	{ value: "sql", label: "SQL" },
	{ value: "shell", label: "Shell" },
	{ value: "k8s", label: "Kubernetes" },
	{ value: "k8s_manifest", label: "Kubernetes Manifest" },
	{ value: "logql", label: "LogQL" },
	{ value: "redis", label: "Redis" },
];

function parseNumber(raw: string): number | undefined {
	if (!raw.trim()) return undefined;
	const n = Number(raw);
	return Number.isFinite(n) ? n : undefined;
}

function parseJSONObject(raw: string): {
	value?: Record<string, unknown>;
	error?: string;
} {
	const trimmed = raw.trim();
	if (!trimmed) return {};
	try {
		const parsed = JSON.parse(trimmed) as unknown;
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
			return { error: "必须是 JSON 对象" };
		}
		return { value: parsed as Record<string, unknown> };
	} catch (err) {
		return { error: (err as Error).message };
	}
}

const sampleParamLocks = `{
  "namespace": "prod"
}`;

const sampleContextArgs = `{
  "actor": "{{subject}}"
}`;

const sampleDryRunArgs = `{
  "dryRun": "All"
}`;

export function ToolSpecFields({
	spec,
	onChange,
	hideAccess = false,
	schemaProps = [],
}: {
	spec: ToolSpec;
	onChange: (patch: Partial<ToolSpec>) => void;
	hideAccess?: boolean;
	schemaProps?: string[];
}) {
	const { copy } = useFeedback();
	const [paramLocksText, setParamLocksText] = useState(() =>
		spec.paramLocks ? JSON.stringify(spec.paramLocks, null, 2) : "",
	);
	const [paramLocksErr, setParamLocksErr] = useState("");
	const [contextArgsText, setContextArgsText] = useState(() =>
		spec.contextArgs ? JSON.stringify(spec.contextArgs, null, 2) : "",
	);
	const [contextArgsErr, setContextArgsErr] = useState("");
	const [dryRunArgsText, setDryRunArgsText] = useState(() =>
		spec.dryRunArgs ? JSON.stringify(spec.dryRunArgs, null, 2) : "",
	);
	const [dryRunArgsErr, setDryRunArgsErr] = useState("");
	const [lockKey, setLockKey] = useState("");
	const [lockVal, setLockVal] = useState("");

	const addQuickLock = () => {
		const k = lockKey.trim();
		if (!k) return;
		let parsed: unknown = lockVal;
		try {
			parsed = JSON.parse(lockVal);
		} catch {
			parsed = lockVal;
		}
		const next = { ...(spec.paramLocks ?? {}), [k]: parsed };
		onChange({ paramLocks: next });
		setParamLocksText(JSON.stringify(next, null, 2));
		setParamLocksErr("");
		setLockKey("");
		setLockVal("");
	};

	const scopeArgSuggestions: SuggestOption[] = schemaProps.map((p) => ({
		value: p,
	}));

	return (
		<div className="spec-accordion">
			<details className="disclosure" open>
				<summary>访问级别与作用域</summary>
				<div className="form-grid-2">
					{!hideAccess && (
						<div className="field">
							<span>访问级别 (access)</span>
							<Select
								label="访问级别"
								value={spec.access ?? "read"}
								options={accessOptions}
								onChange={(access) =>
									onChange({ access: access as ToolAccess })
								}
							/>
						</div>
					)}
					<div className="field">
						<span>作用域 (scope)</span>
						<SuggestInput
							ariaLabel="作用域 (scope)"
							maxLength={64}
							placeholder="namespace / database / cluster"
							value={spec.scope ?? ""}
							suggestions={scopeSuggestions}
							onChange={(next) =>
								onChange({
									scope: next || undefined,
									...(next.trim() ? {} : { scopeArg: undefined }),
								})
							}
						/>
					</div>
					{Boolean(spec.scope?.trim()) && (
						<div className="field">
							<span>作用域参数名 (scopeArg)</span>
							<SuggestInput
								ariaLabel="作用域参数名 (scopeArg)"
								maxLength={64}
								placeholder="默认同 scope，如 dbname"
								value={spec.scopeArg ?? ""}
								suggestions={scopeArgSuggestions}
								onChange={(next) => onChange({ scopeArg: next || undefined })}
							/>
						</div>
					)}
				</div>
			</details>

			<details className="disclosure">
				<summary>超时、重试与限流缓存</summary>
				<div className="form-grid-2">
					<label className="field">
						<span>超时秒数 (timeoutSeconds)</span>
						<input
							type="number"
							min={1}
							value={spec.timeoutSeconds ?? ""}
							onChange={(e) =>
								onChange({ timeoutSeconds: parseNumber(e.target.value) })
							}
						/>
					</label>
					<label className="field">
						<span>重试次数 (retries)</span>
						<input
							type="number"
							min={0}
							value={spec.retries ?? ""}
							onChange={(e) =>
								onChange({ retries: parseNumber(e.target.value) })
							}
						/>
					</label>
					<label className="field">
						<span>最大并发 (concurrency)</span>
						<input
							type="number"
							min={1}
							value={spec.concurrency ?? ""}
							onChange={(e) =>
								onChange({ concurrency: parseNumber(e.target.value) })
							}
						/>
					</label>
					<label className="field">
						<span>每秒速率 (ratePerSecond)</span>
						<input
							type="number"
							min={0}
							step="any"
							value={spec.ratePerSecond ?? ""}
							onChange={(e) =>
								onChange({ ratePerSecond: parseNumber(e.target.value) })
							}
						/>
					</label>
					<label className="field">
						<span>缓存秒数 (cacheSeconds)</span>
						<input
							type="number"
							min={0}
							value={spec.cacheSeconds ?? ""}
							onChange={(e) =>
								onChange({ cacheSeconds: parseNumber(e.target.value) })
							}
						/>
					</label>
					<label className="field">
						<span>最大字节数 (maxBytes)</span>
						<input
							type="number"
							min={1}
							value={spec.maxBytes ?? ""}
							onChange={(e) =>
								onChange({ maxBytes: parseNumber(e.target.value) })
							}
						/>
					</label>
					<label className="field">
						<span>最大行数 (maxLines)</span>
						<input
							type="number"
							min={1}
							value={spec.maxLines ?? ""}
							onChange={(e) =>
								onChange({ maxLines: parseNumber(e.target.value) })
							}
						/>
					</label>
					<label className="field">
						<span>最大 Token 数 (maxTokens)</span>
						<input
							type="number"
							min={1}
							value={spec.maxTokens ?? ""}
							onChange={(e) =>
								onChange({ maxTokens: parseNumber(e.target.value) })
							}
						/>
					</label>
				</div>
			</details>

			<details className="disclosure">
				<summary>参数锁、上下文注入与脱敏</summary>
				<div className="form-grid-2">
					<label className="field">
						<span>凭据引用 (secretRef)</span>
						<input
							placeholder="例如 grafana-token"
							value={spec.secretRef ?? ""}
							onChange={(e) =>
								onChange({ secretRef: e.target.value || undefined })
							}
						/>
					</label>
					<div className="field wide">
						<span>脱敏字段 (redactFields)</span>
						<TagInput
							ariaLabel="脱敏字段"
							mono
							placeholder="例如 token, password"
							values={spec.redactFields ?? []}
							onChange={(redactFields) =>
								onChange({
									redactFields: redactFields.length ? redactFields : undefined,
								})
							}
						/>
					</div>
				</div>
				{schemaProps.length > 0 && (
					<div className="form-grid-2">
						<div className="field">
							<span>快速添加参数锁</span>
							<Select
								label="选择参数"
								value={lockKey}
								options={[
									{ value: "", label: "选择字段…" },
									...schemaProps.map((p) => ({ value: p, label: p })),
								]}
								onChange={setLockKey}
							/>
						</div>
						<label className="field">
							<span>锁定值 (JSON 或字符串)</span>
							<input
								placeholder='例如 "prod" 或 100'
								value={lockVal}
								onChange={(e) => setLockVal(e.target.value)}
							/>
						</label>
						<div className="field">
							<span>&nbsp;</span>
							<button
								type="button"
								className="secondary"
								disabled={!lockKey}
								onClick={addQuickLock}
							>
								添加到 paramLocks
							</button>
						</div>
					</div>
				)}
				<div className="field">
					<div className="card-head">
						<span>paramLocks (JSON)</span>
						<ExamplePopover
							title="paramLocks 参数锁示例"
							fields={[
								{ name: "strict 模式", desc: "强制覆盖并拒绝不一致的调用参数" },
								{
									name: "default 模式",
									desc: "仅当调用方未传该参数时自动补全默认值",
								},
							]}
							code={sampleParamLocks}
							onApply={() => {
								setParamLocksText(sampleParamLocks);
								setParamLocksErr("");
								onChange({
									paramLocks: JSON.parse(sampleParamLocks) as Record<
										string,
										unknown
									>,
								});
							}}
							onCopy={() => void copy(sampleParamLocks)}
						/>
					</div>
					<CodeEditor
						language="json"
						rows={4}
						ariaLabel="paramLocks JSON"
						placeholder='{"namespace": "prod"}'
						value={paramLocksText}
						error={paramLocksErr}
						onChange={(next) => {
							setParamLocksText(next);
							const res = parseJSONObject(next);
							setParamLocksErr(res.error ?? "");
							if (!res.error) onChange({ paramLocks: res.value });
						}}
					/>
				</div>
				<div className="field">
					<div className="card-head">
						<span>contextArgs (JSON 字符串映射)</span>
						<ExamplePopover
							title="contextArgs 上下文注入示例"
							fields={[
								{ name: "{{subject}}", desc: "自动注入当前调用方主体标识" },
							]}
							code={sampleContextArgs}
							onApply={() => {
								setContextArgsText(sampleContextArgs);
								setContextArgsErr("");
								onChange({
									contextArgs: JSON.parse(sampleContextArgs) as Record<
										string,
										string
									>,
								});
							}}
							onCopy={() => void copy(sampleContextArgs)}
						/>
					</div>
					<CodeEditor
						language="json"
						rows={4}
						ariaLabel="contextArgs JSON"
						placeholder='{"actor": "{{subject}}"}'
						value={contextArgsText}
						error={contextArgsErr}
						onChange={(next) => {
							setContextArgsText(next);
							const res = parseJSONObject(next);
							setContextArgsErr(res.error ?? "");
							if (!res.error) {
								onChange({
									contextArgs: res.value as Record<string, string> | undefined,
								});
							}
						}}
					/>
				</div>
			</details>

			<details className="disclosure">
				<summary>规范化 (Canonical) 与写操作安全</summary>
				<div className="form-grid-2">
					<div className="field">
						<span>规范化类型 (canonical.kind)</span>
						<Select
							label="规范化类型"
							value={spec.canonical?.kind ?? ""}
							options={canonicalKinds}
							onChange={(kind) =>
								onChange({
									canonical: kind
										? {
												kind: kind as CanonicalSpec["kind"],
												arg: spec.canonical?.arg,
											}
										: undefined,
								})
							}
						/>
					</div>
					{spec.canonical?.kind && (
						<label className="field">
							<span>规范化参数名 (canonical.arg)</span>
							<input
								placeholder="例如 expr"
								value={spec.canonical.arg ?? ""}
								onChange={(e) =>
									onChange({
										canonical: {
											kind: spec.canonical!.kind,
											arg: e.target.value || undefined,
										},
									})
								}
							/>
						</label>
					)}
					<label className="field">
						<span>Dry Run 工具 (dryRunTool)</span>
						<input
							placeholder="可选，例如 k8s.apply_dryrun"
							value={spec.dryRunTool ?? ""}
							onChange={(e) =>
								onChange({ dryRunTool: e.target.value || undefined })
							}
						/>
					</label>
					<label className="field">
						<span>状态查询工具 (statusTool)</span>
						<input
							placeholder="可选，写后对账查询工具"
							value={spec.statusTool ?? ""}
							onChange={(e) =>
								onChange({ statusTool: e.target.value || undefined })
							}
						/>
					</label>
				</div>
				<div className="field">
					<div className="card-head">
						<span>dryRunArgs (JSON)</span>
						<ExamplePopover
							title="dryRunArgs 预检参数示例"
							fields={[
								{
									name: "作用",
									desc: "执行写操作计划前自动附加给 dryRunTool 的参数",
								},
							]}
							code={sampleDryRunArgs}
							onApply={() => {
								setDryRunArgsText(sampleDryRunArgs);
								setDryRunArgsErr("");
								onChange({
									dryRunArgs: JSON.parse(sampleDryRunArgs) as Record<
										string,
										unknown
									>,
								});
							}}
							onCopy={() => void copy(sampleDryRunArgs)}
						/>
					</div>
					<CodeEditor
						language="json"
						rows={4}
						ariaLabel="dryRunArgs JSON"
						placeholder='{"dryRun": "All"}'
						value={dryRunArgsText}
						error={dryRunArgsErr}
						onChange={(next) => {
							setDryRunArgsText(next);
							const res = parseJSONObject(next);
							setDryRunArgsErr(res.error ?? "");
							if (!res.error) onChange({ dryRunArgs: res.value });
						}}
					/>
				</div>
			</details>
		</div>
	);
}
