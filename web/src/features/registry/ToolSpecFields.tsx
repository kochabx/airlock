import { useEffect, useState } from "react";
import type { ToolAccess, ToolSpec } from "@/features/registry/exports.ts";
import { ToolCanonicalSection } from "@/features/registry/ToolCanonicalSection.tsx";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { SuggestInput, type SuggestOption } from "@/shared/ui/SuggestInput.tsx";
import { TagInput } from "@/shared/ui/TagInput.tsx";
import { Select } from "@/shared/ui/ui.tsx";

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
	const [lockKey, setLockKey] = useState("");
	const [lockVal, setLockVal] = useState("");

	useEffect(() => {
		const next = spec.paramLocks
			? JSON.stringify(spec.paramLocks, null, 2)
			: "";
		setParamLocksText((prev) => {
			try {
				if (
					prev.trim() &&
					spec.paramLocks &&
					JSON.stringify(JSON.parse(prev), null, 2) === next
				) {
					return prev;
				}
			} catch {
				// ignore
			}
			return next;
		});
		setParamLocksErr("");
	}, [spec.paramLocks]);

	useEffect(() => {
		const next = spec.contextArgs
			? JSON.stringify(spec.contextArgs, null, 2)
			: "";
		setContextArgsText((prev) => {
			try {
				if (
					prev.trim() &&
					spec.contextArgs &&
					JSON.stringify(JSON.parse(prev), null, 2) === next
				) {
					return prev;
				}
			} catch {
				// ignore
			}
			return next;
		});
		setContextArgsErr("");
	}, [spec.contextArgs]);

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
						<span>paramLocks</span>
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

			<ToolCanonicalSection spec={spec} onChange={onChange} />
		</div>
	);
}
