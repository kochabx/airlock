import { useEffect, useState } from "react";
import type { CanonicalSpec, ToolSpec } from "@/features/registry/exports.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { TagInput } from "@/shared/ui/TagInput.tsx";
import { Select } from "@/shared/ui/ui.tsx";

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

const sampleDryRunArgs = `{
  "dryRun": "All"
}`;

export function ToolCanonicalSection({
	spec,
	onChange,
}: {
	spec: ToolSpec;
	onChange: (patch: Partial<ToolSpec>) => void;
}) {
	const { copy } = useFeedback();
	const [dryRunArgsText, setDryRunArgsText] = useState(() =>
		spec.dryRunArgs ? JSON.stringify(spec.dryRunArgs, null, 2) : "",
	);
	const [dryRunArgsErr, setDryRunArgsErr] = useState("");

	useEffect(() => {
		const next = spec.dryRunArgs
			? JSON.stringify(spec.dryRunArgs, null, 2)
			: "";
		setDryRunArgsText((prev) => {
			try {
				if (
					prev.trim() &&
					spec.dryRunArgs &&
					JSON.stringify(JSON.parse(prev), null, 2) === next
				) {
					return prev;
				}
			} catch {
				// ignore
			}
			return next;
		});
		setDryRunArgsErr("");
	}, [spec.dryRunArgs]);

	const patchCanonical = (patch: Partial<CanonicalSpec>) => {
		if (!spec.canonical) return;
		onChange({ canonical: { ...spec.canonical, ...patch } });
	};

	return (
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
											...spec.canonical,
											kind: kind as CanonicalSpec["kind"],
										}
									: undefined,
							})
						}
					/>
				</div>
				{spec.canonical?.kind && (
					<>
						<label className="field">
							<span>规范化参数名 (canonical.arg)</span>
							<input
								placeholder="例如 expr"
								value={spec.canonical.arg ?? ""}
								onChange={(e) =>
									patchCanonical({ arg: e.target.value || undefined })
								}
							/>
						</label>
						<label className="field">
							<span>资产参数名 (canonical.assetArg)</span>
							<input
								placeholder="可选，例如 instance / cluster"
								value={spec.canonical.assetArg ?? ""}
								onChange={(e) =>
									patchCanonical({ assetArg: e.target.value || undefined })
								}
							/>
						</label>
					</>
				)}
				{spec.canonical?.kind === "sql" && (
					<div className="field">
						<span>SQL 方言 (canonical.dialect)</span>
						<Select
							label="SQL 方言"
							value={spec.canonical.dialect ?? ""}
							options={[
								{ value: "", label: "默认 (mysql)" },
								{ value: "mysql", label: "MySQL" },
								{ value: "postgres", label: "PostgreSQL" },
							]}
							onChange={(dialect) =>
								patchCanonical({
									dialect: (dialect || undefined) as CanonicalSpec["dialect"],
								})
							}
						/>
					</div>
				)}
				{(spec.canonical?.kind === "k8s" ||
					spec.canonical?.kind === "k8s_manifest") && (
					<>
						<label className="field">
							<span>命名空间参数名 (namespaceArg)</span>
							<input
								placeholder="例如 namespace"
								value={spec.canonical.namespaceArg ?? ""}
								onChange={(e) =>
									patchCanonical({ namespaceArg: e.target.value || undefined })
								}
							/>
						</label>
						<label className="field">
							<span>资源名参数名 (nameArg)</span>
							<input
								placeholder="例如 name"
								value={spec.canonical.nameArg ?? ""}
								onChange={(e) =>
									patchCanonical({ nameArg: e.target.value || undefined })
								}
							/>
						</label>
					</>
				)}
				{spec.canonical?.kind === "k8s" && (
					<>
						<label className="field">
							<span>K8s Resource (resource)</span>
							<input
								placeholder="例如 pods / deployments"
								value={spec.canonical.resource ?? ""}
								onChange={(e) =>
									patchCanonical({ resource: e.target.value || undefined })
								}
							/>
						</label>
						<label className="field">
							<span>K8s Verb (verb)</span>
							<input
								placeholder="例如 get / list / patch"
								value={spec.canonical.verb ?? ""}
								onChange={(e) =>
									patchCanonical({ verb: e.target.value || undefined })
								}
							/>
						</label>
						<label className="field">
							<span>API Group (group)</span>
							<input
								placeholder="核心组留空，例如 apps"
								value={spec.canonical.group ?? ""}
								onChange={(e) =>
									patchCanonical({ group: e.target.value || undefined })
								}
							/>
						</label>
						<label className="field">
							<span>API Version (version)</span>
							<input
								placeholder="例如 v1"
								value={spec.canonical.version ?? ""}
								onChange={(e) =>
									patchCanonical({ version: e.target.value || undefined })
								}
							/>
						</label>
					</>
				)}
				{(spec.canonical?.kind === "promql" ||
					spec.canonical?.kind === "logql") && (
					<div className="field wide">
						<span>必选标签 (requiredLabels)</span>
						<TagInput
							ariaLabel="必选标签"
							mono
							placeholder="例如 namespace, job"
							values={spec.canonical.requiredLabels ?? []}
							onChange={(requiredLabels) =>
								patchCanonical({
									requiredLabels: requiredLabels.length
										? requiredLabels
										: undefined,
								})
							}
						/>
					</div>
				)}
				{spec.canonical?.kind === "redis" && (
					<div className="field wide">
						<span>扩展只读命令白名单 (readOnlyCommands)</span>
						<TagInput
							ariaLabel="扩展只读命令白名单"
							mono
							placeholder="例如 HGETALL, ZRANGE"
							values={spec.canonical.readOnlyCommands ?? []}
							onChange={(readOnlyCommands) =>
								patchCanonical({
									readOnlyCommands: readOnlyCommands.length
										? readOnlyCommands
										: undefined,
								})
							}
						/>
					</div>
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
					<span>dryRunArgs</span>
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
	);
}
