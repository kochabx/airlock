import { useState } from "react";
import type { CanonicalSpec, ToolSpec } from "@/features/registry/exports.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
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
