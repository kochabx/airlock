import { useEffect, useState } from "react";
import { ExamplePopover } from "../../components/ExamplePopover.tsx";
import { useFeedback } from "../../components/feedback.tsx";
import { SegmentedSwitch } from "../../components/SegmentedSwitch.tsx";
import { TagInput } from "../../components/TagInput.tsx";
import { Badge, Icon, icons } from "../../components/ui.tsx";
import {
	deleteExportTool,
	type ExportRecord,
	putExportTool,
	type ToolAccess,
	type ToolSpec,
} from "../../lib/exports.ts";
import { useBusy } from "../../lib/hooks.ts";
import { queryClient, queryKeys } from "../../lib/query.ts";
import type { RegistryTool } from "../../lib/types.ts";
import { transportLabel } from "../../lib/upstreams.ts";
import { SchemaEditor } from "./SchemaEditor.tsx";
import { ToolSpecFields } from "./ToolSpecFields.tsx";

type ExposureMode = "unexposed" | ToolAccess;

function initialSpec(
	tool: RegistryTool,
	existing?: ExportRecord<ToolSpec>,
): ToolSpec {
	if (existing) return { ...existing.spec };
	const dot = tool.name.indexOf(".");
	const downstreamTool = dot >= 0 ? tool.name.slice(dot + 1) : tool.name;
	return {
		name: tool.name,
		upstream: tool.upstream,
		tool: downstreamTool,
		description: tool.description || undefined,
		access: (tool.access as ToolAccess | undefined) ?? "read",
	};
}

export function ToolExportDrawer({
	tool,
	existing,
	downstreamSchema,
	onClose,
}: {
	tool: RegistryTool;
	existing?: ExportRecord<ToolSpec>;
	downstreamSchema?: Record<string, unknown>;
	onClose: () => void;
}) {
	const { guard, notify, askTOTP, copy } = useFeedback();
	const [busy, run] = useBusy();
	const [mode, setMode] = useState<ExposureMode>(() =>
		existing ? (existing.spec.access ?? "read") : "unexposed",
	);
	const [spec, setSpec] = useState<ToolSpec>(() => initialSpec(tool, existing));

	useEffect(() => {
		setMode(existing ? (existing.spec.access ?? "read") : "unexposed");
		setSpec(initialSpec(tool, existing));
	}, [tool, existing]);

	useEffect(() => {
		document.body.classList.add("drawer-open");
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") onClose();
		};
		document.addEventListener("keydown", onKey);
		return () => {
			document.body.classList.remove("drawer-open");
			document.removeEventListener("keydown", onKey);
		};
	}, [onClose]);

	const patchSpec = (patch: Partial<ToolSpec>) =>
		setSpec((s) => ({ ...s, ...patch }));

	const schemaProps = Object.keys(
		((spec.inputSchema ?? downstreamSchema)?.properties ?? {}) as Record<
			string,
			unknown
		>,
	);

	const sourceBadge = existing ? (
		<Badge tone="violet">单工具显式配置 (v{existing.version})</Badge>
	) : tool.access ? (
		<Badge tone="success">命中暴露规则</Badge>
	) : (
		<Badge tone="neutral">未暴露</Badge>
	);

	const save = () =>
		run(() =>
			guard(async () => {
				if (mode === "unexposed") {
					if (existing) {
						const done = await askTOTP(
							"移除工具暴露配置",
							`请输入管理员 TOTP 验证码以移除 ${tool.name} 的显式配置`,
							(code) => deleteExportTool(tool.name, code),
							"确认",
						);
						if (done === null) return;
						notify(`已删除 ${tool.name} 的显式配置`);
					} else {
						notify(`${tool.name} 未配置显式覆盖`);
					}
				} else {
					const hydratedSchema =
						spec.inputSchema ??
						(downstreamSchema
							? ({
									...(JSON.parse(JSON.stringify(downstreamSchema)) as Record<
										string,
										unknown
									>),
									additionalProperties:
										downstreamSchema.additionalProperties ?? false,
								} as Record<string, unknown>)
							: undefined);
					const payload: ToolSpec = {
						...spec,
						name: tool.name,
						upstream: spec.upstream || tool.upstream,
						tool:
							spec.tool ||
							(tool.name.includes(".")
								? tool.name.slice(tool.name.indexOf(".") + 1)
								: tool.name),
						description: spec.description || tool.description || tool.name,
						access: mode,
						...(hydratedSchema ? { inputSchema: hydratedSchema } : {}),
					};
					const done = await askTOTP(
						"保存工具暴露配置",
						`请输入管理员 TOTP 验证码以保存 ${tool.name} 的暴露配置`,
						(code) =>
							putExportTool(
								tool.name,
								payload,
								true,
								existing?.version ?? 0,
								code,
							),
						"保存",
					);
					if (done === null) return;
					notify(`已保存 ${tool.name} 的暴露配置`);
				}
				await Promise.all([
					queryClient.invalidateQueries({ queryKey: queryKeys.exportTools }),
					queryClient.invalidateQueries({ queryKey: queryKeys.registry }),
				]);
				onClose();
			}),
		);

	return (
		<>
			<button
				type="button"
				className="scrim"
				aria-label="关闭抽屉"
				onClick={onClose}
			/>
			<aside
				className="drawer drawer-wide"
				aria-label={`配置工具 ${tool.name}`}
			>
				<div className="drawer-head">
					<div>
						<h2 className="mono">{tool.name}</h2>
						<div className="chips">
							{sourceBadge}
							<Badge tone="neutral">{tool.upstream}</Badge>
							<Badge tone="neutral">{transportLabel(tool.protocol)}</Badge>
							{tool.status && <Badge tone="neutral">状态：{tool.status}</Badge>}
						</div>
					</div>
					<button
						type="button"
						className="ghost icon-only"
						aria-label="关闭"
						onClick={onClose}
					>
						<Icon d={icons.close} />
					</button>
				</div>

				<div className="drawer-body">
					<div className="field">
						<div className="card-head">
							<span className="section-label">暴露状态</span>
							<ExamplePopover
								title="单工具配置示例"
								fields={[
									{
										name: "access",
										desc: "read / write / destructive / deny，或移除显式覆盖回退规则",
									},
									{
										name: "aliases / keywords",
										desc: "提升 Agent 搜索与意图匹配准确率",
									},
									{
										name: "timeout / concurrency",
										desc: "建议为高开销只读工具设置 concurrency: 4 与 maxBytes: 262144",
									},
								]}
								code={JSON.stringify(
									{
										access: "read",
										scope: "namespace",
										timeoutSeconds: 20,
										retries: 1,
										concurrency: 4,
										maxBytes: 262144,
									},
									null,
									2,
								)}
								onApply={() => {
									setMode("read");
									patchSpec({
										access: "read",
										scope: spec.scope || "namespace",
										timeoutSeconds: spec.timeoutSeconds ?? 20,
										retries: spec.retries ?? 1,
										concurrency: spec.concurrency ?? 4,
										maxBytes: spec.maxBytes ?? 262144,
									});
								}}
								onCopy={() =>
									void copy(
										JSON.stringify(
											{
												access: "read",
												scope: "namespace",
												timeoutSeconds: 20,
												retries: 1,
												concurrency: 4,
												maxBytes: 262144,
											},
											null,
											2,
										),
									)
								}
							/>
						</div>
						<SegmentedSwitch
							label="暴露状态"
							value={mode}
							options={[
								{ value: "unexposed", label: "未暴露" },
								{ value: "read", label: "只读" },
								{ value: "write", label: "写操作" },
								{ value: "destructive", label: "高危" },
								{ value: "deny", label: "禁止" },
							]}
							onChange={(val) => {
								setMode(val);
								if (val !== "unexposed") {
									patchSpec({
										access: val,
										...(val === "write" || val === "destructive"
											? { approval: spec.approval ?? true }
											: { approval: undefined }),
									});
								}
							}}
						/>
					</div>

					{(mode === "write" || mode === "destructive") && (
						<label className="check">
							<input
								type="checkbox"
								checked={spec.approval ?? true}
								onChange={(e) => patchSpec({ approval: e.target.checked })}
							/>
							<span>执行前需人工审批（生成写操作计划与 Dry Run 审批）</span>
						</label>
					)}

					{mode !== "unexposed" && (
						<>
							<label className="field">
								<span>面向 Agent 的工具描述 (description)</span>
								<textarea
									rows={4}
									value={spec.description ?? ""}
									onChange={(e) =>
										patchSpec({ description: e.target.value || undefined })
									}
									placeholder="告诉 Agent 何时优先使用此工具、参数边界与注意事项"
								/>
							</label>

							<div className="form-grid-2">
								<div className="field">
									<span>别名 (aliases)</span>
									<TagInput
										ariaLabel="别名"
										placeholder=""
										values={spec.aliases ?? []}
										onChange={(aliases) =>
											patchSpec({
												aliases: aliases.length ? aliases : undefined,
											})
										}
									/>
								</div>
								<div className="field">
									<span>检索关键词 (keywords)</span>
									<TagInput
										ariaLabel="检索关键词"
										mono
										placeholder=""
										values={spec.keywords ?? []}
										onChange={(keywords) =>
											patchSpec({
												keywords: keywords.length ? keywords : undefined,
											})
										}
									/>
								</div>
							</div>

							<SchemaEditor
								value={spec.inputSchema}
								downstreamSchema={downstreamSchema}
								onChange={(inputSchema) => patchSpec({ inputSchema })}
							/>

							<ToolSpecFields
								spec={spec}
								onChange={patchSpec}
								hideAccess
								schemaProps={schemaProps}
							/>
						</>
					)}
				</div>

				<div className="drawer-foot">
					<div className="actions">
						{existing && mode !== "unexposed" && (
							<button
								type="button"
								className="danger-outline"
								disabled={busy}
								onClick={() => {
									setMode("unexposed");
								}}
							>
								移除显式覆盖
							</button>
						)}
						<button
							type="button"
							className="secondary"
							disabled={busy}
							onClick={onClose}
						>
							取消
						</button>
						<button
							type="button"
							className="primary"
							disabled={busy}
							onClick={() => void save()}
						>
							{busy ? "保存中…" : "保存配置"}
						</button>
					</div>
				</div>
			</aside>
		</>
	);
}
