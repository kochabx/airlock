import { useEffect, useRef, useState } from "react";
import type {
	ExportRecord,
	ToolAccess,
	ToolSpec,
} from "@/features/registry/exports.ts";
import {
	useDeleteExportToolMutation,
	useSaveExportToolMutation,
} from "@/features/registry/queries.ts";
import { SchemaEditor } from "@/features/registry/SchemaEditor.tsx";
import { ToolSpecFields } from "@/features/registry/ToolSpecFields.tsx";
import { transportLabel } from "@/features/upstreams/upstreams.ts";
import type { RegistryTool } from "@/shared/lib/types.ts";
import { Drawer } from "@/shared/ui/Drawer.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { SegmentedSwitch } from "@/shared/ui/SegmentedSwitch.tsx";
import { TagInput } from "@/shared/ui/TagInput.tsx";
import { Badge, Icon, icons } from "@/shared/ui/ui.tsx";

type ExposureMode = "unexposed" | ToolAccess;

function initialMode(
	tool: RegistryTool,
	existing?: ExportRecord<ToolSpec>,
): ExposureMode {
	return existing
		? ((existing.spec.access || "read") as ExposureMode)
		: ((tool.access || "unexposed") as ExposureMode);
}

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
		scope: tool.scope || undefined,
		scopeArg: tool.scopeArg || undefined,
		aliases: tool.aliases?.length ? [...tool.aliases] : undefined,
		keywords: tool.keywords?.length ? [...tool.keywords] : undefined,
		approval: tool.approval || undefined,
		impact: tool.impact || undefined,
		timeoutSeconds: tool.timeoutSeconds || undefined,
		retries: tool.retries || undefined,
		concurrency: tool.concurrency || undefined,
		ratePerSecond: tool.ratePerSecond || undefined,
		maxBytes: tool.maxBytes || undefined,
		maxLines: tool.maxLines || undefined,
		cacheSeconds: tool.cacheSeconds || undefined,
		maxTokens: tool.maxTokens || undefined,
		redactFields: tool.redactFields?.length
			? [...tool.redactFields]
			: undefined,
		canonical: tool.canonical ? { ...tool.canonical } : undefined,
		secretRef: tool.secretRef || undefined,
		dryRunTool: tool.dryRunTool || undefined,
		dryRunArgs: tool.dryRunArgs ? { ...tool.dryRunArgs } : undefined,
		statusTool: tool.statusTool || undefined,
		paramLocks: tool.paramLocks ? { ...tool.paramLocks } : undefined,
		contextArgs: tool.contextArgs ? { ...tool.contextArgs } : undefined,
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
	const { notify, fail, askTOTP, copy } = useFeedback();
	const saveMutation = useSaveExportToolMutation();
	const deleteMutation = useDeleteExportToolMutation();
	const busy = saveMutation.isPending || deleteMutation.isPending;
	const [mode, setMode] = useState<ExposureMode>(() =>
		initialMode(tool, existing),
	);
	const [enabled, setEnabled] = useState<boolean>(() =>
		existing ? existing.enabled : true,
	);
	const [spec, setSpec] = useState<ToolSpec>(() => initialSpec(tool, existing));

	const existingKey = existing ? `${existing.id}:${existing.version}` : "none";
	const loadedKey = `${tool.upstream}:${tool.name}:${existingKey}`;
	const lastLoadedKey = useRef(loadedKey);
	useEffect(() => {
		if (lastLoadedKey.current === loadedKey) return;
		lastLoadedKey.current = loadedKey;
		setMode(initialMode(tool, existing));
		setEnabled(existing ? existing.enabled : true);
		setSpec(initialSpec(tool, existing));
	}, [loadedKey, tool, existing]);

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

	const save = async () => {
		if (mode === "unexposed") {
			if (existing) {
				const done = await askTOTP(
					"移除工具暴露配置",
					`请输入管理员 TOTP 验证码以移除 ${tool.name} 的显式配置`,
					(code) => deleteMutation.mutateAsync({ name: tool.name, totp: code }),
					"确认",
				).catch((err) => {
					fail(err);
					return null;
				});
				if (done === null) return;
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
					saveMutation.mutateAsync({
						name: tool.name,
						spec: payload,
						enabled: existing ? enabled : true,
						version: existing?.version ?? 0,
						totp: code,
					}),
				"保存",
			).catch((err) => {
				fail(err);
				return null;
			});
			if (done === null) return;
		}
		onClose();
	};

	return (
		<Drawer onClose={onClose} wide label={`配置工具 ${tool.name}`}>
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

				{existing && mode !== "unexposed" && (
					<label className="check">
						<input
							type="checkbox"
							checked={enabled}
							onChange={(e) => setEnabled(e.target.checked)}
						/>
						<span>启用此单工具显式配置</span>
					</label>
				)}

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

						{(mode === "write" ||
							mode === "destructive" ||
							Boolean(spec.impact)) && (
							<label className="field">
								<span>影响说明 (impact)</span>
								<input
									value={spec.impact ?? ""}
									onChange={(e) =>
										patchSpec({ impact: e.target.value || undefined })
									}
									placeholder="写操作必填，简要说明此工具可能产生的变更影响"
								/>
							</label>
						)}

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
							key={`schema-${tool.name}:${existing?.version ?? 0}`}
							value={spec.inputSchema}
							downstreamSchema={downstreamSchema}
							onChange={(inputSchema) => patchSpec({ inputSchema })}
						/>

						<ToolSpecFields
							key={`${tool.name}:${existing?.version ?? 0}`}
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
		</Drawer>
	);
}
