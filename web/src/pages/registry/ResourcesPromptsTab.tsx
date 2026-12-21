import { useMemo, useState } from "react";
import { ExamplePopover } from "../../components/ExamplePopover.tsx";
import { useFeedback } from "../../components/feedback.tsx";
import { TagInput } from "../../components/TagInput.tsx";
import {
	Badge,
	EmptyRow,
	Modal,
	RefreshButton,
	Select,
	SkeletonRows,
	Tags,
} from "../../components/ui.tsx";
import { API, ApiError, get } from "../../lib/api.ts";
import {
	deleteExportPrompt,
	deleteExportResource,
	type ExportRecord,
	listExportPrompts,
	listExportResources,
	type PromptSpec,
	putExportPrompt,
	putExportResource,
	type ResourceSpec,
} from "../../lib/exports.ts";
import { useBusy } from "../../lib/hooks.ts";
import { queryClient, queryKeys } from "../../lib/query.ts";
import type { DynamicUpstream, RegistryView } from "../../lib/types.ts";
import { useConsoleQuery } from "../../lib/useConsoleQuery.ts";

function UpstreamField({
	value,
	options,
	onChange,
}: {
	value: string;
	options: string[];
	onChange: (v: string) => void;
}) {
	if (options.length === 0) {
		return (
			<label className="field">
				<span>上游</span>
				<input
					placeholder="例如 k8s 或 docs"
					value={value}
					onChange={(e) => onChange(e.target.value)}
				/>
			</label>
		);
	}
	const list =
		value && !options.includes(value) ? [value, ...options] : options;
	return (
		<div className="field">
			<span>上游</span>
			<Select
				label="上游"
				value={value}
				options={[
					{ value: "", label: "选择上游…" },
					...list.map((u) => ({ value: u, label: u })),
				]}
				onChange={onChange}
			/>
		</div>
	);
}

const sampleResource: ResourceSpec = {
	name: "runbooks",
	upstream: "docs",
	uriTemplate: "file:///docs/{name}.md",
	description: "查询平台运维 Runbook 只读文档",
	allow: ["file:///docs/*", "file:///runbooks/*.md"],
	maxBytes: 262144,
};

const samplePrompt: PromptSpec = {
	name: "k8s.diagnose",
	upstream: "k8s",
	prompt: "diagnose-pod",
	description: "引导排查 Pod CrashLoopBackOff 与启动异常的标准提示词",
};

export function ResourcesPromptsTab() {
	const { guard, notify, confirm, askTOTP, copy } = useFeedback();
	const [busy, run] = useBusy();

	const {
		data: resources = null,
		isFetching: resLoading,
		refetch: loadRes,
	} = useConsoleQuery({
		queryKey: queryKeys.exportResources,
		queryFn: ({ signal }) => listExportResources(signal),
	});

	const {
		data: prompts = null,
		isFetching: promptLoading,
		refetch: loadPrompts,
	} = useConsoleQuery({
		queryKey: queryKeys.exportPrompts,
		queryFn: ({ signal }) => listExportPrompts(signal),
	});

	const { data: upstreamsResp } = useConsoleQuery({
		queryKey: queryKeys.upstreams,
		queryFn: ({ signal }) =>
			get<{ upstreams?: DynamicUpstream[] }>(API.upstreams, { signal }).catch(
				(err) => {
					if (err instanceof ApiError && [404, 503].includes(err.status))
						return { upstreams: [] };
					throw err;
				},
			),
	});
	const { data: registryResp } = useConsoleQuery({
		queryKey: queryKeys.registry,
		queryFn: ({ signal }) => get<RegistryView>(API.registry, { signal }),
	});

	const upstreamOptions = useMemo(() => {
		const set = new Set<string>();
		for (const u of upstreamsResp?.upstreams ?? []) {
			if (u.name) set.add(u.name);
		}
		for (const t of registryResp?.tools ?? []) {
			if (t.upstream) set.add(t.upstream);
		}
		return [...set].sort();
	}, [upstreamsResp, registryResp]);

	const [resModal, setResModal] = useState<{
		name: string;
		version: number;
		enabled: boolean;
		maxBytesText: string;
		spec: ResourceSpec;
	} | null>(null);

	const [promptModal, setPromptModal] = useState<{
		name: string;
		version: number;
		enabled: boolean;
		spec: PromptSpec;
	} | null>(null);

	const saveResource = () =>
		run(() =>
			guard(async () => {
				if (!resModal) return;
				const name = resModal.name.trim();
				const upstream = resModal.spec.upstream.trim();
				const description = resModal.spec.description.trim();
				const uriTemplate = resModal.spec.uriTemplate.trim();
				const allow = resModal.spec.allow;
				if (
					!name ||
					!upstream ||
					!description ||
					!uriTemplate ||
					!allow.length
				) {
					throw new Error(
						"请填写暴露名称、上游、描述、URI 模板与至少一条 allow 白名单",
					);
				}
				const maxBytesRaw = resModal.maxBytesText.trim();
				const maxBytes = maxBytesRaw ? Number(maxBytesRaw) : undefined;
				if (
					maxBytes !== undefined &&
					(!Number.isInteger(maxBytes) || maxBytes < 0 || maxBytes > 1048576)
				) {
					throw new Error("maxBytes 必须是 0 到 1048576 之间的整数");
				}
				const payload: ResourceSpec = {
					name,
					upstream,
					description,
					uriTemplate,
					allow,
					...(maxBytes !== undefined ? { maxBytes } : {}),
				};
				const done = await askTOTP(
					"保存资源暴露",
					`请输入管理员 TOTP 验证码以保存资源 ${name}`,
					(code) =>
						putExportResource(
							name,
							payload,
							resModal.enabled,
							resModal.version,
							code,
						),
					"保存",
				);
				if (done === null) return;
				notify(`已保存资源 ${name}`);
				await queryClient.invalidateQueries({
					queryKey: queryKeys.exportResources,
				});
				setResModal(null);
			}),
		);

	const removeResource = (rec: ExportRecord<ResourceSpec>) =>
		run(() =>
			guard(async () => {
				const ok = await confirm(
					"删除资源暴露",
					`确定删除资源 ${rec.id} 吗？`,
					"删除",
				);
				if (!ok) return;
				const done = await askTOTP(
					"删除资源暴露",
					`请输入管理员 TOTP 验证码以删除资源 ${rec.id}`,
					(code) => deleteExportResource(rec.id, code),
					"删除",
				);
				if (done === null) return;
				notify(`已删除资源 ${rec.id}`);
				await queryClient.invalidateQueries({
					queryKey: queryKeys.exportResources,
				});
			}),
		);

	const savePrompt = () =>
		run(() =>
			guard(async () => {
				if (!promptModal) return;
				const name = promptModal.name.trim();
				const upstream = promptModal.spec.upstream.trim();
				const description = promptModal.spec.description.trim();
				const prompt = promptModal.spec.prompt.trim();
				if (!name || !upstream || !description || !prompt) {
					throw new Error("请填写暴露名称、上游、描述与下游提示词名");
				}
				const payload: PromptSpec = {
					name,
					upstream,
					description,
					prompt,
				};
				const done = await askTOTP(
					"保存提示词暴露",
					`请输入管理员 TOTP 验证码以保存提示词 ${name}`,
					(code) =>
						putExportPrompt(
							name,
							payload,
							promptModal.enabled,
							promptModal.version,
							code,
						),
					"保存",
				);
				if (done === null) return;
				notify(`已保存提示词 ${name}`);
				await queryClient.invalidateQueries({
					queryKey: queryKeys.exportPrompts,
				});
				setPromptModal(null);
			}),
		);

	const removePrompt = (rec: ExportRecord<PromptSpec>) =>
		run(() =>
			guard(async () => {
				const ok = await confirm(
					"删除提示词暴露",
					`确定删除提示词 ${rec.id} 吗？`,
					"删除",
				);
				if (!ok) return;
				const done = await askTOTP(
					"删除提示词暴露",
					`请输入管理员 TOTP 验证码以删除提示词 ${rec.id}`,
					(code) => deleteExportPrompt(rec.id, code),
					"删除",
				);
				if (done === null) return;
				notify(`已删除提示词 ${rec.id}`);
				await queryClient.invalidateQueries({
					queryKey: queryKeys.exportPrompts,
				});
			}),
		);

	return (
		<>
			<div className="card table-card">
				<div className="card-head">
					<div>
						<h2>暴露资源 (Resources)</h2>
						<p className="dim small">
							将下游 MCP Server 的只读数据/文档 URI 按白名单暴露给 Agent 读取。
						</p>
					</div>
					<div className="actions">
						<RefreshButton busy={resLoading} onClick={() => void loadRes()} />
						<button
							type="button"
							className="primary"
							onClick={() =>
								setResModal({
									name: "",
									version: 0,
									enabled: true,
									maxBytesText: "",
									spec: {
										upstream: upstreamOptions[0] ?? "",
										description: "",
										uriTemplate: "",
										allow: [],
									},
								})
							}
						>
							新增资源
						</button>
					</div>
				</div>
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>上游</th>
							<th>URI 模板</th>
							<th>白名单</th>
							<th>状态</th>
							<th>操作</th>
						</tr>
					</thead>
					<tbody>
						{(resources ?? []).map((r) => (
							<tr key={r.id}>
								<td className="mono">{r.id}</td>
								<td>{r.spec.upstream}</td>
								<td className="mono dim">{r.spec.uriTemplate || "—"}</td>
								<td>
									<Tags values={r.spec.allow ?? []} />
								</td>
								<td>
									<Badge tone={r.enabled ? "success" : "neutral"}>
										{r.enabled ? "已启用" : "已停用"}
									</Badge>
								</td>
								<td>
									<span className="actions">
										<button
											type="button"
											className="secondary small"
											onClick={() =>
												setResModal({
													name: r.id,
													version: r.version,
													enabled: r.enabled,
													maxBytesText:
														r.spec.maxBytes !== undefined
															? String(r.spec.maxBytes)
															: "",
													spec: { ...r.spec },
												})
											}
										>
											编辑
										</button>
										<button
											type="button"
											className="danger-outline small"
											disabled={busy}
											onClick={() => void removeResource(r)}
										>
											删除
										</button>
									</span>
								</td>
							</tr>
						))}
						{resources === null && <SkeletonRows cols={6} rows={2} />}
						{resources !== null && !resources.length && (
							<EmptyRow cols={6} text="暂无暴露资源" />
						)}
					</tbody>
				</table>
			</div>

			<div className="card table-card">
				<div className="card-head">
					<div>
						<h2>暴露提示词 (Prompts)</h2>
						<p className="dim small">
							将下游 MCP Server 提供的只读提示词模板按需暴露给 Agent 使用。
						</p>
					</div>
					<div className="actions">
						<RefreshButton
							busy={promptLoading}
							onClick={() => void loadPrompts()}
						/>
						<button
							type="button"
							className="primary"
							onClick={() =>
								setPromptModal({
									name: "",
									version: 0,
									enabled: true,
									spec: {
										upstream: upstreamOptions[0] ?? "",
										description: "",
										prompt: "",
									},
								})
							}
						>
							新增提示词
						</button>
					</div>
				</div>
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>上游</th>
							<th>下游提示词</th>
							<th>描述</th>
							<th>状态</th>
							<th>操作</th>
						</tr>
					</thead>
					<tbody>
						{(prompts ?? []).map((p) => (
							<tr key={p.id}>
								<td className="mono">{p.id}</td>
								<td>{p.spec.upstream}</td>
								<td className="mono dim">{p.spec.prompt || "—"}</td>
								<td className="dim">{p.spec.description || "—"}</td>
								<td>
									<Badge tone={p.enabled ? "success" : "neutral"}>
										{p.enabled ? "已启用" : "已停用"}
									</Badge>
								</td>
								<td>
									<span className="actions">
										<button
											type="button"
											className="secondary small"
											onClick={() =>
												setPromptModal({
													name: p.id,
													version: p.version,
													enabled: p.enabled,
													spec: { ...p.spec },
												})
											}
										>
											编辑
										</button>
										<button
											type="button"
											className="danger-outline small"
											disabled={busy}
											onClick={() => void removePrompt(p)}
										>
											删除
										</button>
									</span>
								</td>
							</tr>
						))}
						{prompts === null && <SkeletonRows cols={6} rows={2} />}
						{prompts !== null && !prompts.length && (
							<EmptyRow cols={6} text="暂无暴露提示词" />
						)}
					</tbody>
				</table>
			</div>

			<Modal
				open={resModal !== null}
				title={resModal?.version ? `编辑资源 ${resModal.name}` : "新增资源"}
				onClose={() => setResModal(null)}
			>
				{resModal && (
					<div className="form-stack">
						<div className="card-head">
							<span className="dim small">
								配置下游只读资源 URI 模板与白名单
							</span>
							<ExamplePopover
								title="暴露资源示例"
								fields={[
									{
										name: "uriTemplate",
										desc: "MCP 资源 URI 模板（如 file:///docs/{name}.md）",
									},
									{
										name: "allow",
										desc: "允许读取的 URI 模式白名单（至少一条）",
									},
									{
										name: "maxBytes",
										desc: "单次读取最大字节数（0..1048576）",
									},
								]}
								code={JSON.stringify(sampleResource, null, 2)}
								onApply={() =>
									setResModal({
										...resModal,
										name: resModal.name || sampleResource.name || "runbooks",
										maxBytesText: String(sampleResource.maxBytes),
										spec: {
											...sampleResource,
											upstream:
												resModal.spec.upstream ||
												upstreamOptions[0] ||
												sampleResource.upstream,
										},
									})
								}
								onCopy={() =>
									void copy(JSON.stringify(sampleResource, null, 2))
								}
							/>
						</div>
						<div className="form-grid-2">
							<label className="field">
								<span>暴露名称</span>
								<input
									disabled={resModal.version > 0}
									placeholder="例如 runbooks"
									value={resModal.name}
									onChange={(e) =>
										setResModal({ ...resModal, name: e.target.value })
									}
								/>
							</label>
							<UpstreamField
								value={resModal.spec.upstream}
								options={upstreamOptions}
								onChange={(upstream) =>
									setResModal({
										...resModal,
										spec: { ...resModal.spec, upstream },
									})
								}
							/>
							<label className="field wide">
								<span>URI 模板 (uriTemplate)</span>
								<input
									className="mono"
									placeholder="例如 file:///docs/{name}.md"
									value={resModal.spec.uriTemplate}
									onChange={(e) =>
										setResModal({
											...resModal,
											spec: { ...resModal.spec, uriTemplate: e.target.value },
										})
									}
								/>
							</label>
							<label className="field wide">
								<span>描述 (description)</span>
								<input
									placeholder="告诉 Agent 这个资源提供什么只读数据"
									value={resModal.spec.description}
									onChange={(e) =>
										setResModal({
											...resModal,
											spec: { ...resModal.spec, description: e.target.value },
										})
									}
								/>
							</label>
							<div className="field wide">
								<span>允许访问的 URI 白名单 (allow)</span>
								<TagInput
									ariaLabel="URI 白名单"
									mono
									placeholder="例如 file:///docs/*，回车添加"
									values={resModal.spec.allow}
									onChange={(allow) =>
										setResModal({
											...resModal,
											spec: { ...resModal.spec, allow },
										})
									}
								/>
							</div>
							<label className="field">
								<span>最大返回字节数 (maxBytes，可选)</span>
								<input
									type="number"
									min={0}
									max={1048576}
									placeholder="例如 262144"
									value={resModal.maxBytesText}
									onChange={(e) =>
										setResModal({ ...resModal, maxBytesText: e.target.value })
									}
								/>
							</label>
						</div>
						<label className="check">
							<input
								type="checkbox"
								checked={resModal.enabled}
								onChange={(e) =>
									setResModal({ ...resModal, enabled: e.target.checked })
								}
							/>
							<span>启用此资源暴露</span>
						</label>
						<div className="card-foot">
							<button
								type="button"
								className="secondary"
								onClick={() => setResModal(null)}
							>
								取消
							</button>
							<button
								type="button"
								className="primary"
								disabled={busy}
								onClick={() => void saveResource()}
							>
								保存
							</button>
						</div>
					</div>
				)}
			</Modal>

			<Modal
				open={promptModal !== null}
				title={
					promptModal?.version ? `编辑提示词 ${promptModal.name}` : "新增提示词"
				}
				onClose={() => setPromptModal(null)}
			>
				{promptModal && (
					<div className="form-stack">
						<div className="card-head">
							<span className="dim small">
								绑定下游 MCP Server 已注册的提示词模板
							</span>
							<ExamplePopover
								title="暴露提示词示例"
								fields={[
									{
										name: "prompt",
										desc: "下游 MCP Server 注册的 prompt 名称",
									},
									{ name: "description", desc: "说明该提示词模板的适用场景" },
								]}
								code={JSON.stringify(samplePrompt, null, 2)}
								onApply={() =>
									setPromptModal({
										...promptModal,
										name:
											promptModal.name || samplePrompt.name || "k8s.diagnose",
										spec: {
											...samplePrompt,
											upstream:
												promptModal.spec.upstream ||
												upstreamOptions[0] ||
												samplePrompt.upstream,
										},
									})
								}
								onCopy={() => void copy(JSON.stringify(samplePrompt, null, 2))}
							/>
						</div>
						<div className="form-grid-2">
							<label className="field">
								<span>暴露名称</span>
								<input
									disabled={promptModal.version > 0}
									placeholder="例如 k8s.diagnose"
									value={promptModal.name}
									onChange={(e) =>
										setPromptModal({ ...promptModal, name: e.target.value })
									}
								/>
							</label>
							<UpstreamField
								value={promptModal.spec.upstream}
								options={upstreamOptions}
								onChange={(upstream) =>
									setPromptModal({
										...promptModal,
										spec: { ...promptModal.spec, upstream },
									})
								}
							/>
							<label className="field wide">
								<span>下游提示词名 (prompt)</span>
								<input
									className="mono"
									placeholder="下游 MCP Server 中注册的 prompt 名称"
									value={promptModal.spec.prompt}
									onChange={(e) =>
										setPromptModal({
											...promptModal,
											spec: { ...promptModal.spec, prompt: e.target.value },
										})
									}
								/>
							</label>
							<label className="field wide">
								<span>描述 (description)</span>
								<input
									placeholder="说明该提示词模板的用途"
									value={promptModal.spec.description}
									onChange={(e) =>
										setPromptModal({
											...promptModal,
											spec: {
												...promptModal.spec,
												description: e.target.value,
											},
										})
									}
								/>
							</label>
						</div>
						<label className="check">
							<input
								type="checkbox"
								checked={promptModal.enabled}
								onChange={(e) =>
									setPromptModal({ ...promptModal, enabled: e.target.checked })
								}
							/>
							<span>启用此提示词暴露</span>
						</label>
						<div className="card-foot">
							<button
								type="button"
								className="secondary"
								onClick={() => setPromptModal(null)}
							>
								取消
							</button>
							<button
								type="button"
								className="primary"
								disabled={busy}
								onClick={() => void savePrompt()}
							>
								保存
							</button>
						</div>
					</div>
				)}
			</Modal>
		</>
	);
}
