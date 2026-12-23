import { useMemo, useState } from "react";
import {
	type ExportRecord,
	listExportPrompts,
	listExportResources,
	type PromptSpec,
	type ResourceSpec,
} from "@/features/registry/exports.ts";
import {
	useDeleteExportPromptMutation,
	useDeleteExportResourceMutation,
	useSaveExportPromptMutation,
	useSaveExportResourceMutation,
} from "@/features/registry/queries.ts";
import {
	type PromptModalState,
	type ResourceModalState,
	ResourcePromptModals,
} from "@/features/registry/ResourcePromptModals.tsx";
import { API, ApiError, get } from "@/shared/api/client.ts";
import type { DynamicUpstream, RegistryView } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import {
	Badge,
	EmptyRow,
	RefreshButton,
	SkeletonRows,
	Tags,
} from "@/shared/ui/ui.tsx";

export function ResourcesPromptsTab() {
	const { confirm, askTOTP, fail, copy } = useFeedback();
	const saveResMutation = useSaveExportResourceMutation();
	const deleteResMutation = useDeleteExportResourceMutation();
	const savePromptMutation = useSaveExportPromptMutation();
	const deletePromptMutation = useDeleteExportPromptMutation();
	const busy =
		saveResMutation.isPending ||
		deleteResMutation.isPending ||
		savePromptMutation.isPending ||
		deletePromptMutation.isPending;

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

	const [resModal, setResModal] = useState<ResourceModalState | null>(null);
	const [promptModal, setPromptModal] = useState<PromptModalState | null>(null);

	const saveResource = async () => {
		if (!resModal) return;
		const name = resModal.name.trim();
		const upstream = resModal.spec.upstream.trim();
		const description = resModal.spec.description.trim();
		const uriTemplate = resModal.spec.uriTemplate.trim();
		const allow = resModal.spec.allow;
		if (!name || !upstream || !description || !uriTemplate || !allow.length) {
			fail(
				new Error(
					"请填写暴露名称、上游、描述、URI 模板与至少一条 allow 白名单",
				),
			);
			return;
		}
		const maxBytesRaw = resModal.maxBytesText.trim();
		const maxBytes = maxBytesRaw ? Number(maxBytesRaw) : undefined;
		if (
			maxBytes !== undefined &&
			(!Number.isInteger(maxBytes) || maxBytes < 0 || maxBytes > 1048576)
		) {
			fail(new Error("maxBytes 必须是 0 到 1048576 之间的整数"));
			return;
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
				saveResMutation.mutateAsync({
					name,
					spec: payload,
					enabled: resModal.enabled,
					version: resModal.version,
					totp: code,
				}),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (done === null) return;
		setResModal(null);
	};

	const removeResource = async (rec: ExportRecord<ResourceSpec>) => {
		const ok = await confirm(
			"删除资源暴露",
			`确定删除资源 ${rec.id} 吗？`,
			"删除",
		);
		if (!ok) return;
		await askTOTP(
			"删除资源暴露",
			`请输入管理员 TOTP 验证码以删除资源 ${rec.id}`,
			(code) => deleteResMutation.mutateAsync({ id: rec.id, totp: code }),
			"删除",
		).catch((err) => fail(err));
	};

	const savePrompt = async () => {
		if (!promptModal) return;
		const name = promptModal.name.trim();
		const upstream = promptModal.spec.upstream.trim();
		const description = promptModal.spec.description.trim();
		const prompt = promptModal.spec.prompt.trim();
		if (!name || !upstream || !description || !prompt) {
			fail(new Error("请填写暴露名称、上游、描述与下游提示词名"));
			return;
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
				savePromptMutation.mutateAsync({
					name,
					spec: payload,
					enabled: promptModal.enabled,
					version: promptModal.version,
					totp: code,
				}),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (done === null) return;
		setPromptModal(null);
	};

	const removePrompt = async (rec: ExportRecord<PromptSpec>) => {
		const ok = await confirm(
			"删除提示词暴露",
			`确定删除提示词 ${rec.id} 吗？`,
			"删除",
		);
		if (!ok) return;
		await askTOTP(
			"删除提示词暴露",
			`请输入管理员 TOTP 验证码以删除提示词 ${rec.id}`,
			(code) => deletePromptMutation.mutateAsync({ id: rec.id, totp: code }),
			"删除",
		).catch((err) => fail(err));
	};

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

			<ResourcePromptModals
				resModal={resModal}
				setResModal={setResModal}
				promptModal={promptModal}
				setPromptModal={setPromptModal}
				upstreamOptions={upstreamOptions}
				busy={busy}
				onSaveResource={() => void saveResource()}
				onSavePrompt={() => void savePrompt()}
				onCopy={(text) => void copy(text)}
			/>
		</>
	);
}
