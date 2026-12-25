import { useEffect, useState } from "react";
import {
	getAdminTool,
	useApproveToolMutation,
	useDeleteVariantMutation,
	useDisableToolMutation,
	useRejectToolMutation,
	useSaveToolSpecMutation,
	useSaveVariantMutation,
} from "@/features/tools/queries.ts";
import { ToolSpecFields } from "@/features/tools/ToolSpecFields.tsx";
import type {
	ToolRecord,
	ToolSpec,
	ToolVariant,
	ToolView,
} from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Badge, Modal } from "@/shared/ui/ui.tsx";

const stateLabel: Record<string, string> = {
	active: "已启用",
	discovered: "未启用",
	drifted: "已漂移",
	disabled: "已停用",
	rejected: "已拒绝",
};

export function ToolDetailDrawer({
	tool,
	onClose,
}: {
	tool: ToolView;
	onClose: () => void;
}) {
	const { confirm, askTOTP, fail, notify } = useFeedback();
	const upstream = tool.upstream;
	const downstream = tool.downstream || tool.name.split(".").slice(1).join(".");

	const { data: detail, refetch } = useConsoleQuery({
		queryKey: [...queryKeys.adminTools, upstream, downstream],
		queryFn: ({ signal }) => getAdminTool(upstream, downstream, signal),
	});

	const record: ToolRecord | undefined = detail?.tool;
	const variants: ToolVariant[] = detail?.variants ?? [];

	const [spec, setSpec] = useState<ToolSpec>(() => ({
		exposedName: tool.name,
		access: tool.access || "read",
		scope: tool.scope || "upstream",
		scopeArg: tool.scopeArg,
		impact: tool.impact,
		approval: tool.approval,
		dryRunTool: tool.dryRunTool,
		dryRunArgs: tool.dryRunArgs,
		statusTool: tool.statusTool,
		canonical: tool.canonical ?? undefined,
		paramLocks: tool.paramLocks,
		contextArgs: tool.contextArgs,
		secretRef: tool.secretRef,
		aliases: tool.aliases,
		keywords: tool.keywords,
		timeoutSeconds: tool.timeoutSeconds,
		retries: tool.retries,
		concurrency: tool.concurrency,
		ratePerSecond: tool.ratePerSecond,
		maxBytes: tool.maxBytes,
		maxLines: tool.maxLines,
		cacheSeconds: tool.cacheSeconds,
		maxTokens: tool.maxTokens,
		redactFields: tool.redactFields,
	}));

	useEffect(() => {
		if (!record) return;
		setSpec({
			...record.spec,
			exposedName: record.spec.exposedName || record.exposedName,
			access: record.spec.access || "read",
		});
	}, [record]);

	const [variantName, setVariantName] = useState("");
	const [variantLocks, setVariantLocks] = useState("");
	const [variantLocksErr, setVariantLocksErr] = useState("");

	const saveSpecMutation = useSaveToolSpecMutation();
	const approveMutation = useApproveToolMutation();
	const disableMutation = useDisableToolMutation();
	const rejectMutation = useRejectToolMutation();
	const saveVariantMutation = useSaveVariantMutation();
	const deleteVariantMutation = useDeleteVariantMutation();

	const busy =
		saveSpecMutation.isPending ||
		approveMutation.isPending ||
		disableMutation.isPending ||
		rejectMutation.isPending ||
		saveVariantMutation.isPending ||
		deleteVariantMutation.isPending;

	const descriptor =
		record?.pendingDescriptor ??
		record?.approvedDescriptor ??
		({
			name: downstream,
			description: tool.description,
			inputSchema: tool.inputSchema as Record<string, unknown> | undefined,
		} as const);

	const schemaProps = Object.keys(
		(descriptor.inputSchema?.properties as
			| Record<string, unknown>
			| undefined) ?? {},
	);

	const currentState = record?.state ?? tool.state ?? "discovered";
	const targetSha =
		record?.pendingSha256 ||
		record?.approvedSha256 ||
		tool.pendingSha256 ||
		tool.approvedSha256 ||
		"";
	const signals = record?.injectionSignals ?? tool.injectionSignals ?? [];
	const version = record?.version ?? tool.version ?? 0;

	const handleSaveSpec = async () => {
		try {
			await saveSpecMutation.mutateAsync({
				upstream,
				downstream,
				version,
				spec,
			});
			await refetch();
		} catch {
			// Handled by useConsoleMutation.
		}
	};

	const handleApprove = async () => {
		try {
			await approveMutation.mutateAsync({
				upstream,
				downstream,
				sha256: targetSha,
				version,
				spec,
			});
			await refetch();
			onClose();
		} catch {
			// Handled by useConsoleMutation.
		}
	};

	const handleDisable = async () => {
		const res = await askTOTP(
			"停用工具",
			`输入验证码以停用 ${upstream}/${downstream}。`,
			(totp) =>
				disableMutation.mutateAsync({
					upstream,
					downstream,
					version,
					totp,
				}),
			"停用",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!res) return;
		await refetch();
		onClose();
	};

	const handleReject = async () => {
		const ok = await confirm(
			"拒绝工具",
			`确认拒绝 ${upstream}/${downstream} 吗？拒绝后需要重新批准才能启用。`,
			"拒绝",
		);
		if (!ok) return;
		const res = await askTOTP(
			"拒绝工具",
			`输入验证码以拒绝 ${upstream}/${downstream}。`,
			(totp) =>
				rejectMutation.mutateAsync({
					upstream,
					downstream,
					version,
					totp,
				}),
			"拒绝",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!res) return;
		await refetch();
		onClose();
	};

	const handleAddVariant = async () => {
		const name = variantName.trim();
		if (!name) {
			fail(new Error("请输入变体名称"));
			return;
		}
		let paramLocks: Record<string, unknown> | undefined;
		if (variantLocks.trim()) {
			try {
				const parsed = JSON.parse(variantLocks) as unknown;
				if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
					setVariantLocksErr("必须是 JSON 对象");
					return;
				}
				paramLocks = parsed as Record<string, unknown>;
				setVariantLocksErr("");
			} catch (err) {
				setVariantLocksErr((err as Error).message);
				return;
			}
		}
		try {
			await saveVariantMutation.mutateAsync({
				upstream,
				downstream,
				name,
				enabled: true,
				version: 0,
				spec: { exposedName: name, paramLocks },
			});
			setVariantName("");
			setVariantLocks("");
			await refetch();
		} catch {
			// Handled by useConsoleMutation.
		}
	};

	const handleDeleteVariant = async (v: ToolVariant) => {
		const res = await askTOTP(
			"删除变体",
			`输入验证码以删除变体「${v.name}」。`,
			(totp) =>
				deleteVariantMutation.mutateAsync({
					upstream,
					downstream,
					name: v.name,
					totp,
				}),
			"删除",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!res) return;
		notify(`已删除变体 ${v.name}`);
		await refetch();
	};

	return (
		<Modal
			open
			title={`${tool.name} (${upstream}/${downstream})`}
			onClose={onClose}
		>
			<div className="form-stack">
				<div className="inline-row">
					<Badge
						tone={
							currentState === "active"
								? "success"
								: currentState === "drifted"
									? "warning"
									: currentState === "rejected"
										? "danger"
										: "neutral"
						}
					>
						{stateLabel[currentState] ?? currentState}
					</Badge>
					<span className="dim mono">
						版本 {version}
						{targetSha ? ` · SHA256 ${targetSha.slice(0, 12)}` : ""}
					</span>
				</div>

				{signals.length > 0 && (
					<div className="alert error" role="alert">
						<strong>检测到潜在提示词注入信号：</strong>
						{signals.join("、")}
					</div>
				)}

				{record?.state === "drifted" && record.pendingDescriptor && (
					<details open className="disclosure">
						<summary>下游契约漂移对比（已批准 vs 待审核）</summary>
						<div className="form-grid-2">
							<div>
								<p className="dim">已批准 Schema</p>
								<pre className="code-block">
									{JSON.stringify(record.approvedDescriptor ?? {}, null, 2)}
								</pre>
							</div>
							<div>
								<p className="dim">新发现 Schema</p>
								<pre className="code-block">
									{JSON.stringify(record.pendingDescriptor, null, 2)}
								</pre>
							</div>
						</div>
					</details>
				)}

				<details className="disclosure">
					<summary>下游描述与输入 Schema（只读）</summary>
					{descriptor.description && (
						<p className="detail-line">{descriptor.description}</p>
					)}
					<pre className="code-block">
						{JSON.stringify(descriptor.inputSchema ?? {}, null, 2)}
					</pre>
				</details>

				<ToolSpecFields
					spec={spec}
					schemaProps={schemaProps}
					onChange={(patch) => setSpec((prev) => ({ ...prev, ...patch }))}
				/>

				<details className="disclosure">
					<summary>派生变体 ({variants.length})</summary>
					<div className="form-stack">
						{variants.map((v) => (
							<div key={v.name} className="inline-row">
								<span className="mono">{v.name}</span>
								<span className="dim mono">
									{v.spec.paramLocks
										? JSON.stringify(v.spec.paramLocks)
										: "无参数锁"}
								</span>
								<button
									type="button"
									className="danger small"
									disabled={busy}
									onClick={() => void handleDeleteVariant(v)}
								>
									删除
								</button>
							</div>
						))}
						<div className="form-grid-2">
							<label className="field">
								<span>新变体名称</span>
								<input
									placeholder="例如 k8s.pods_list_prod"
									value={variantName}
									onChange={(e) => setVariantName(e.target.value)}
								/>
							</label>
							<label className="field">
								<span>参数锁 JSON（可选）</span>
								<input
									className="mono"
									placeholder='{"namespace":"prod"}'
									value={variantLocks}
									onChange={(e) => setVariantLocks(e.target.value)}
								/>
								{variantLocksErr && (
									<span className="field-error">{variantLocksErr}</span>
								)}
							</label>
						</div>
						<button
							type="button"
							className="secondary small"
							disabled={busy}
							onClick={() => void handleAddVariant()}
						>
							添加变体（需签名）
						</button>
					</div>
				</details>

				<div className="card-foot">
					{currentState === "active" && (
						<button
							type="button"
							className="secondary"
							disabled={busy}
							onClick={() => void handleDisable()}
						>
							停用
						</button>
					)}
					{currentState !== "rejected" && (
						<button
							type="button"
							className="danger"
							disabled={busy}
							onClick={() => void handleReject()}
						>
							拒绝
						</button>
					)}
					<button
						type="button"
						className="secondary"
						disabled={busy}
						onClick={() => void handleSaveSpec()}
					>
						保存规格
					</button>
					{(currentState === "discovered" ||
						currentState === "drifted" ||
						currentState === "disabled" ||
						currentState === "rejected") && (
						<button
							type="button"
							className="primary"
							disabled={busy}
							onClick={() => void handleApprove()}
						>
							{currentState === "drifted" || signals.length > 0
								? "批准并启用"
								: "启用"}
						</button>
					)}
				</div>
			</div>
		</Modal>
	);
}
