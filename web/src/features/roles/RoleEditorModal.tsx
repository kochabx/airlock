import { useEffect, useMemo, useRef, useState } from "react";
import { useSaveRoleMutation } from "@/features/roles/queries.ts";
import { API, api } from "@/shared/api/client.ts";
import { list } from "@/shared/lib/format.ts";
import type {
	ApiSchemas,
	RegistryTool,
	RoleMatchGroup,
	RolePermission,
	RolePermissionKind,
	RolePreview,
	RoleView,
} from "@/shared/lib/types.ts";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Choices, Modal, Select } from "@/shared/ui/ui.tsx";

const kindLabels: Record<RolePermissionKind, string> = {
	tool: "工具",
	resource: "资源",
	prompt: "提示词",
	llm: "LLM 路由",
	a2a: "A2A 代理",
};
const kindOptions = Object.entries(kindLabels).map(([value, label]) => ({
	value,
	label,
}));
const groups: Record<RoleMatchGroup, string> = {
	tools: "工具",
	resources: "资源",
	prompts: "提示词",
	llmRoutes: "LLM 路由",
	a2aAgents: "A2A 代理",
};
const reserved = ["admin", "approver", "auditor", "break-glass"];
const readRoleExample = JSON.stringify(
	{
		name: "read",
		description: "所有工具的只读权限",
		enabled: true,
		permissions: [{ kind: "tool", access: ["read"], match: ["*"] }],
	},
	null,
	2,
);

interface PermissionDraft
	extends Omit<RolePermission, "match" | "exclude" | "upstreams"> {
	id: number;
	upstreams: string;
	match: string;
	exclude: string;
}

function matchGlob(pattern: string, value: string): boolean {
	if (pattern === "*") return true;
	const escaped = pattern
		.replace(/[.+^${}()|[\]\\]/g, "\\$&")
		.replace(/\*/g, ".*")
		.replace(/\?/g, ".");
	return new RegExp(`^${escaped}$`).test(value);
}

export function RoleEditor({
	role,
	readOnly,
	upstreams,
	tools,
	close,
	saved,
}: {
	role: RoleView | null;
	readOnly: boolean;
	upstreams: string[];
	tools: RegistryTool[];
	close: () => void;
	saved: () => Promise<void>;
}) {
	const [name, setName] = useState(role?.name ?? "");
	const [description, setDescription] = useState(role?.description ?? "");
	const [enabled, setEnabled] = useState(role?.enabled ?? true);
	const [rows, setRows] = useState<PermissionDraft[]>(() =>
		(role?.permissions ?? []).map((p, id) => ({
			...p,
			id,
			upstreams: p.upstreams?.join(", ") ?? "",
			match: p.match.join(", "),
			exclude: p.exclude?.join(", ") ?? "",
		})),
	);
	const nextId = useRef(rows.length);
	const [preview, setPreview] = useState<RolePreview | null>(role);
	const [previewError, setPreviewError] = useState("");
	const saveMutation = useSaveRoleMutation();
	const busy = saveMutation.isPending;
	const { askTOTP, withIAMSign, fail, copy } = useFeedback();

	const permissions: RolePermission[] = rows.map((p) => ({
		kind: p.kind,
		access: p.access,
		match: list(p.match),
		exclude: list(p.exclude),
		upstreams: list(p.upstreams),
	}));
	const previewBody = JSON.stringify({ permissions });
	useEffect(() => {
		if (readOnly || !enabled) return;
		const request = new AbortController();
		const timer = setTimeout(() => {
			void api<RolePreview>(
				"POST",
				API.roles + "/preview",
				JSON.parse(previewBody),
				{ signal: request.signal },
			).then(
				(result) => {
					if (!request.signal.aborted) {
						setPreview(result);
						setPreviewError("");
					}
				},
				(error: Error) => {
					if (!request.signal.aborted) {
						setPreview(null);
						setPreviewError(error.message);
					}
				},
			);
		}, 300);
		return () => {
			clearTimeout(timer);
			request.abort();
		};
	}, [previewBody, readOnly, enabled]);

	const update = (id: number, patch: Partial<PermissionDraft>) => {
		setPreview(null);
		setPreviewError("");
		setRows((values) =>
			values.map((row) => (row.id === id ? { ...row, ...patch } : row)),
		);
	};

	const toolCandidatesByRow = useMemo(() => {
		const map = new Map<
			number,
			{ candidates: string[]; unexposedCount: number }
		>();
		if (readOnly) return map;
		for (const row of rows) {
			if (row.kind !== "tool") continue;
			const ups = list(row.upstreams);
			const acc = row.access ?? [];
			const inScope = tools.filter(
				(t) => !ups.length || ups.some((p) => matchGlob(p, t.upstream)),
			);
			const candidates = inScope
				.filter(
					(t) =>
						Boolean(t.access) &&
						(!acc.length ||
							(t.access !== "" &&
								t.access !== "deny" &&
								acc.includes(t.access))),
				)
				.map((t) => t.name);
			const unexposedCount = inScope.filter((t) => !t.access).length;
			map.set(row.id, { candidates, unexposedCount });
		}
		return map;
	}, [rows, tools, readOnly]);

	const save = async () => {
		if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(name) || reserved.includes(name)) {
			fail(
				new Error(
					"角色名称须以小写字母或数字开头，可包含短横线，且不能使用控制台角色名称",
				),
			);
			return;
		}
		if (permissions.some((p) => !p.match.length)) {
			fail(new Error("每个授权条目至少需要一个匹配模式"));
			return;
		}
		const body: ApiSchemas["RoleWrite"] = {
			name,
			description: description.trim(),
			enabled,
			permissions,
			version: role?.version,
		};
		const result = await askTOTP(
			role ? "更新角色" : "新建角色",
			`输入验证码以保存「${name}」。`,
			(totp) =>
				withIAMSign((iamSignature) =>
					saveMutation.mutateAsync({
						isUpdate: Boolean(role),
						name,
						body,
						totp,
						iamSignature,
					}),
				),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!result) return;
		await saved();
	};

	return (
		<Modal
			open
			title={
				readOnly
					? `角色详情 · ${name}`
					: role
						? `编辑角色 · ${name}`
						: "新建角色"
			}
			onClose={busy ? () => {} : close}
			wide
			raw
		>
			<form
				className="modal-form"
				onSubmit={(e) => {
					e.preventDefault();
					if (!readOnly) void save();
				}}
			>
				<div className="modal-body role-editor">
					<div className="role-editor-fields">
						{!readOnly && (
							<div className="card-head">
								<h3>基本信息</h3>
								<ExamplePopover
									title="只读角色示例"
									fields={[
										{ name: "name", desc: "角色名，如 read" },
										{ name: "kind", desc: "授权类型，tool 表示工具能力" },
										{ name: "access", desc: "访问级别，read 仅允许只读工具" },
										{ name: "match", desc: "匹配模式，* 表示匹配所有上游工具" },
									]}
									code={readRoleExample}
									tip="点击「填入示例」将一键填入所有工具的只读权限配置，可在右侧实时查看命中的工具。"
									onApply={() => {
										if (!role) {
											setName("read");
											setDescription("所有工具的只读权限");
											setEnabled(true);
											setRows([
												{
													id: nextId.current++,
													kind: "tool",
													access: ["read"],
													upstreams: "",
													match: "*",
													exclude: "",
												},
											]);
										} else {
											setRows((values) => [
												...values,
												{
													id: nextId.current++,
													kind: "tool",
													access: ["read"],
													upstreams: "",
													match: "*",
													exclude: "",
												},
											]);
										}
										setPreview(null);
										setPreviewError("");
									}}
									onCopy={() => void copy(readRoleExample)}
								/>
							</div>
						)}
						<fieldset disabled={readOnly || busy} className="role-fields">
							<label className="field">
								名称
								<input
									required
									maxLength={64}
									readOnly={!!role}
									value={name}
									onChange={(e) => setName(e.target.value)}
								/>
							</label>
							<label className="field">
								描述
								<input
									value={description}
									onChange={(e) => setDescription(e.target.value)}
								/>
							</label>
							<label className="choice toggle">
								<input
									type="checkbox"
									checked={enabled}
									onChange={(e) => setEnabled(e.target.checked)}
								/>
								启用角色
							</label>
						</fieldset>
						<h3>授权条目</h3>
						{!rows.length && <p className="dim">当前没有授权条目。</p>}
						{rows.map((row, idx) => (
							<fieldset
								disabled={readOnly || busy}
								key={row.id}
								className="role-permission role-fields subcard"
							>
								<div className="role-permission-head">
									<span className="role-permission-title">
										授权条目 #{idx + 1}
									</span>
									{!readOnly && (
										<button
											type="button"
											className="danger-outline small"
											onClick={() => {
												setPreview(null);
												setRows((values) =>
													values.filter((p) => p.id !== row.id),
												);
											}}
										>
											删除授权条目
										</button>
									)}
								</div>
								<div className="role-permission-row">
									<div className="field">
										类型
										<Select
											label="类型"
											value={row.kind}
											options={kindOptions}
											disabled={readOnly || busy}
											onChange={(value) =>
												update(row.id, {
													kind: value as RolePermissionKind,
													access: [],
												})
											}
										/>
									</div>
									<div className="field">
										访问级别（留空不限）
										<Choices
											label="访问级别"
											options={
												row.kind === "tool" || row.kind === "a2a"
													? ["read", "write", "destructive"]
													: ["read"]
											}
											selected={row.access ?? []}
											onChange={(access) =>
												update(row.id, {
													access: access as RolePermission["access"],
												})
											}
											disabled={readOnly || busy}
										/>
									</div>
								</div>
								<label className="field">
									上游范围（留空匹配全部）
									<input
										value={row.upstreams}
										placeholder="例如 k8s, mongo-*"
										onChange={(e) =>
											update(row.id, { upstreams: e.target.value })
										}
									/>
								</label>
								{["tool", "resource", "prompt"].includes(row.kind) &&
									!!upstreams.length &&
									!readOnly && (
										<Choices
											label="选择已有上游"
											options={upstreams}
											selected={list(row.upstreams)}
											onChange={(values) =>
												update(row.id, { upstreams: values.join(", ") })
											}
											disabled={busy}
										/>
									)}
								<label className="field">
									匹配模式
									<input
										required
										value={row.match}
										placeholder="例如 pods_*, k8s.nodes_*"
										onChange={(e) => update(row.id, { match: e.target.value })}
									/>
								</label>
								{row.kind === "tool" &&
									!readOnly &&
									(() => {
										const entry = toolCandidatesByRow.get(row.id);
										if (!entry) return null;
										const { candidates, unexposedCount } = entry;
										if (!candidates.length && unexposedCount === 0) return null;
										return (
											<>
												{candidates.length > 0 && (
													<div className="role-tool-choices">
														<Choices
															label="选择已暴露工具"
															options={["*", ...candidates]}
															selected={list(row.match)}
															onChange={(values) =>
																update(row.id, { match: values.join(", ") })
															}
															disabled={busy}
														/>
													</div>
												)}
												{unexposedCount > 0 && (
													<p className="dim">
														另有 {unexposedCount}{" "}
														个未暴露工具，请先前往「工具目录」审核暴露。
													</p>
												)}
											</>
										);
									})()}
								<label className="field">
									排除模式
									<input
										value={row.exclude}
										placeholder="例如 *secret*"
										onChange={(e) =>
											update(row.id, { exclude: e.target.value })
										}
									/>
								</label>
							</fieldset>
						))}
						{!readOnly && (
							<button
								type="button"
								className="secondary"
								disabled={busy}
								onClick={() => {
									const id = nextId.current++;
									setPreview(null);
									setRows((values) => [
										...values,
										{ id, kind: "tool", upstreams: "", match: "", exclude: "" },
									]);
								}}
							>
								添加授权条目
							</button>
						)}
					</div>
					<aside
						className="role-preview"
						aria-label={readOnly ? "当前授权" : "授权预览"}
						aria-live="polite"
					>
						<h3>{readOnly ? "当前授权" : "授权预览"}</h3>
						{!enabled ? (
							<p>角色禁用时，所有能力均不授权。</p>
						) : previewError ? (
							<p className="callout warn">{previewError}</p>
						) : preview?.counts && preview?.matched ? (
							Object.entries(groups).map(([key, label]) => {
								const group = key as RoleMatchGroup;
								const matched = preview.matched?.[group] ?? [];
								return (
									<details key={key} open={!!preview.counts?.[group]}>
										<summary>
											{label} · {preview.counts?.[group] ?? 0}
										</summary>
										{matched.length > 0 && (
											<ul>
												{matched.map((match) => (
													<li key={match.name}>
														<strong className="mono">{match.name}</strong>
														<br />
														<span className="dim">
															{match.upstream} · {match.access}
														</span>
													</li>
												))}
											</ul>
										)}
									</details>
								);
							})
						) : (
							<p className="dim">正在匹配能力…</p>
						)}
					</aside>
				</div>
				<div className="modal-foot">
					<button
						type="button"
						className="secondary"
						disabled={busy}
						onClick={close}
					>
						{readOnly ? "关闭" : "取消"}
					</button>
					{!readOnly && (
						<button type="submit" disabled={busy}>
							保存
						</button>
					)}
				</div>
			</form>
		</Modal>
	);
}
