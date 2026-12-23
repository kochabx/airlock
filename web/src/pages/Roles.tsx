import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { ExamplePopover } from "../components/ExamplePopover.tsx";
import { useFeedback } from "../components/feedback.tsx";
import {
	Badge,
	Choices,
	EmptyRow,
	Modal,
	PageHead,
	RefreshButton,
	Select,
	SkeletonRows,
} from "../components/ui.tsx";
import { API, api, get, resourcePath } from "../lib/api.ts";
import { list } from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
import { queryKeys } from "../lib/query.ts";
import type {
	ApiSchemas,
	RegistryTool,
	RegistryView,
	Role,
	RoleMatchGroup,
	RolePermission,
	RolePermissionKind,
	RolePreview,
	RoleView,
	Snapshot,
} from "../lib/types.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";

const kindLabels: Record<RolePermissionKind, string> = {
	tool: "工具",
	resource: "资源",
	prompt: "提示词",
	llm: "LLM 路由",
	a2a_task: "A2A 代理",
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
const path = (name: string) => resourcePath(API.roles, name);

export function Roles({ readOnly }: { readOnly: boolean }) {
	const [editing, setEditing] = useState<RoleView | "new" | null>(null);
	const [upstreams, setUpstreams] = useState<string[]>([]);
	const { guard, confirm, askTOTP, notify } = useFeedback();
	const {
		data,
		isFetching: busy,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: queryKeys.roles,
		queryFn: ({ signal }) => get<{ roles: RoleView[] }>(API.roles, { signal }),
	});
	useEffect(() => {
		if (!editing || readOnly) return;
		const request = new AbortController();
		void get<Snapshot>(API.snapshot, { signal: request.signal }).then(
			(s) => setUpstreams((s.upstreams ?? []).map((u) => u.name).sort()),
			() => {
				if (!request.signal.aborted) setUpstreams([]);
			},
		);
		return () => request.abort();
	}, [editing, readOnly]);

	const { data: registryData } = useQuery({
		queryKey: queryKeys.registry,
		queryFn: ({ signal }) => get<RegistryView>(API.registry, { signal }),
		enabled: Boolean(editing) && !readOnly,
		retry: false,
	});

	const remove = (role: RoleView) =>
		void guard(async () => {
			if (!(await confirm("删除角色", `确认删除「${role.name}」？`, "删除")))
				return;
			const done = await askTOTP(
				"删除角色",
				`输入验证码以删除「${role.name}」。`,
				async (totp) => {
					await api("DELETE", path(role.name), undefined, { totp });
					return true;
				},
				"删除",
			);
			if (!done) return;
			notify("角色已删除，后台同步中");
			await load();
		});

	return (
		<section className="tab">
			<PageHead title="角色管理">
				<RefreshButton busy={busy} onClick={() => void load()} />
				{!readOnly && (
					<button type="button" onClick={() => setEditing("new")}>
						新建角色
					</button>
				)}
			</PageHead>
			<div className="card table-card">
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>描述</th>
							<th>来源</th>
							<th>状态</th>
							<th>授权条目</th>
							<th>命中工具</th>
							<th>绑定账户</th>
							<th>操作</th>
						</tr>
					</thead>
					<tbody>
						{!data && !isError && <SkeletonRows cols={8} />}
						{!data && isError && (
							<EmptyRow cols={8} text="加载失败，请刷新重试" />
						)}
						{data?.roles.length === 0 && (
							<EmptyRow cols={8} text="暂无业务角色" />
						)}
						{data?.roles.map((role) => {
							const editable =
								!readOnly && role.source === "db" && !role.shadowed;
							return (
								<tr key={role.source + "/" + role.name}>
									<td className="mono">{role.name}</td>
									<td>{role.description || "—"}</td>
									<td>{role.source === "yaml" ? "静态配置" : "动态配置"}</td>
									<td>
										<Badge
											tone={
												role.enabled && !role.shadowed ? "success" : "neutral"
											}
										>
											{role.shadowed
												? "被覆盖"
												: role.enabled
													? "已启用"
													: "已禁用"}
										</Badge>
									</td>
									<td>{role.permissions.length}</td>
									<td>{role.counts.tools}</td>
									<td>{role.boundAccounts}</td>
									<td>
										<div className="actions">
											<button
												type="button"
												className="ghost small"
												onClick={() => setEditing(role)}
											>
												{editable ? "编辑" : "查看"}
											</button>
											{editable && (
												<button
													type="button"
													className="danger-outline small"
													onClick={() => remove(role)}
												>
													删除
												</button>
											)}
										</div>
									</td>
								</tr>
							);
						})}
					</tbody>
				</table>
			</div>
			{editing && (
				<RoleEditor
					role={editing === "new" ? null : editing}
					readOnly={
						readOnly ||
						(editing !== "new" &&
							(editing.source === "yaml" || !!editing.shadowed))
					}
					upstreams={upstreams}
					tools={registryData?.tools ?? []}
					close={() => setEditing(null)}
					saved={async () => {
						setEditing(null);
						await load();
					}}
				/>
			)}
		</section>
	);
}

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

function RoleEditor({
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
	const [busy, run] = useBusy();
	const { guard, askTOTP, withIAMSign, notify, copy } = useFeedback();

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
	const save = () =>
		run(() =>
			guard(async () => {
				if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(name) || reserved.includes(name))
					throw new Error(
						"角色名称须以小写字母或数字开头，可包含短横线，且不能使用控制台角色名称",
					);
				if (permissions.some((p) => !p.match.length))
					throw new Error("每个授权条目至少需要一个匹配模式");
				const body: ApiSchemas["RoleWrite"] = {
					name,
					description: description.trim(),
					enabled,
					permissions,
					version: role?.version,
				};
				const result = await withIAMSign((iamSignature) =>
					askTOTP(
						role ? "更新角色" : "新建角色",
						`输入验证码以保存「${name}」。`,
						(totp) =>
							api<Role>(
								role ? "PUT" : "POST",
								role ? path(name) : API.roles,
								body,
								{
									totp,
									iamSignature,
								},
							),
						"保存",
					),
				);
				if (!result) return;
				notify("角色已保存，后台同步中");
				await saved();
			}),
		);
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
												row.kind === "tool" || row.kind === "a2a_task"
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
										const ups = list(row.upstreams);
										const acc = row.access ?? [];
										const inScope = tools.filter(
											(t) =>
												!ups.length ||
												ups.some((p) => matchGlob(p, t.upstream)),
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
										const unexposedCount = inScope.filter(
											(t) => !t.access,
										).length;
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
