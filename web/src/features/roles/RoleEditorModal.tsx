import { useEffect, useMemo, useRef, useState } from "react";
import { useSaveRoleMutation } from "@/features/roles/queries.ts";
import { RolePermissionRows } from "@/features/roles/RolePermissionRows.tsx";
import { RolePreviewPanel } from "@/features/roles/RolePreviewPanel.tsx";
import {
	computeToolCandidatesByRow,
	draftsFromPermissions,
	type PermissionDraft,
	permissionsFromDrafts,
	readRoleExample,
	reservedRoleNames,
} from "@/features/roles/roleDraft.ts";
import { API, api } from "@/shared/api/client.ts";
import type {
	ApiSchemas,
	RolePreview,
	RoleView,
	ToolView,
} from "@/shared/lib/types.ts";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Modal } from "@/shared/ui/ui.tsx";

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
	tools: ToolView[];
	close: () => void;
	saved: () => Promise<void>;
}) {
	const [name, setName] = useState(role?.name ?? "");
	const [description, setDescription] = useState(role?.description ?? "");
	const [enabled, setEnabled] = useState(role?.enabled ?? true);
	const [rows, setRows] = useState<PermissionDraft[]>(() =>
		draftsFromPermissions(role?.permissions),
	);
	const nextId = useRef(rows.length);
	const [preview, setPreview] = useState<RolePreview | null>(role);
	const [previewError, setPreviewError] = useState("");
	const saveMutation = useSaveRoleMutation();
	const busy = saveMutation.isPending;
	const { askTOTP, withSign, fail, copy } = useFeedback();

	const permissions = permissionsFromDrafts(rows);
	const previewBody = JSON.stringify({ permissions });
	useEffect(() => {
		if (readOnly || !enabled) return;
		const request = new AbortController();
		const timer = setTimeout(() => {
			void api<RolePreview>(
				"POST",
				`${API.roles}/preview`,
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

	const updateRow = (id: number, patch: Partial<PermissionDraft>) => {
		setPreview(null);
		setPreviewError("");
		setRows((values) =>
			values.map((row) => (row.id === id ? { ...row, ...patch } : row)),
		);
	};

	const removeRow = (id: number) => {
		setPreview(null);
		setRows((values) => values.filter((p) => p.id !== id));
	};

	const addRow = () => {
		const id = nextId.current++;
		setPreview(null);
		setRows((values) => [
			...values,
			{ id, kind: "tool", upstreams: "", match: "", exclude: "" },
		]);
	};

	const toolCandidatesByRow = useMemo(
		() => (readOnly ? new Map() : computeToolCandidatesByRow(rows, tools)),
		[rows, tools, readOnly],
	);

	const save = async () => {
		if (
			!/^[a-z0-9][a-z0-9-]{0,63}$/.test(name) ||
			reservedRoleNames.includes(name)
		) {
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
		const result = await (role && role.boundAccounts > 0
			? withSign((signature) =>
					saveMutation.mutateAsync({
						isUpdate: true,
						name,
						body,
						signature,
					}),
				)
			: withSign((signature) =>
					signature
						? saveMutation.mutateAsync({
								isUpdate: Boolean(role),
								name,
								body,
								signature,
							})
						: askTOTP(
								role ? "更新角色" : "新建角色",
								`输入验证码以保存「${name}」。`,
								(totp) =>
									saveMutation.mutateAsync({
										isUpdate: Boolean(role),
										name,
										body,
										totp,
									}),
								"保存",
							),
				)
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
										const nextRow: PermissionDraft = {
											id: nextId.current++,
											kind: "tool",
											access: ["read"],
											upstreams: "",
											match: "*",
											exclude: "",
										};
										if (!role) {
											setName("read");
											setDescription("所有工具的只读权限");
											setEnabled(true);
											setRows([nextRow]);
										} else {
											setRows((values) => [...values, nextRow]);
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
						{!readOnly && tools.length === 0 && (
							<p className="callout warn" role="note">
								暂无已启用工具。新接入的上游工具默认未启用，请先在「工具目录」中启用后，再在此处为角色授权。
							</p>
						)}
						<RolePermissionRows
							rows={rows}
							upstreams={upstreams}
							toolCandidatesByRow={toolCandidatesByRow}
							readOnly={readOnly}
							busy={busy}
							onUpdate={updateRow}
							onRemove={removeRow}
							onAdd={addRow}
						/>
					</div>
					<RolePreviewPanel
						readOnly={readOnly}
						enabled={enabled}
						preview={preview}
						previewError={previewError}
					/>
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
