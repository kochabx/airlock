import {
	kindOptions,
	type PermissionDraft,
} from "@/features/roles/roleDraft.ts";
import { list } from "@/shared/lib/format.ts";
import type { RolePermission, RolePermissionKind } from "@/shared/lib/types.ts";
import { Choices, Select } from "@/shared/ui/ui.tsx";

interface Props {
	rows: PermissionDraft[];
	upstreams: string[];
	toolCandidatesByRow: Map<
		number,
		{ candidates: string[]; unexposedCount: number }
	>;
	readOnly: boolean;
	busy: boolean;
	onUpdate: (id: number, patch: Partial<PermissionDraft>) => void;
	onRemove: (id: number) => void;
	onAdd: () => void;
}

export function RolePermissionRows({
	rows,
	upstreams,
	toolCandidatesByRow,
	readOnly,
	busy,
	onUpdate,
	onRemove,
	onAdd,
}: Props) {
	return (
		<>
			<h3>授权条目</h3>
			{!rows.length && <p className="dim">当前没有授权条目。</p>}
			{rows.map((row, idx) => {
				const entry =
					row.kind === "tool" && !readOnly
						? toolCandidatesByRow.get(row.id)
						: undefined;
				return (
					<fieldset
						disabled={readOnly || busy}
						key={row.id}
						className="role-permission role-fields subcard"
					>
						<div className="role-permission-head">
							<span className="role-permission-title">授权条目 #{idx + 1}</span>
							{!readOnly && (
								<button
									type="button"
									className="danger-outline small"
									onClick={() => onRemove(row.id)}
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
										onUpdate(row.id, {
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
										onUpdate(row.id, {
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
									onUpdate(row.id, { upstreams: e.target.value })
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
										onUpdate(row.id, { upstreams: values.join(", ") })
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
								onChange={(e) => onUpdate(row.id, { match: e.target.value })}
							/>
						</label>
						{entry &&
							(entry.candidates.length > 0 || entry.unexposedCount > 0) && (
								<>
									{entry.candidates.length > 0 && (
										<div className="role-tool-choices">
											<Choices
												label="选择已暴露工具"
												options={["*", ...entry.candidates]}
												selected={list(row.match)}
												onChange={(values) =>
													onUpdate(row.id, { match: values.join(", ") })
												}
												disabled={busy}
											/>
										</div>
									)}
									{entry.unexposedCount > 0 && (
										<p className="dim">
											另有 {entry.unexposedCount}{" "}
											个未暴露工具，请先前往「工具目录」审核暴露。
										</p>
									)}
								</>
							)}
						<label className="field">
							排除模式
							<input
								value={row.exclude}
								placeholder="例如 *secret*"
								onChange={(e) => onUpdate(row.id, { exclude: e.target.value })}
							/>
						</label>
					</fieldset>
				);
			})}
			{!readOnly && (
				<button
					type="button"
					className="secondary"
					disabled={busy}
					onClick={onAdd}
				>
					添加授权条目
				</button>
			)}
		</>
	);
}
