import type { RoleView } from "@/shared/lib/types.ts";
import { Badge, EmptyRow, SkeletonRows } from "@/shared/ui/ui.tsx";

export function RoleList({
	roles,
	isError,
	readOnly,
	onOpen,
	onDelete,
}: {
	roles: RoleView[] | null;
	isError: boolean;
	readOnly: boolean;
	onOpen: (role: RoleView) => void;
	onDelete: (role: RoleView) => void;
}) {
	return (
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
					{roles === null && !isError && <SkeletonRows cols={8} />}
					{roles === null && isError && (
						<EmptyRow cols={8} text="加载失败，请刷新重试" />
					)}
					{roles?.length === 0 && <EmptyRow cols={8} text="暂无业务角色" />}
					{roles?.map((role) => {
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
											onClick={() => onOpen(role)}
										>
											{editable ? "编辑" : "查看"}
										</button>
										{editable && (
											<button
												type="button"
												className="danger-outline small"
												onClick={() => onDelete(role)}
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
	);
}
