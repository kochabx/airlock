import { SegmentedSwitch } from "../components/SegmentedSwitch.tsx";
import { useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { TokenTable } from "../components/Tokens.tsx";
import {
	EmptyRow,
	PageHead,
	RefreshButton,
	RoleTags,
	Scope,
	Secret,
	SkeletonRows,
	Tooltip,
} from "../components/ui.tsx";
import { API, api, get, peek, post } from "../lib/api.ts";
import { queryKeys } from "../lib/query.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";
import { useMe } from "../lib/session.tsx";
import type { APIToken, User, UserOptions } from "../lib/types.ts";
import { ServiceTokenEditor } from "./users/ServiceTokenEditor.tsx";
import { UserEditor } from "./users/UserEditor.tsx";
import type { Editing, Kind } from "./users/types.ts";

// Account administration: user accounts sign in and review, service
// accounts call tools with API tokens.

export function Users() {
	const me = useMe();
	const { guard, notify, confirm, askTOTP, withIAMSign, copy } = useFeedback();
	const [kind, setKind] = useState<Kind>("user");
	const [editing, setEditing] = useState<Editing | null>(null);
	const [tempPassword, setTempPassword] = useState("");
	const [tokenOwner, setTokenOwner] = useState("");
	const { data, isFetching: busy, isError, refetch: load } = useConsoleQuery({
		queryKey: queryKeys.users,
		initialData: () => {
			const users = peek<{ users?: User[] }>(API.users);
			const tokens = peek<{ tokens?: APIToken[] }>(API.tokens);
			return users && tokens
				? { users: users.users ?? [], tokens: tokens.tokens ?? [] }
				: undefined;
		},
		queryFn: async ({ signal }) => {
			const [users, tokens] = await Promise.all([
				get<{ users?: User[] }>(API.users, { signal }),
				get<{ tokens?: APIToken[] }>(API.tokens, { signal }),
			]);
			return { users: users.users ?? [], tokens: tokens.tokens ?? [] };
		},
	});
	const users = data?.users ?? null;
	const tokens = data?.tokens ?? null;

	const edit = (user: User | null, k: Kind = user?.kind ?? "user") =>
		guard(async () => {
			const options = await get<UserOptions>(API.userOptions);
			setEditing({ user, kind: k, options });
			setTokenOwner("");
		});

	const all = users ?? [];
	const shown = all.filter((u) => u.kind === kind);
	const path = (u: User) => API.users + "/" + encodeURIComponent(u.username);

	const resetPassword = (u: User) =>
		guard(async () => {
			const result = await askTOTP(
				"重置「" + u.username + "」的密码",
				"输入你自己的 TOTP 验证码确认。将生成临时密码，对方现有登录会话立即失效。",
				(totp) =>
					post<{ password?: string }>(path(u) + "/reset-password", { totp }),
				"重置密码",
			);
			if (result && result !== true && result.password)
				setTempPassword(result.password);
		});
	const resetTOTP = (u: User) =>
		guard(async () => {
			const done = await askTOTP(
				"重置「" + u.username + "」的 TOTP",
				"输入你自己的 TOTP 验证码确认。对方现有登录会话立即失效，下次登录时需要重新绑定 TOTP。",
				(totp) => post(path(u) + "/reset-totp", { totp }),
				"重置 TOTP",
			);
			if (!done) return;
			await load();
			notify("TOTP 已重置");
		});
	const remove = (u: User) =>
		guard(async () => {
			if (
				!(await confirm(
					"删除账户",
					"「" + u.username + "」的会话和 API Token 将失效，历史审计仍可查询。",
					"删除",
				))
			)
				return;
			const deleted = await withIAMSign((iamSignature) =>
				api("DELETE", path(u), undefined, { iamSignature }),
			);
			if (deleted === null) return;
			setEditing(null);
			setTokenOwner("");
			setTempPassword("");
			await load();
			notify("账户已删除");
		});

	return (
		<section className="tab">
			<PageHead title="账户管理">
				<RefreshButton busy={busy} onClick={() => void load()} />
			</PageHead>
			{editing && (
				<UserEditor
					key={(editing.user?.username ?? "new") + editing.kind}
					editing={editing}
					self={Boolean(editing.user && editing.user.username === me.subject)}
					onKind={(k) => setEditing({ ...editing, kind: k })}
					onCancel={() => setEditing(null)}
					onSaved={async (password, savedKind) => {
						setEditing(null);
						setTempPassword(password ?? "");
						setKind(savedKind);
						await load();
					}}
				/>
			)}
			{tempPassword && (
				<div className="card secret">
					<Secret
						title="临时密码"
						note="只显示这一次；对方用它登录后必须修改密码并绑定 TOTP。"
						value={tempPassword}
						onCopy={(v) => void copy(v)}
					/>
				</div>
			)}
			{tokenOwner && (
				<ServiceTokenEditor
					key={tokenOwner}
					owner={tokenOwner}
					onClose={() => setTokenOwner("")}
					onIssued={load}
				/>
			)}
			<div className="card table-card">
				<div className="card-head account-head">
					<SegmentedSwitch
						label="账户类型"
						value={kind}
						className="segmented account-switch"
						options={[
							{
								value: "user",
								label: "用户账户",
								showZeroBadge: true,
								badge: all.filter((u) => u.kind === "user").length,
							},
							{
								value: "service",
								label: "服务账户",
								showZeroBadge: true,
								badge: all.filter((u) => u.kind === "service").length,
							},
						]}
						onChange={setKind}
					/>
					<div className="toolbar">
						<button type="button" onClick={() => void edit(null, kind)}>
							{kind === "service" ? "新建服务账户" : "新建用户"}
						</button>
					</div>
				</div>
				<table>
					<thead>
						<tr>
							<th>账户</th>
							<th>来源</th>
							<th>角色</th>
							<th>范围</th>
							<th>TOTP</th>
							<th>状态</th>
							<th>操作</th>
						</tr>
					</thead>
					<tbody>
						{shown.map((u) => {
							const self = u.username === me.subject;
							const service = u.kind === "service";
							return (
								<tr key={u.username}>
									<td>
										{u.username}
										{self && <span className="tag self-tag">当前账户</span>}
									</td>
									<td>{u.source || <span className="dim">—</span>}</td>
									<td>
										<RoleTags roles={[...(u.staffRoles ?? []), ...(u.roles ?? [])]} />
									</td>
									<td>
										<Scope
											values={[
												...(u.environments ?? []),
												...Object.entries(u.scopes ?? {}).flatMap(([k, vs]) =>
													vs
														.filter((v) => v && v !== "*")
														.map((v) => `${k}:${v}`),
												),
											]}
										/>
									</td>
									<td>
										{service ? (
											<Tooltip content="服务账户只用 API Token 调用 MCP，不登录控制台，无需 TOTP">
												<span className="dim">不适用</span>
											</Tooltip>
										) : (
											<span
												className={
													"badge badge-" +
													(u.totpEnrolled ? "success" : "warning")
												}
											>
												{u.totpEnrolled ? "已绑定" : "未绑定"}
											</span>
										)}
									</td>
									<td>
										<span
											className={
												"badge badge-" + (u.disabled ? "danger" : "success")
											}
										>
											{u.disabled ? "已禁用" : "启用"}
										</span>
									</td>
									<td>
										<div className="actions">
											<button
												type="button"
												className="secondary"
												onClick={() => void edit(u)}
											>
												编辑
											</button>
											{service && !u.disabled && (
												<button
													type="button"
													className="secondary"
													onClick={() => {
														setEditing(null);
														setTokenOwner(u.username);
													}}
												>
													签发令牌
												</button>
											)}
											{/* Resets need the administrator's own TOTP and never apply
                          to the signed-in account. */}
											{!self && !service && u.source === "local" && (
												<button
													type="button"
													className="secondary"
													onClick={() => void resetPassword(u)}
												>
													重置密码
												</button>
											)}
											{!self && u.totpEnrolled && (
												<button
													type="button"
													className="secondary"
													onClick={() => void resetTOTP(u)}
												>
													重置 TOTP
												</button>
											)}
											{!self && (
												<button
													type="button"
													className="danger-outline"
													onClick={() => void remove(u)}
												>
													删除
												</button>
											)}
										</div>
									</td>
								</tr>
							);
						})}
						{isError && !users && <EmptyRow cols={7} text="加载失败，请刷新重试" />}
						{users === null && !isError && <SkeletonRows cols={7} rows={3} />}
						{users !== null && !shown.length && (
							<EmptyRow
								cols={7}
								text={kind === "service" ? "暂无服务账户" : "暂无用户账户"}
							/>
						)}
					</tbody>
				</table>
			</div>
			<div className="card table-card">
				<div className="card-head">
					<h2>全部 API Token</h2>
				</div>
				<TokenTable tokens={tokens} admin onChanged={load} />
			</div>
		</section>
	);
}
