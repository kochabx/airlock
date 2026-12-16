import { useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { TokenTable, ttlDayOptions } from "../components/Tokens.tsx";
import {
	EmptyRow,
	PageHead,
	RoleTags,
	Scope,
	Secret,
	Select,
	Tooltip,
} from "../components/ui.tsx";
import { API, ApiError, get, peek, post } from "../lib/api.ts";
import { byNewest, fmtTime } from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
import { queryKeys } from "../lib/query.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";
import type { OAuthSession } from "../lib/oauth.ts";
import type { Account as AccountInfo, APIToken } from "../lib/types.ts";
import { MyGrants } from "./Grants.tsx";

// My account: profile, password change and personal API tokens.
export function Account() {
	const { guard, notify, copy, fail } = useFeedback();
	const [secret, setSecret] = useState("");
	const [name, setName] = useState("");
	const [ttl, setTTL] = useState("90");
	const [current, setCurrent] = useState("");
	const [password, setPassword] = useState("");
	const [confirm, setConfirm] = useState("");
	const [issuing, runIssue] = useBusy();
	const [changing, runChange] = useBusy();

	const { data, refetch: load } = useConsoleQuery({
		queryKey: queryKeys.account,
		initialData: () => {
			const account = peek<AccountInfo>(API.account);
			const tokens = peek<{ tokens?: APIToken[] }>(API.accountTokens);
			const sessions = peek<{ sessions?: OAuthSession[] }>(API.accountOAuth);
			return account && tokens && sessions
				? { account, tokens: tokens.tokens ?? [], sessions: sessions.sessions ?? [] }
				: undefined;
		},
		queryFn: async ({ signal }) => {
			const [account, tokens, sessions] = await Promise.all([
				get<AccountInfo>(API.account, { signal }),
				get<{ tokens?: APIToken[] }>(API.accountTokens, { signal }),
				get<{ sessions?: OAuthSession[] }>(API.accountOAuth, { signal }).catch((error: unknown) => {
					if (error instanceof ApiError && error.status === 404) return null;
					throw error;
				}),
			]);
			return { account, tokens: tokens.tokens ?? [], sessions: sessions ? sessions.sessions ?? [] : null };
		},
	});
	const account = data?.account ?? null;
	const tokens = data?.tokens ?? null;
	const sessions = data?.sessions ? byNewest(data.sessions, (s) => s.created) : null;

	const issue = () =>
		runIssue(() =>
			guard(async () => {
				if (!name.trim()) throw new Error("请输入令牌名称");
				setSecret("");
				const issued = await post<{ secret: string }>(API.accountTokens, {
					name: name.trim(),
					ttlDays: Number(ttl),
				});
				setName("");
				setSecret(issued.secret);
				await load();
				notify("令牌已签发");
			}),
		);
	const revokeSession = (s: OAuthSession) =>
		guard(async () => {
			await post(API.accountOAuth + "/" + encodeURIComponent(s.id) + "/revoke");
			notify("已撤销 " + (s.clientName || s.clientId) + " 的授权");
			await load();
		});
	const change = () =>
		runChange(async () => {
			if (!current) return fail(new Error("请输入当前密码"));
			if (password.length < 10)
				return fail(new Error("新密码至少需要 10 个字符"));
			if (password !== confirm) return fail(new Error("两次密码不一致"));
			await guard(async () => {
				await post("/ui/auth/password/change", { current, password });
				setCurrent("");
				setPassword("");
				setConfirm("");
				notify("密码已修改");
			});
		});

	return (
		<section className="tab">
			<PageHead title="我的账号" />
			<div className="columns account-columns">
				<div className="card">
					<div className="card-head">
						<h2>资料</h2>
						{account && (
							<span className="badge badge-neutral">
								{account.source === "oidc" ? "SSO" : "本地"}
							</span>
						)}
					</div>
					{account && (
						<dl className="kv">
							<div>
								<dt>用户名</dt>
								<dd>{account.username}</dd>
							</div>
							<div>
								<dt>角色</dt>
								<dd>
									<RoleTags roles={[...(account.staffRoles ?? []), ...(account.roles ?? [])]} />
								</dd>
							</div>
							<div>
								<dt>环境</dt>
								<dd>
									<Scope values={account.environments} />
								</dd>
							</div>
							{Object.entries(account.scopes ?? {}).map(([key, vals]) => (
								<div key={key}>
									<dt>作用域 ({key})</dt>
									<dd>
										<Scope values={vals} />
									</dd>
								</div>
							))}
						</dl>
					)}
					{account?.source === "local" && (
						<div>
							<div className="card-head spaced">
								<h2>修改密码</h2>
							</div>
							<form
								className="form-stack"
								noValidate
								onSubmit={(e) => {
									e.preventDefault();
									void change();
								}}
							>
								<label className="field">
									当前密码{" "}
									<input
										type="password"
										autoComplete="current-password"
										required
										value={current}
										onChange={(e) => setCurrent(e.target.value)}
									/>
								</label>
								<label className="field">
									新密码{" "}
									<input
										type="password"
										autoComplete="new-password"
										placeholder="至少 10 个字符"
										minLength={10}
										maxLength={72}
										required
										value={password}
										onChange={(e) => setPassword(e.target.value)}
									/>
								</label>
								<label className="field">
									确认新密码{" "}
									<input
										type="password"
										autoComplete="new-password"
										minLength={10}
										maxLength={72}
										required
										value={confirm}
										onChange={(e) => setConfirm(e.target.value)}
									/>
								</label>
								<div className="row-actions">
									<button type="submit" disabled={changing}>
										修改密码
									</button>
								</div>
							</form>
						</div>
					)}
					{account?.source === "oidc" && (
						<p className="callout">
							SSO 账号的密码在身份提供方修改；角色和环境按{" "}
							<code>oidc.groups</code> 在每次登录时更新。
						</p>
					)}
				</div>
				<div className="output-stack">
					<div className="card">
						<div className="card-head">
							<h2>签发 API Token</h2>
						</div>
						<form
							className="token-form"
							noValidate
							onSubmit={(e) => {
								e.preventDefault();
								void issue();
							}}
						>
							<label className="field">
								名称{" "}
								<input
									maxLength={64}
									placeholder="ci-agent"
									required
									value={name}
									onChange={(e) => setName(e.target.value)}
								/>
							</label>
							<div className="field">
								有效期{" "}
								<Select
									label="有效期"
									value={ttl}
									options={ttlDayOptions}
									onChange={setTTL}
								/>
							</div>
							<button type="submit" disabled={issuing}>
								签发
							</button>
						</form>
						{secret && (
							<Secret
								title="新令牌"
								note="只显示这一次，请立即保存。"
								value={secret}
								onCopy={(v) => void copy(v)}
							/>
						)}
					</div>
					<div className="card table-card">
						<div className="card-head">
							<h2>我的令牌</h2>
						</div>
						<TokenTable tokens={tokens} admin={false} onChanged={load} />
					</div>
					{sessions !== null && (
						<div className="card table-card">
							<div className="card-head">
								<h2>已授权的客户端</h2>
							</div>
							<table>
								<thead>
									<tr>
										<th>客户端</th>
										<th>授权时间</th>
										<th>最近使用</th>
										<th>到期</th>
										<th>操作</th>
									</tr>
								</thead>
								<tbody>
									{sessions.map((s) => (
										<tr key={s.id}>
											<td>
												<Tooltip content={s.clientId}>
													<span>{s.clientName || s.clientId}</span>
												</Tooltip>
											</td>
											<td>
												{fmtTime(s.created) || <span className="dim">—</span>}
											</td>
											<td>
												{fmtTime(s.lastUsed) || <span className="dim">—</span>}
											</td>
											<td>
												{fmtTime(s.expires) || <span className="dim">—</span>}
											</td>
											<td>
												<button
													type="button"
													className="danger-outline"
													onClick={() => void revokeSession(s)}
												>
													撤销
												</button>
											</td>
										</tr>
									))}
									{!sessions.length && (
										<EmptyRow cols={5} text="没有已授权的 MCP 客户端" />
									)}
								</tbody>
							</table>
						</div>
					)}
				</div>
			</div>
			<MyGrants />
		</section>
	);
}
