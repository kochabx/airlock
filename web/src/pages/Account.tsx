import { useCallback, useEffect, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { TokenTable, ttlDayOptions } from "../components/Tokens.tsx";
import { EmptyRow, PageHead, RoleTags, Scope, Secret, Select, Tooltip } from "../components/ui.tsx";
import { ApiError, api, get, post } from "../lib/api.ts";
import { byNewest, fmtTime } from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
import type { OAuthSession } from "../lib/oauth.ts";
import type { Account as AccountInfo, APIToken } from "../lib/types.ts";
import { MyGrants } from "./Grants.tsx";

// My account: profile, password change and personal API tokens.
export function Account() {
  const { guard, notify, copy, fail } = useFeedback();
  const [account, setAccount] = useState<AccountInfo | null>(null);
  const [tokens, setTokens] = useState<APIToken[] | null>(null);
  // null: the gateway runs no built-in OAuth server.
  const [sessions, setSessions] = useState<OAuthSession[] | null>(null);
  const [secret, setSecret] = useState("");
  const [name, setName] = useState("");
  const [ttl, setTTL] = useState("90");
  const [lark, setLark] = useState("");
  const [savingProfile, runSaveProfile] = useBusy();
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [issuing, runIssue] = useBusy();
  const [changing, runChange] = useBusy();

  const load = useCallback(
    () =>
      guard(async () => {
        const [a, t] = await Promise.all([get<AccountInfo>("/account"), get<{ tokens?: APIToken[] }>("/account/tokens")]);
        setAccount(a);
        setLark(a.larkOpenId ?? "");
        setTokens(t.tokens ?? []);
        try {
          setSessions(byNewest((await get<{ sessions?: OAuthSession[] }>("/account/oauth")).sessions ?? [], (s) => s.created));
        } catch (err) {
          if (!(err instanceof ApiError && err.status === 404)) throw err;
          setSessions(null);
        }
      }),
    [guard],
  );
  useEffect(() => {
    void load();
  }, [load]);

  const issue = () =>
    runIssue(() =>
      guard(async () => {
        setSecret("");
        const issued = await post<{ secret: string }>("/account/tokens", { name: name.trim(), ttlDays: Number(ttl) });
        setName("");
        setSecret(issued.secret);
        await load();
        notify("令牌已签发");
      }),
    );
  const revokeSession = (s: OAuthSession) =>
    guard(async () => {
      await post("/account/oauth/" + encodeURIComponent(s.id) + "/revoke");
      notify("已撤销 " + (s.clientName || s.clientId) + " 的授权");
      await load();
    });
  const saveProfile = () =>
    runSaveProfile(() =>
      guard(async () => {
        const updated = await api<AccountInfo>("PUT", "/account", { larkOpenId: lark.trim() });
        setAccount(updated);
        setLark(updated.larkOpenId ?? "");
        notify("飞书 open_id 已保存");
      }),
    );
  const change = () =>
    runChange(async () => {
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
            {account && <span className="badge badge-neutral">{account.source === "oidc" ? "SSO" : "本地"}</span>}
          </div>
          {account && (
            <dl className="kv">
              <dt>用户名</dt>
              <dd>{account.username}</dd>
              <dt>角色</dt>
              <dd>
                <RoleTags roles={account.roles} />
              </dd>
              <dt>环境</dt>
              <dd>
                <Scope values={account.environments} />
              </dd>
              <dt>命名空间</dt>
              <dd>
                <Scope values={account.namespaces} />
              </dd>
            </dl>
          )}
          {account && (
            <form
              className="form-stack spaced"
              onSubmit={(e) => {
                e.preventDefault();
                void saveProfile();
              }}
            >
              <label className="field">
                飞书 open_id{" "}
                <div className="inline-add">
                  <input maxLength={128} placeholder="ou_…（接收审批卡片）" value={lark} onChange={(e) => setLark(e.target.value)} />
                  <button type="submit" className="secondary" disabled={savingProfile}>
                    {savingProfile ? "保存中…" : "保存"}
                  </button>
                </div>
              </label>
            </form>
          )}
          {account?.source === "local" && (
            <div>
              <div className="card-head spaced">
                <h2>修改密码</h2>
              </div>
              <form
                className="form-stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  void change();
                }}
              >
                <label className="field">
                  当前密码 <input type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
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
                  <input type="password" autoComplete="new-password" minLength={10} maxLength={72} required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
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
              SSO 账号的密码在身份提供方修改；角色和环境按 <code>oidc.groups</code> 在每次登录时更新。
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
              onSubmit={(e) => {
                e.preventDefault();
                void issue();
              }}
            >
              <label className="field">
                名称 <input maxLength={64} placeholder="ci-agent" required value={name} onChange={(e) => setName(e.target.value)} />
              </label>
              <label className="field">
                有效期 <Select label="有效期" value={ttl} options={ttlDayOptions} onChange={setTTL} />
              </label>
              <button type="submit" disabled={issuing}>
                签发
              </button>
            </form>
            {secret && <Secret title="新令牌" note="只显示这一次，请立即保存。" value={secret} onCopy={(v) => void copy(v)} />}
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
                      <td>{fmtTime(s.created)}</td>
                      <td>{fmtTime(s.lastUsed)}</td>
                      <td>{fmtTime(s.expires)}</td>
                      <td>
                        <button type="button" className="danger-outline" onClick={() => void revokeSession(s)}>
                          撤销
                        </button>
                      </td>
                    </tr>
                  ))}
                  {!sessions.length && <EmptyRow cols={5} text="没有已授权的 MCP 客户端" />}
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
