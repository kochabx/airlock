import { useCallback, useEffect, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { TokenTable, ttlDayOptions } from "../components/Tokens.tsx";
import { Choices, EmptyRow, PageHead, RefreshButton, RoleTags, Scope, Secret, Select, SkeletonRows, Tooltip } from "../components/ui.tsx";
import { api, get, peek, post } from "../lib/api.ts";
import { coreStaffRoles, staffRoleMeta } from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
import { useMe } from "../lib/session.tsx";
import type { APIToken, User, UserOptions } from "../lib/types.ts";

// Account administration: user accounts sign in and review, service
// accounts call tools with API tokens.

type Kind = "user" | "service";

interface Editing {
  user: User | null;
  kind: Kind;
  options: UserOptions;
}

export function Users() {
  const me = useMe();
  const { guard, notify, confirm, askTOTP, copy } = useFeedback();
  const [users, setUsers] = useState<User[] | null>(() => peek<{ users?: User[] }>("/admin/users")?.users ?? null);
  const [tokens, setTokens] = useState<APIToken[] | null>(() => peek<{ tokens?: APIToken[] }>("/admin/tokens")?.tokens ?? null);
  const [kind, setKind] = useState<Kind>("user");
  const [editing, setEditing] = useState<Editing | null>(null);
  const [tempPassword, setTempPassword] = useState("");
  const [tokenOwner, setTokenOwner] = useState("");
  const [busy, run] = useBusy();

  const load = useCallback(
    () =>
      run(() =>
        guard(async () => {
          const [u, t] = await Promise.all([get<{ users?: User[] }>("/admin/users"), get<{ tokens?: APIToken[] }>("/admin/tokens")]);
          setUsers(u.users ?? []);
          setTokens(t.tokens ?? []);
        }),
      ),
    [run, guard],
  );
  useEffect(() => {
    void load();
  }, [load]);

  const edit = (user: User | null, k: Kind = user?.kind ?? "user") =>
    guard(async () => {
      const options = await get<UserOptions>("/admin/users/options");
      setEditing({ user, kind: k, options });
      setTokenOwner("");
    });

  const all = users ?? [];
  const shown = all.filter((u) => u.kind === kind);
  const path = (u: User) => "/admin/users/" + encodeURIComponent(u.username);

  const resetPassword = (u: User) =>
    guard(async () => {
      const result = await askTOTP(
        "重置「" + u.username + "」的密码",
        "输入你自己的 TOTP 验证码确认。将生成临时密码，对方现有登录会话立即失效。",
        (totp) => post<{ password?: string }>(path(u) + "/reset-password", { totp }),
        "重置密码",
      );
      if (result && result !== true && result.password) setTempPassword(result.password);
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
      if (!(await confirm("删除账户", "「" + u.username + "」的会话和 API Token 将失效，历史审计仍可查询。", "删除"))) return;
      await api("DELETE", path(u));
      setEditing(null);
      setTokenOwner("");
      setTempPassword("");
      await load();
      notify("账户已删除");
    });

  return (
    <section className="tab">
      <PageHead title="账户管理" description="用户账户用于登录和审批，服务账户供 Agent 调用工具。">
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
          <Secret title="临时密码" note="只显示这一次；对方用它登录后必须修改密码并绑定 TOTP。" value={tempPassword} onCopy={(v) => void copy(v)} />
        </div>
      )}
      {tokenOwner && <ServiceTokenEditor key={tokenOwner} owner={tokenOwner} onClose={() => setTokenOwner("")} onIssued={load} />}
      <div className="card table-card">
        <div className="card-head account-head">
          <div className="segmented account-switch" role="group" aria-label="账户类型">
            {(["user", "service"] as const).map((k) => (
              <button key={k} type="button" aria-pressed={kind === k} className={kind === k ? "on" : ""} onClick={() => setKind(k)}>
                {k === "user" ? "用户账户" : "服务账户"}
                <em>{all.filter((u) => u.kind === k).length}</em>
              </button>
            ))}
          </div>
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
              <th>环境</th>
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
                  <td>{u.source || "—"}</td>
                  <td>
                    <RoleTags roles={u.roles} />
                  </td>
                  <td>
                    <Scope values={u.environments} />
                  </td>
                  <td>
                    {service ? (
                      <Tooltip content="服务账户只用 API Token 调用 MCP，不登录控制台，无需 TOTP">
                        <span className="dim">不适用</span>
                      </Tooltip>
                    ) : (
                      <span className={"badge badge-" + (u.totpEnrolled ? "success" : "warning")}>{u.totpEnrolled ? "已绑定" : "未绑定"}</span>
                    )}
                  </td>
                  <td>
                    <span className={"badge badge-" + (u.disabled ? "danger" : "success")}>{u.disabled ? "已禁用" : "启用"}</span>
                  </td>
                  <td>
                    <div className="actions">
                      <button type="button" className="secondary" onClick={() => void edit(u)}>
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
                        <button type="button" className="secondary" onClick={() => void resetPassword(u)}>
                          重置密码
                        </button>
                      )}
                      {!self && u.totpEnrolled && (
                        <button type="button" className="secondary" onClick={() => void resetTOTP(u)}>
                          重置 TOTP
                        </button>
                      )}
                      {!self && (
                        <button type="button" className="danger-outline" onClick={() => void remove(u)}>
                          删除
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {users === null && <SkeletonRows cols={7} rows={3} />}
            {users !== null && !shown.length && <EmptyRow cols={7} text={kind === "service" ? "暂无服务账户" : "暂无用户账户"} />}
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

function UserEditor({
  editing,
  self,
  onKind,
  onCancel,
  onSaved,
}: {
  editing: Editing;
  self: boolean;
  onKind: (k: Kind) => void;
  onCancel: () => void;
  onSaved: (password: string | undefined, kind: Kind) => Promise<void>;
}) {
  const { user, kind, options } = editing;
  const { guard, notify } = useFeedback();
  const [busy, run] = useBusy();
  const service = kind === "service";
  const oidc = user?.source === "oidc";
  // "*" means no limit, the same as selecting nothing, so it is not a choice.
  const initial = (field: "roles" | "environments" | "namespaces") => (user?.[field] ?? []).filter((v) => v !== "*");
  const [username, setUsername] = useState(user?.username ?? "");
  const [tenant, setTenant] = useState(user?.tenant ?? "");
  const [lark, setLark] = useState(user?.larkOpenId ?? "");
  const [disabled, setDisabled] = useState(Boolean(user?.disabled));
  const [roles, setRoles] = useState(initial("roles"));
  const [environments, setEnvironments] = useState(initial("environments"));
  const [namespaces, setNamespaces] = useState(initial("namespaces"));
  const [nsDraft, setNsDraft] = useState("");
  const available = (field: "roles" | "environments" | "namespaces", picked: string[]) => [...new Set([...(options[field] ?? []), ...picked])];
  // Split built-in staff roles from policy-defined tool roles; service accounts hold tool roles only.
  const staffSet = new Set(options.staffRoles ?? [...coreStaffRoles, "break-glass"]);
  const toolChoices = available("roles", roles).filter((r) => !staffSet.has(r));
  const selectedStaff = roles.filter((r) => staffSet.has(r));
  const selectedTool = roles.filter((r) => !staffSet.has(r));
  const noRoles = service && toolChoices.length === 0;
  const hasApprover = roles.includes("approver");
  const permsLocked = oidc || self;
  const showScope = service || selectedTool.length > 0 || environments.length > 0 || namespaces.length > 0;
  const nsOptions = available("namespaces", namespaces);

  const addNamespace = () => {
    const val = nsDraft.trim();
    if (!val || permsLocked) return;
    if (!namespaces.includes(val)) setNamespaces([...namespaces, val]);
    setNsDraft("");
  };

  const toggleStaff = (role: string, checked: boolean) => {
    if (permsLocked) return;
    setRoles((prev) => {
      const next = checked ? [...new Set([...prev, role])] : prev.filter((r) => r !== role);
      return role === "approver" && !checked ? next.filter((r) => r !== "break-glass") : next;
    });
  };

  const save = () =>
    run(() =>
      guard(async () => {
        if (service && (!roles.length || !environments.length)) throw new Error("服务账户至少选择一个工具角色和一个环境");
        const body = { kind, username: username.trim(), tenant: tenant.trim(), larkOpenId: lark.trim(), disabled, roles, environments, namespaces };
        const result = await (user
          ? api<{ password?: string }>("PUT", "/admin/users/" + encodeURIComponent(user.username), body)
          : post<{ password?: string }>("/admin/users", body));
        notify(user ? "账户已保存" : "账户已创建");
        await onSaved(result?.password, kind);
      }),
    );

  return (
    <div className="card">
      <div className="card-head">
        <h2>{user ? "编辑" + (service ? "服务账户" : "用户") : service ? "新建服务账户" : "新建用户"}</h2>
        <button type="button" className="ghost" onClick={onCancel}>
          取消
        </button>
      </div>
      <form
        id="user-form"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        {!user && (
          <div className="field field-compact">
            账户类型
            <div className="segmented account-switch" role="radiogroup" aria-label="账户类型">
              {(["user", "service"] as const).map((k) => (
                <button key={k} type="button" role="radio" aria-checked={kind === k} className={kind === k ? "on" : ""} onClick={() => onKind(k)}>
                  {k === "user" ? "用户账户" : "服务账户"}
                </button>
              ))}
            </div>
          </div>
        )}
        <div className="form-grid">
          <label className="field">
            用户名 <input maxLength={128} autoComplete="off" required disabled={Boolean(user)} value={username} onChange={(e) => setUsername(e.target.value)} />
          </label>
          <label className="field">
            租户 <input maxLength={128} placeholder="可选" readOnly={oidc} value={tenant} onChange={(e) => setTenant(e.target.value)} />
          </label>
          {!service && (
            <label className="field">
              Lark open_id <input maxLength={128} placeholder="ou_…（接收审批卡片）" value={lark} onChange={(e) => setLark(e.target.value)} />
            </label>
          )}
        </div>
        {!service && (
          <div className="field choice-field">
            系统角色
            <div className="choices" role="group" aria-label="系统角色">
              {coreStaffRoles.map((r) => {
                const meta = staffRoleMeta[r];
                return (
                  <Tooltip
                    key={r}
                    content={
                      <>
                        <div className="tip-title">{meta.label}</div>
                        <div className="tip-desc">{meta.desc}</div>
                      </>
                    }
                  >
                    <label className="choice">
                      <input
                        type="checkbox"
                        checked={roles.includes(r)}
                        disabled={permsLocked}
                        onChange={(e) => toggleStaff(r, e.target.checked)}
                      />
                      <span className="mono">{r}</span>
                    </label>
                  </Tooltip>
                );
              })}
              <Tooltip
                content={
                  <>
                    <div className="tip-title">{staffRoleMeta["break-glass"].label}</div>
                    <div className="tip-desc">
                      {staffRoleMeta["break-glass"].desc}
                      {!hasApprover ? "（需先选中 approver）" : ""}
                    </div>
                  </>
                }
              >
                <label className="choice">
                  <input
                    type="checkbox"
                    checked={roles.includes("break-glass")}
                    disabled={permsLocked || !hasApprover}
                    onChange={(e) => toggleStaff("break-glass", e.target.checked)}
                  />
                  <span className="mono">break-glass</span>
                </label>
              </Tooltip>
            </div>
          </div>
        )}
        <div className="field choice-field">
          工具角色{" "}
          {toolChoices.length ? (
            <Choices
              label="工具角色"
              options={toolChoices}
              selected={selectedTool}
              onChange={(next) => setRoles([...selectedStaff, ...next])}
              disabled={permsLocked}
            />
          ) : (
            <span className="dim">暂无已配置的工具角色</span>
          )}
        </div>
        {showScope ? (
          <>
            <div className="field choice-field">
              环境 <Choices label="环境" options={available("environments", environments)} selected={environments} onChange={setEnvironments} disabled={permsLocked} />
            </div>
            <div className="field choice-field">
              命名空间（不选即不限）{" "}
              {nsOptions.length > 0 && (
                <Choices label="命名空间" options={nsOptions} selected={namespaces} onChange={setNamespaces} disabled={permsLocked} />
              )}
              {!permsLocked && (
                <div className="inline-add">
                  <input
                    maxLength={63}
                    placeholder="输入命名空间名称后回车或点添加，如 orders"
                    value={nsDraft}
                    onChange={(e) => setNsDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addNamespace();
                      }
                    }}
                  />
                  <button type="button" className="secondary" disabled={!nsDraft.trim()} onClick={addNamespace}>
                    添加
                  </button>
                </div>
              )}
            </div>
          </>
        ) : (
          <p className="dim choice-field">勾选工具角色后，可按需配置该用户的工具调用环境与命名空间。</p>
        )}
        <div className="form-grid choice-field">
          <label className="choice toggle">
            <input type="checkbox" checked={disabled} disabled={!user || self} onChange={(e) => setDisabled(e.target.checked)} />
            <span>禁用</span>
          </label>
        </div>
        {noRoles && (
          <div className="callout warn">
            <b>还没有可分配的工具角色</b>
            <p>
              服务账户只能持有工具角色，而当前配置的导出规则都没有声明 <code>roles</code>。在 <code>exports.yaml</code> 的规则里加上角色后重载网关，这里就会出现可选项：
            </p>
            <pre>{"rules:\n  - upstream: k8s\n    match: [pods_list, pods_get]\n    access: read\n    roles: [sre]   # 只有持有 sre 的主体能看到这些工具"}</pre>
          </div>
        )}
        {oidc && <p className="callout">SSO 用户：角色、租户、环境和命名空间来自 oidc.groups，只能修改 Lark open_id 和禁用状态。</p>}
        <div className="card-foot">
          <button type="submit" disabled={noRoles || busy}>
            保存
          </button>
        </div>
      </form>
    </div>
  );
}

function ServiceTokenEditor({ owner, onClose, onIssued }: { owner: string; onClose: () => void; onIssued: () => Promise<unknown> }) {
  const { guard, notify, copy } = useFeedback();
  const [name, setName] = useState("");
  const [ttl, setTTL] = useState("90");
  const [secret, setSecret] = useState("");
  const [busy, run] = useBusy();
  const issue = () =>
    run(() =>
      guard(async () => {
        setSecret("");
        const issued = await post<{ secret: string }>("/admin/users/" + encodeURIComponent(owner) + "/tokens", { name: name.trim(), ttlDays: Number(ttl) });
        setSecret(issued.secret);
        await onIssued();
        notify("令牌已签发");
      }),
    );
  return (
    <div className="card">
      <div className="card-head">
        <h2>{"为 " + owner + " 签发令牌"}</h2>
        <button type="button" className="ghost" onClick={onClose}>
          关闭
        </button>
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void issue();
        }}
      >
        <div className="form-grid">
          <label className="field">
            令牌名称 <input maxLength={64} required autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            有效期 <Select label="有效期" value={ttl} options={ttlDayOptions} onChange={setTTL} />
          </label>
        </div>
        <div className="card-foot">
          <button type="submit" disabled={busy}>
            签发
          </button>
        </div>
      </form>
      {secret && <Secret note="令牌只显示这一次，请复制后保存到调用方。" value={secret} onCopy={(v) => void copy(v)} />}
    </div>
  );
}
