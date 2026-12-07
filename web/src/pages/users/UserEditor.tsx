import type { Editing, Kind } from "./types.ts";
import { useState } from "react";
import { useFeedback } from "../../components/feedback.tsx";
import { Choices, Tooltip } from "../../components/ui.tsx";
import { api, post } from "../../lib/api.ts";
import { coreStaffRoles, staffRoleMeta } from "../../lib/format.ts";
import { useBusy, } from "../../lib/hooks.ts";

export function UserEditor({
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
            <fieldset className="segmented account-switch" aria-label="账户类型">
              {(["user", "service"] as const).map((k) => (
                <button key={k} type="button" aria-pressed={kind === k} className={kind === k ? "on" : ""} onClick={() => onKind(k)}>
                  {k === "user" ? "用户账户" : "服务账户"}
                </button>
              ))}
            </fieldset>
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
            <fieldset className="choices" aria-label="系统角色">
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
            </fieldset>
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
