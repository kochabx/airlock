import { $, badge, confirmAction, el, emptyRow, fmtTime, notify, row } from "./core.js";
import { checked, choices, syncSelects } from "./select.js";
import { api, guard } from "./api.js";
import { askTOTP } from "./otp.js";
import { sso } from "./auth.js";

export function accountButton(label, action, cls = "secondary") {
  const button = el("button", label, cls);
  button.type = "button";
  button.addEventListener("click", guard(async () => {
    button.disabled = true;
    try { await action(); }
    finally { button.disabled = false; }
  }));
  return button;
}

export function showAccountSecret(prefix, secret = "") {
  $(prefix + "-secret-value").textContent = secret;
  $(prefix + "-secret").hidden = !secret;
}

export function renderTokens(id, tokens, admin) {
  const body = $(id);
  body.replaceChildren();
  for (const token of tokens || []) {
    const row = el("tr");
    const expired = token.expires && Date.parse(token.expires) <= Date.now();
    const values = [token.name, fmtTime(token.created), fmtTime(token.expires) || "不过期", fmtTime(token.lastUsed) || "—"];
    if (admin) values.unshift(token.owner);
    row.append(...values.map(value => el("td", value)));
    const status = el("td");
    status.append(el("span", token.revoked ? "已吊销" : expired ? "已过期" : "有效",
      "badge badge-" + (token.revoked ? "danger" : expired ? "warning" : "success")));
    row.append(status);
    const cell = el("td");
    const action = el("div", "", "actions");
    cell.append(action);
    if (!token.revoked && !expired) {
      action.append(accountButton("吊销", async () => {
        if (!await confirmAction("吊销令牌", "「" + token.name + "」将立即失效。", "吊销")) return;
        const base = admin ? "/admin/tokens" : "/account/tokens";
        await api(admin ? "admin" : "requester", "POST", base + "/" + encodeURIComponent(token.id) + "/revoke");
        showAccountSecret("token");
        await (admin ? loadUsers() : loadAccount());
      }));
    }
    action.append(accountButton("删除", async () => {
      if (!await confirmAction("删除令牌", "「" + token.name + "」将从列表移除，并立即失效。", "删除")) return;
      const base = admin ? "/admin/tokens" : "/account/tokens";
      await api(admin ? "admin" : "requester", "DELETE", base + "/" + encodeURIComponent(token.id));
      showAccountSecret("token");
      showAccountSecret("service-token");
      await (admin ? loadUsers() : loadAccount());
      notify("令牌已删除");
    }, "danger-outline"));
    row.append(cell);
    body.append(row);
  }
  if (!body.childElementCount) emptyRow(body, "暂无 API Token");
}

// scopeText shows an environment or namespace limit; an empty list (or
// "*") places no limit, which reads as 不限 rather than a missing value.
function scopeText(list) {
  if (!list?.length || list.includes("*")) {
    const node = el("span", "不限", "dim");
    node.title = "未限制，可用全部";
    return node;
  }
  return el("span", list.join(", "));
}

export const loadAccount = guard(async () => {
  const account = await api("requester", "GET", "/account");
  const profile = $("acct-profile");
  profile.replaceChildren();
  for (const [label, value] of [["用户名", account.username], ["角色", (account.roles || []).join(" · ")],
    ["环境", scopeText(account.environments)], ["命名空间", scopeText(account.namespaces)]]) {
    const dd = el("dd");
    dd.append(value || "—");
    profile.append(el("dt", label), dd);
  }
  $("acct-source").textContent = account.source === "oidc" ? "SSO" : "本地";
  $("acct-password").hidden = account.source !== "local";
  $("acct-sso-hint").hidden = account.source !== "oidc";
  const result = await api("requester", "GET", "/account/tokens");
  renderTokens("my-tokens", result.tokens, false);
});

export let editedUser = null;
export let editedKind = "user";
export let accountKindFilter = "user";
export let serviceTokenOwner = "";
export const userFields = [["user-roles", "roles"], ["user-envs", "environments"], ["user-namespaces", "namespaces"]];

export async function editUser(user = null, kind = user?.kind || "user") {
  const options = await api("admin", "GET", "/admin/users/options");
  editedUser = user;
  editedKind = kind;
  const service = kind === "service";
  const oidc = user?.source === "oidc";
  $("user-editor-title").textContent = user ? "编辑" + (service ? "服务账户" : "用户") : "新建用户";
  $("user-kind-field").hidden = Boolean(user);
  for (const [id, value] of [["user-kind-user", "user"], ["user-kind-service", "service"]]) {
    $(id).classList.toggle("on", kind === value);
    $(id).setAttribute("aria-checked", String(kind === value));
  }
  $("user-lark-field").hidden = service;
  $("user-name").value = user?.username || "";
  $("user-name").readOnly = Boolean(user);
  $("user-tenant").value = user?.tenant || "";
  $("user-tenant").readOnly = oidc;
  $("user-lark").value = user?.larkOpenId || "";
  $("user-disabled").checked = Boolean(user?.disabled);
  $("user-disabled").disabled = !user;
  $("user-oidc-hint").hidden = !oidc;
  for (const [id, field] of userFields) {
    const box = $(id);
    // "*" means no limit, the same as selecting nothing, so it is not a choice.
    const selected = (user?.[field] || []).filter(v => v !== "*");
    box.replaceChildren();
    const available = [...new Set([...(options[field] || []), ...selected])];
    choices(box, service && field === "roles" ? available.filter(role => !(options.staffRoles || []).includes(role)) : available, id);
    for (const input of box.querySelectorAll("input")) {
      input.checked = selected.includes(input.value);
      input.disabled = oidc;
    }
  }
  // A service account needs a tool role; without any in the config, say
  // how to declare one instead of letting the save fail.
  const noRoles = service && !$("user-roles").querySelector("input");
  $("service-no-roles").hidden = !noRoles;
  $("user-save").disabled = noRoles;
  $("user-editor").hidden = false;
  $("user-name").focus();
}

export const loadUsers = guard(async () => {
  const result = await api("admin", "GET", "/admin/users");
  const body = $("user-list");
  body.replaceChildren();
  const all = result.users || [];
  $("user-count").textContent = String(all.filter(u => u.kind !== "service").length);
  $("service-count").textContent = String(all.filter(u => u.kind === "service").length);
  for (const user of all) {
    if (user.kind !== accountKindFilter) continue;
    const service = user.kind === "service";
    const row = el("tr");
    const self = user.username === sso?.subject;
    const name = el("td", user.username);
    if (self) name.append(el("span", "当前账户", "tag self-tag"));
    const badge = (text, kind) => { const td = el("td"); td.append(el("span", text, "badge badge-" + kind)); return td; };
    const envs = el("td");
    envs.append(scopeText(user.environments));
    row.append(name, ...[user.source, (user.roles || []).join(" · ")].map(value => el("td", value || "—")), envs,
      service ? (() => { const td = el("td"); const na = el("span", "不适用", "dim"); na.title = "服务账户只用 API Token 调用 MCP，不登录控制台，无需 TOTP"; td.append(na); return td; })() : badge(user.totpEnrolled ? "已绑定" : "未绑定", user.totpEnrolled ? "success" : "warning"),
      badge(user.disabled ? "已禁用" : "启用", user.disabled ? "danger" : "success"));
    const cell = el("td");
    const action = el("div", "", "actions");
    cell.append(action);
    const path = "/admin/users/" + encodeURIComponent(user.username);
    action.append(accountButton("编辑", () => editUser(user)));
    if (service && !user.disabled) action.append(accountButton("签发令牌", () => {
      serviceTokenOwner = user.username;
      $("service-token-title").textContent = "为 " + user.username + " 签发令牌";
      $("service-token-form").reset();
      syncSelects();
      showAccountSecret("service-token");
      $("service-token-editor").hidden = false;
      $("service-token-name").focus();
    }));
    // Resets need the administrator's own TOTP, and never apply to the
    // signed-in account: change your own password under 账户, and recover
    // a lost TOTP with the airlock CLI.
    if (!self && !service && user.source === "local") action.append(accountButton("重置密码", async () => {
      const result = await askTOTP("重置「" + user.username + "」的密码",
        "输入你自己的 TOTP 验证码确认。将生成临时密码，对方现有登录会话立即失效。",
        (totp) => api("admin", "POST", path + "/reset-password", { totp }), "重置密码");
      if (result?.password) showAccountSecret("user", result.password);
    }));
    if (!self && user.totpEnrolled) action.append(accountButton("重置 TOTP", async () => {
      const done = await askTOTP("重置「" + user.username + "」的 TOTP",
        "输入你自己的 TOTP 验证码确认。对方现有登录会话立即失效，下次登录时需要重新绑定 TOTP。",
        (totp) => api("admin", "POST", path + "/reset-totp", { totp }), "重置 TOTP");
      if (!done) return;
      await loadUsers();
      notify("TOTP 已重置");
    }));
    if (!self) action.append(accountButton("删除", async () => {
      if (!await confirmAction("删除账户", "「" + user.username + "」的会话和 API Token 将失效，历史审计仍可查询。", "删除")) return;
      await api("admin", "DELETE", path);
      showAccountSecret("user");
      showAccountSecret("service-token");
      $("service-token-editor").hidden = true;
      $("user-editor").hidden = true;
      await loadUsers();
      notify("账户已删除");
    }, "danger-outline"));
    row.append(cell);
    body.append(row);
  }
  if (!body.childElementCount) emptyRow(body, accountKindFilter === "service" ? "暂无服务账户" : "暂无用户账户");
  const tokens = await api("admin", "GET", "/admin/tokens");
  renderTokens("all-tokens", tokens.tokens, true);
});

export function showAccounts(kind) {
  accountKindFilter = kind;
  $("show-user-accounts").setAttribute("aria-pressed", String(kind === "user"));
  $("show-service-accounts").setAttribute("aria-pressed", String(kind === "service"));
  $("show-user-accounts").classList.toggle("on", kind === "user");
  $("show-service-accounts").classList.toggle("on", kind === "service");
  return loadUsers();
}

export function bindAccounts() {
  function submit(id, action) {
    $(id).addEventListener("submit", event => {
      event.preventDefault();
      const button = event.submitter;
      if (button?.disabled) return;
      if (button) button.disabled = true;
      guard(action)().finally(() => { if (button) button.disabled = false; });
    });
  }
  submit("token-form", async () => {
    showAccountSecret("token");
    const issued = await api("requester", "POST", "/account/tokens", {
      name: $("token-name").value.trim(), ttlDays: Number($("token-ttl").value)
    });
    $("token-name").value = "";
    showAccountSecret("token", issued.secret);
    await loadAccount();
    notify("令牌已签发");
  });
  submit("password-form", async () => {
    const password = $("pw-new").value;
    if (password !== $("pw-confirm").value) throw new Error("两次密码不一致");
    await api("requester", "POST", "/ui/auth/password/change", { current: $("pw-current").value, password });
    $("password-form").reset();
    notify("密码已修改");
  });
  $("new-user").addEventListener("click", guard(() => editUser()));
  // Switching the kind of a new account keeps what was already typed.
  for (const [id, kind] of [["user-kind-user", "user"], ["user-kind-service", "service"]]) {
    $(id).addEventListener("click", guard(async () => {
      if (editedUser || editedKind === kind) return;
      const name = $("user-name").value, tenant = $("user-tenant").value;
      await editUser(null, kind);
      $("user-name").value = name;
      $("user-tenant").value = tenant;
    }));
  }
  $("show-user-accounts").addEventListener("click", () => showAccounts("user"));
  $("show-service-accounts").addEventListener("click", () => showAccounts("service"));
  $("service-token-cancel").addEventListener("click", () => {
    showAccountSecret("service-token");
    $("service-token-editor").hidden = true;
  });
  submit("service-token-form", async () => {
    showAccountSecret("service-token");
    const path = "/admin/users/" + encodeURIComponent(serviceTokenOwner) + "/tokens";
    const issued = await api("admin", "POST", path, {
      name: $("service-token-name").value.trim(), ttlDays: Number($("service-token-ttl").value)
    });
    showAccountSecret("service-token", issued.secret);
    await loadUsers();
    notify("令牌已签发");
  });
  $("load-users").addEventListener("click", loadUsers);
  $("user-cancel").addEventListener("click", () => { $("user-editor").hidden = true; });
  submit("user-form", async () => {
    const user = editedUser;
    const body = {
      kind: editedKind, username: $("user-name").value.trim(), tenant: $("user-tenant").value.trim(),
      larkOpenId: $("user-lark").value.trim(),
      disabled: $("user-disabled").checked
    };
    for (const [id, key] of userFields) body[key] = checked($(id));
    if (editedKind === "service" && (!body.roles.length || !body.environments.length)) {
      throw new Error("服务账户至少选择一个工具角色和一个环境");
    }
    const path = "/admin/users" + (user ? "/" + encodeURIComponent(user.username) : "");
    showAccountSecret("user");
    const result = await api("admin", user ? "PUT" : "POST", path, body);
    $("user-editor").hidden = true;
    if (result.password) showAccountSecret("user", result.password);
    await showAccounts(editedKind);
    notify(user ? "账户已保存" : "账户已创建");
  });
  for (const [button, prefix] of [["token-copy", "token"], ["user-secret-copy", "user"], ["service-token-copy", "service-token"]]) {
    $(button).addEventListener("click", guard(async () => {
      await navigator.clipboard.writeText($(prefix + "-secret-value").textContent);
      notify("已复制");
    }));
  }
}
