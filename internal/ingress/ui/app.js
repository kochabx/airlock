// airlock management console. Every request goes to this gateway's own
// authenticated API; tokens live in sessionStorage only. All dynamic text is
// inserted with textContent; no HTML string is ever parsed.
"use strict";

const $ = (id) => document.getElementById(id);
const store = window.sessionStorage;

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function row(cells) {
  const tr = document.createElement("tr");
  for (const c of cells) {
    const td = c instanceof Node ? (() => { const t = document.createElement("td"); t.append(c); return t; })() : el("td", c);
    tr.append(td);
  }
  return tr;
}

function notify(message, isError) {
  const n = $("notice");
  n.textContent = message;
  n.className = isError ? "error" : "";
  n.hidden = !message;
}

function list(value) {
  return value.split(",").map((s) => s.trim()).filter(Boolean);
}

function fmtTime(value) {
  if (!value) return "";
  const d = new Date(value);
  return isNaN(d) ? String(value) : d.toLocaleString();
}

// sso is null (unknown), false (not configured or signed out) or the
// signed-in {subject, roles}.
let sso = null;

async function api(role, method, path, body) {
  const token = store.getItem(role + "-token");
  if (!token && !sso) throw new Error("请先 SSO 登录，或在“令牌”中填写 " + (role === "admin" ? "Admin" : "Reviewer") + " Token");
  // A typed token wins; otherwise the HttpOnly session cookie goes along
  // (same origin only).
  const headers = token ? { Authorization: "Bearer " + token } : {};
  const init = { method, headers, credentials: "same-origin", cache: "no-store" };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  if (res.status === 204) return null;
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = null; }
  if (res.status === 401 && !token && sso) {
    await refreshSSO();
  }
  if (!res.ok) {
    const detail = data && (data.message || data.error) ? data.message || data.error : res.statusText;
    throw new Error(res.status + " " + detail);
  }
  return data;
}

function guard(fn) {
  return async (...args) => {
    try {
      notify("");
      await fn(...args);
    } catch (err) {
      notify(err.message, true);
    }
  };
}

// SSO session (backend-for-frontend; the page never sees a token).
async function refreshSSO() {
  let res;
  try {
    res = await fetch("/ui/auth/me", { credentials: "same-origin", cache: "no-store" });
  } catch (_) {
    return;
  }
  const box = $("sso");
  if (res.status === 404) {
    sso = false;
    box.hidden = true;
    return;
  }
  box.hidden = false;
  if (res.ok) {
    const me = await res.json();
    sso = me;
    $("sso-user").textContent = me.subject + ((me.roles || []).length ? " · " + me.roles.join(", ") : "");
    $("sso-login").hidden = true;
    $("sso-logout").hidden = false;
  } else {
    sso = false;
    $("sso-user").textContent = "";
    $("sso-login").hidden = false;
    $("sso-logout").hidden = true;
  }
}

const logout = guard(async () => {
  const res = await fetch("/ui/auth/logout", { method: "POST", credentials: "same-origin", cache: "no-store" });
  if (!res.ok && res.status !== 204) throw new Error("退出失败：" + res.status);
  await refreshSSO();
  notify("已退出");
});

// Tabs and tokens.
function showTab(name) {
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === name);
  for (const s of document.querySelectorAll("section.tab")) s.hidden = s.id !== name;
}

function initTokens() {
  $("reviewer-token").value = store.getItem("reviewer-token") || "";
  $("admin-token").value = store.getItem("admin-token") || "";
  $("save-tokens").addEventListener("click", () => {
    for (const role of ["reviewer", "admin"]) {
      const v = $(role + "-token").value.trim();
      if (v) store.setItem(role + "-token", v); else store.removeItem(role + "-token");
    }
    notify("令牌已保存到本标签页");
  });
  $("clear-tokens").addEventListener("click", () => {
    store.clear();
    $("reviewer-token").value = "";
    $("admin-token").value = "";
    notify("令牌已清除");
  });
}

// Approvals.
let selectedPlan = "";

const loadPlans = guard(async () => {
  const state = $("plan-state").value;
  const data = await api("reviewer", "GET", "/approvals?state=" + encodeURIComponent(state) + "&limit=100");
  const body = $("plans");
  body.replaceChildren();
  for (const p of data.plans || []) {
    const tr = row([el("span", p.ID, "mono"), p.Tool, p.Owner, p.State, fmtTime(p.Created)]);
    tr.className = "clickable";
    tr.addEventListener("click", () => viewPlan(p.ID));
    body.append(tr);
  }
  if (!body.children.length) body.append(row(["没有该状态的计划", "", "", "", ""]));
});

const viewPlan = guard(async (id) => {
  const plan = await api("reviewer", "GET", "/approvals/" + encodeURIComponent(id));
  selectedPlan = id;
  $("plan-json").textContent = JSON.stringify(plan, null, 2);
  $("plan-detail").hidden = false;
});

const reviewPlan = (action) => guard(async () => {
  if (!selectedPlan) throw new Error("请先选择一个计划");
  const body = {};
  const totp = $("plan-totp").value.trim();
  const reason = $("plan-reason").value.trim();
  if (totp) {
    if (!/^[0-9]{6}$/.test(totp)) throw new Error("TOTP 必须是 6 位数字");
    body.totp = totp;
  }
  if (reason) body.reason = reason;
  const path = "/approvals/" + encodeURIComponent(selectedPlan) + (action === "reject" ? "/reject" : "");
  await api("reviewer", "POST", path, body);
  $("plan-totp").value = "";
  notify(action === "reject" ? "已拒绝" : "已同意");
  await loadPlans();
  await viewPlan(selectedPlan);
});

// JIT grants.
const loadGrants = guard(async () => {
  const data = await api("reviewer", "GET", "/grants");
  const body = $("grant-list");
  body.replaceChildren();
  for (const g of data.grants || []) {
    const actions = document.createElement("span");
    if (g.state === "pending") actions.append(grantButton(g.id, "approve", "批准"));
    if (g.state === "pending" || g.state === "active") actions.append(grantButton(g.id, "revoke", "吊销"));
    const scope = [...(g.namespaces || []), ...(g.upstreams || [])].join(", ");
    body.append(row([el("span", g.id, "mono"), g.subject, g.environment, scope, g.state, actions]));
  }
  if (!body.children.length) body.append(row(["暂无窗口", "", "", "", "", ""]));
});

function grantButton(id, action, label) {
  const b = el("button", label, action === "revoke" ? "danger" : "");
  b.addEventListener("click", guard(async () => {
    const totp = $("grant-totp").value.trim();
    const body = {};
    if (totp) {
      if (!/^[0-9]{6}$/.test(totp)) throw new Error("TOTP 必须是 6 位数字");
      body.totp = totp;
    }
    await api("reviewer", "POST", "/grants/" + encodeURIComponent(id) + "/" + action, body);
    $("grant-totp").value = "";
    notify(action === "approve" ? "窗口已批准" : "窗口已吊销");
    await loadGrants();
  }));
  return b;
}

const requestGrant = guard(async () => {
  const body = {
    subject: $("grant-subject").value.trim(),
    environment: $("grant-env").value.trim(),
    namespaces: list($("grant-namespaces").value),
    upstreams: list($("grant-upstreams").value),
    ttlSeconds: Number($("grant-ttl").value),
    reason: $("grant-reason").value.trim(),
  };
  await api("reviewer", "POST", "/grants", body);
  notify("申请已提交，需另一名审批人批准");
  await loadGrants();
});

// Runtime status.
const loadStatus = guard(async () => {
  const s = await api("admin", "GET", "/admin/status");
  $("status-meta").textContent = "配置 " + (s.configVersion || "") + " · 策略 " + (s.policyVersion || "") +
    (s.lockSha256 ? " · 锁文件 " + s.lockSha256.slice(0, 12) : "");
  const body = $("upstreams");
  body.replaceChildren();
  const logs = $("stderr");
  logs.replaceChildren();
  for (const u of s.upstreams || []) {
    const health = el("span", u.healthy ? "正常" : "异常 (" + (u.error || "") + ")", u.healthy ? "ok" : "bad");
    const circuit = el("span", u.circuit, u.circuit === "closed" ? "ok" : "warn");
    const drift = el("span", u.driftPaused ? "已暂停" : "-", u.driftPaused ? "bad" : "");
    const action = document.createElement("span");
    if (u.driftPaused) {
      const b = el("button", "解除暂停", "secondary");
      b.addEventListener("click", guard(async () => {
        if (!window.confirm("确认已审查 " + u.name + " 的描述变更，并解除暂停？")) return;
        await api("admin", "POST", "/admin/upstreams/" + encodeURIComponent(u.name) + "/resume");
        notify(u.name + " 已恢复");
        await loadStatus();
      }));
      action.append(b);
    }
    body.append(row([u.name, u.transport, health, circuit, drift, u.pins, action]));
    if (u.stderr && ((u.stderr.lines || []).length || u.stderr.dropped)) {
      const block = el("div", null, "stderr-block");
      block.append(el("h3", u.name + " stderr（已脱敏；丢弃 " + (u.stderr.dropped || 0) + " 行，截断 " + (u.stderr.truncated || 0) + " 行）"));
      const pre = el("pre", (u.stderr.lines || []).map((l) => fmtTime(l.time) + "  " + l.line).join("\n"));
      block.append(pre);
      logs.append(block);
    }
  }
});

// Audit search.
const searchAudit = guard(async () => {
  const params = new URLSearchParams();
  for (const [key, id] of [["traceId", "audit-trace"], ["tool", "audit-tool"], ["subject", "audit-subject"], ["outcome", "audit-outcome"], ["limit", "audit-limit"]]) {
    const v = $(id).value.trim();
    if (v) params.set(key, v);
  }
  const data = await api("admin", "GET", "/admin/audit?" + params.toString());
  const body = $("audit-events");
  body.replaceChildren();
  for (const e of data.events || []) {
    const tr = row([fmtTime(e.time), el("span", e.trace_id, "mono"), e.principal, e.tool, e.decision, e.result, e.reason || ""]);
    tr.className = "clickable";
    tr.addEventListener("click", () => {
      $("audit-json").textContent = JSON.stringify(e, null, 2);
      $("audit-json").hidden = false;
    });
    body.append(tr);
  }
  if (!body.children.length) body.append(row(["没有匹配的事件", "", "", "", "", "", ""]));
});

// Read-only configuration.
const loadConfig = guard(async () => {
  const s = await api("admin", "GET", "/admin/snapshot");
  const ups = $("cfg-upstreams");
  ups.replaceChildren();
  for (const u of s.upstreams || []) ups.append(row([u.name, u.transport, el("span", u.endpoint || u.command || "", "mono")]));
  const tools = $("cfg-tools");
  tools.replaceChildren();
  for (const t of s.exports || []) {
    const locks = t.paramLocks ? Object.entries(t.paramLocks).map(([k, v]) => k + "=" + JSON.stringify(v)).join(", ") + " (" + t.paramLockMode + ")" : "";
    tools.append(row([t.name, t.upstream, t.risk, (t.roles || []).join(", "), locks]));
  }
  const plugins = $("cfg-plugins");
  plugins.replaceChildren();
  for (const p of s.plugins || []) plugins.append(row([p.name, p.kind, p.enabled ? "是" : "否"]));
  if (!plugins.children.length) plugins.append(row(["未安装插件", "", ""]));
});

// YAML generator: local only.
function yamlScalar(value) {
  const s = String(value);
  if (s === "" || /^[\s]|[\s]$|[:#{}\[\],&*!|>'"%@`]|^(true|false|null|yes|no|on|off|~)$/i.test(s) || !isNaN(Number(s))) {
    return JSON.stringify(s);
  }
  return s;
}

function yamlList(values) {
  return "[" + values.map(yamlScalar).join(", ") + "]";
}

function lockValue(raw) {
  if (/^-?\d+(\.\d+)?$/.test(raw)) return raw;
  if (raw === "true" || raw === "false") return raw;
  return yamlScalar(raw);
}

function generate() {
  const name = $("gen-up-name").value.trim() || "upstream";
  const transport = $("gen-up-transport").value;
  const target = $("gen-up-target").value.trim();
  const lines = ["upstreams:", "  " + yamlScalar(name) + ":", "    transport: " + transport];
  if (transport === "http") {
    lines.push("    endpoint: " + yamlScalar(target));
    const timeout = $("gen-up-timeout").value.trim();
    if (timeout) lines.push("    timeoutSeconds: " + Number(timeout));
  } else {
    lines.push("    command: " + yamlScalar(target));
  }
  const secret = $("gen-up-secret").value.trim();
  if (secret) lines.push("    secretRef: " + yamlScalar(secret));
  $("gen-upstreams").textContent = lines.join("\n") + "\n";

  const rule = ["rules:", "  - name: " + yamlScalar($("gen-rule-name").value.trim() || name + "-rule")];
  const prefix = $("gen-rule-prefix").value.trim();
  if (prefix) rule.push("    prefix: " + yamlScalar(prefix));
  rule.push("    upstream: " + yamlScalar(name));
  rule.push("    match: " + yamlList(list($("gen-rule-match").value)));
  rule.push("    risk: " + $("gen-rule-risk").value);
  rule.push("    scope: " + $("gen-rule-scope").value);
  const locks = list($("gen-rule-locks").value).map((pair) => pair.split("=")).filter((kv) => kv.length === 2 && kv[0].trim());
  if (locks.length) {
    rule.push("    paramLockMode: " + $("gen-rule-lockmode").value);
    rule.push("    paramLocks:");
    for (const [k, v] of locks) rule.push("      " + yamlScalar(k.trim()) + ": " + lockValue(v.trim()));
  }
  const roles = list($("gen-rule-roles").value);
  if (roles.length) rule.push("    roles: " + yamlList(roles));
  if ($("gen-rule-risk").value === "write") rule.push("    approval: true");
  $("gen-exports").textContent = rule.join("\n") + "\n";
}

function download(id, filename) {
  const blob = new Blob([$(id).textContent], { type: "application/yaml" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

document.addEventListener("DOMContentLoaded", () => {
  initTokens();
  $("sso-logout").addEventListener("click", logout);
  refreshSSO();
  for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => showTab(b.dataset.tab));
  $("load-plans").addEventListener("click", loadPlans);
  $("plan-state").addEventListener("change", loadPlans);
  $("approve-plan").addEventListener("click", reviewPlan("approve"));
  $("reject-plan").addEventListener("click", reviewPlan("reject"));
  $("load-grants").addEventListener("click", loadGrants);
  $("request-grant").addEventListener("click", requestGrant);
  $("load-status").addEventListener("click", loadStatus);
  $("search-audit").addEventListener("click", searchAudit);
  $("load-config").addEventListener("click", loadConfig);
  $("generate").addEventListener("click", generate);
  $("download-upstreams").addEventListener("click", () => download("gen-upstreams", "upstreams.yaml"));
  $("download-exports").addEventListener("click", () => download("gen-exports", "exports.yaml"));
  generate();
});
