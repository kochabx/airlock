export const $ = (id) => document.getElementById(id);
export const store = window.sessionStorage;

export function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

export function row(cells) {
  const tr = document.createElement("tr");
  for (const c of cells) {
    const td = c instanceof Node ? (() => { const t = document.createElement("td"); t.append(c); return t; })() : el("td", c);
    tr.append(td);
  }
  return tr;
}

// Status badges: plan, grant, health and audit values map to a tone; the
// label is localized where one exists and the raw value is kept as title.
export const tones = {
  planned: "warning", approved: "info", executing: "violet", unknown: "neutral", succeeded: "success",
  failed: "danger", rejected: "danger", expired: "neutral", pending: "warning", active: "success", revoked: "neutral", superseded: "neutral",
  read: "success", write: "warning", closed: "success", open: "danger", half_open: "warning",
  allow: "success", allowed: "success", deny: "danger", denied: "danger", ok: "success", success: "success",
  error: "danger", blocked: "danger", approval_required: "warning", planned_for_approval: "warning",
  require_approval: "warning", rate_limited: "warning", loop_blocked: "danger", submitted: "success", already_submitted: "neutral",
  launch_failed_or_unknown: "warning", downstream_error: "danger", schema_paused: "warning", circuit_open: "warning",
  injection_withheld: "danger", hook_rejected: "danger", audit_failed: "danger", review_intent: "info",
  totp_rejected: "danger", first_factor_ok: "info", signed_in: "success", totp_enrolled: "success",
  password_rejected: "danger", setup_token_rejected: "danger", sso_rejected: "danger", account_disabled: "danger",
};
export const labels = {
  planned: "待审批", approved: "已批准", executing: "执行中", unknown: "待对账", succeeded: "已成功", failed: "已失败",
  rejected: "已拒绝", expired: "已过期", pending: "待批准", superseded: "已被替代", active: "生效中", revoked: "已吊销",
  closed: "闭合", open: "打开", half_open: "半开",
  read: "只读", write: "写", allow: "允许", deny: "拒绝", require_approval: "需审批", success: "成功", error: "错误",
  rate_limited: "限流", loop_blocked: "循环拦截", submitted: "已下发", already_submitted: "重复提交", launch_failed_or_unknown: "结果未知",
  downstream_error: "下游错误", schema_paused: "描述漂移暂停", circuit_open: "熔断中", injection_withheld: "注入拦截",
  hook_rejected: "钩子拒绝", audit_failed: "审计失败", review_intent: "审核操作",
  dispatch_intent: "执行意图", account_intent: "账户操作", grant_intent: "申请窗口", password_change_intent: "修改密码",
  recovery_intent: "账户恢复", setup_intent: "初始化", totp_rejected: "TOTP 未通过",
  first_factor_ok: "密码通过", signed_in: "已登录", totp_enrolled: "已绑定 TOTP", password_rejected: "密码错误",
  setup_token_rejected: "初始化令牌错误", sso_rejected: "SSO 拒绝", account_disabled: "账户已禁用",
};

// label names a value for display; audit intents not listed above still
// read as an operation record rather than a raw code.
export function isIntent(text) {
  return /_intent$/.test(text || "");
}

export function label(text) {
  if (labels[text]) return labels[text];
  if (/^grant_\w+_intent$/.test(text)) return "窗口审批";
  if (/_intent$/.test(text)) return "操作意图";
  return "";
}

export function badge(value, tone) {
  const text = value === undefined || value === null ? "" : String(value);
  const name = label(text);
  const intent = /_intent$/.test(text) ? "info" : "";
  const b = el("span", name || text, "badge badge-" + (tone || tones[text.toLowerCase()] || intent || "neutral"));
  if (name) b.title = text;
  return b;
}

// shortID keeps both ends of a UUID: v7 IDs share their timestamp prefix.
export function shortID(id) {
  const s = String(id || "");
  return s.length > 16 ? s.slice(0, 8) + "…" + s.slice(-4) : s;
}

export function tags(values) {
  const box = document.createElement("span");
  for (const v of values || []) box.append(el("span", v, "tag"));
  if (!box.children.length) box.append(el("span", "—", "dim"));
  return box;
}

export function emptyRow(body, text) {
  const cols = body.closest("table").querySelectorAll("thead th").length;
  const td = el("td", text, "empty");
  td.colSpan = cols;
  const tr = document.createElement("tr");
  tr.append(td);
  body.append(tr);
}

// Toast: success notices close themselves after 4s (with a draining life
// bar); errors stay until dismissed or replaced.
export let noticeTimer = 0;
export function notify(message, isError, title) {
  const n = $("notice");
  clearTimeout(noticeTimer);
  n.hidden = true;
  if (!message) return;
  $("toast-title").textContent = title || (isError ? "操作失败" : "");
  $("toast-text").textContent = message;
  $("toast-glyph").setAttribute("d", isError ? "M12 7v6M12 17h0" : "m5 12 5 5 9-10");
  n.className = "toast" + (isError ? " error" : " timed");
  n.setAttribute("role", isError ? "alert" : "status");
  void n.offsetWidth; // restart the entrance animation
  n.hidden = false;
  if (!isError) noticeTimer = setTimeout(() => { n.hidden = true; }, 4000);
}

export const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

// countUp animates a number into node; fmt renders intermediate values.
export function countUp(node, to, fmt) {
  const render = fmt || ((v) => String(Math.round(v)));
  const from = Number(node.dataset.value || 0);
  node.dataset.value = String(to);
  if (reducedMotion.matches || from === to) { node.textContent = render(to); return; }
  const t0 = performance.now();
  const step = (t) => {
    const p = Math.min(1, (t - t0) / 900);
    node.textContent = render(from + (to - from) * (1 - Math.pow(1 - p, 3)));
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

export function initials(name) {
  const parts = String(name || "?").split(/[\s._@-]+/).filter(Boolean);
  return ((parts[0] || "?")[0] + (parts[1] ? parts[1][0] : (parts[0] || "").slice(1, 2))).toUpperCase();
}

export function avatar(name) {
  let h = 0;
  for (const ch of String(name)) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const a = el("span", initials(name), "avatar av-" + (h % 6));
  a.title = name;
  return a;
}

// hasCredentials reports whether a role can call the API right now.

export function list(value) {
  return value.split(",").map((s) => s.trim()).filter(Boolean);
}

export function fmtTime(value) {
  if (!value) return "";
  const d = new Date(value);
  return isNaN(d) ? String(value) : d.toLocaleString();
}


export function confirmAction(title, description, action) {
  const dialog = $("action-dialog");
  $("action-title").textContent = title;
  $("action-description").textContent = description;
  $("action-confirm").textContent = action;
  dialog.returnValue = "cancel";
  return new Promise(resolve => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true });
    dialog.showModal();
  });
}
