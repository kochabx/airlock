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

// Status badges: plan, grant, health and audit values map to a tone; the
// label is localized where one exists and the raw value is kept as title.
const tones = {
  planned: "warning", approved: "info", executing: "violet", unknown: "neutral", succeeded: "success",
  failed: "danger", rejected: "danger", expired: "neutral", pending: "warning", active: "success", revoked: "neutral",
  read: "success", write: "warning", closed: "success", open: "danger", half_open: "warning",
  allow: "success", allowed: "success", deny: "danger", denied: "danger", ok: "success", success: "success",
  error: "danger", blocked: "danger", approval_required: "warning", planned_for_approval: "warning",
};
const labels = {
  planned: "待审批", approved: "已批准", executing: "执行中", unknown: "待对账", succeeded: "已成功", failed: "已失败",
  rejected: "已拒绝", expired: "已过期", pending: "待批准", active: "生效中", revoked: "已吊销",
  closed: "闭合", open: "打开", half_open: "半开",
};

function badge(value, tone) {
  const text = value === undefined || value === null ? "" : String(value);
  const b = el("span", labels[text] || text, "badge badge-" + (tone || tones[text.toLowerCase()] || "neutral"));
  if (labels[text]) b.title = text;
  return b;
}

// shortID keeps both ends of a UUID: v7 IDs share their timestamp prefix.
function shortID(id) {
  const s = String(id || "");
  return s.length > 16 ? s.slice(0, 8) + "…" + s.slice(-4) : s;
}

function tags(values) {
  const box = document.createElement("span");
  for (const v of values || []) box.append(el("span", v, "tag"));
  if (!box.children.length) box.append(el("span", "—", "dim"));
  return box;
}

function emptyRow(body, text) {
  const cols = body.closest("table").querySelectorAll("thead th").length;
  const td = el("td", text, "empty");
  td.colSpan = cols;
  const tr = document.createElement("tr");
  tr.append(td);
  body.append(tr);
}

// Toast: success notices close themselves after 4s (with a draining life
// bar); errors stay until dismissed or replaced.
let noticeTimer = 0;
function notify(message, isError, title) {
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

const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

// countUp animates a number into node; fmt renders intermediate values.
function countUp(node, to, fmt) {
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

function initials(name) {
  const parts = String(name || "?").split(/[\s._@-]+/).filter(Boolean);
  return ((parts[0] || "?")[0] + (parts[1] ? parts[1][0] : (parts[0] || "").slice(1, 2))).toUpperCase();
}

function avatar(name) {
  let h = 0;
  for (const ch of String(name)) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const a = el("span", initials(name), "avatar av-" + (h % 6));
  a.title = name;
  return a;
}

// hasCredentials reports whether a role can call the API right now.
function hasCredentials(role) {
  return Boolean(store.getItem(role + "-token") || sso);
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
      if ($("notice").classList.contains("error")) notify(""); // a retry clears the last error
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
    const av = avatar(me.subject);
    $("sso-avatar").className = av.className;
    $("sso-avatar").textContent = av.textContent;
    $("sso-name").textContent = me.subject;
    $("sso-roles").textContent = (me.roles || []).join(" · ");
    $("sso-user").hidden = false;
    $("sso-login").hidden = true;
    $("sso-logout").hidden = false;
  } else {
    sso = false;
    $("sso-user").hidden = true;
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

// Dropdowns. Native <select> popups cannot be styled, so each select is
// paired with a button and a listbox; the hidden select stays the source
// of truth (value, change events, form semantics).
const svgNS = "http://www.w3.org/2000/svg";

function icon(path) {
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(svgNS, "path");
  p.setAttribute("d", path);
  svg.append(p);
  return svg;
}

const dropdowns = [];
let openDropdown = null;

function closeDropdown() {
  if (!openDropdown) return;
  openDropdown.menu.hidden = true;
  openDropdown.trigger.setAttribute("aria-expanded", "false");
  openDropdown.wrap.classList.remove("open");
  openDropdown = null;
}

function enhanceSelect(select) {
  const wrap = el("div", null, "select");
  const trigger = el("button", null, "select-trigger");
  trigger.type = "button";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  const label = select.getAttribute("aria-label") || (select.closest("label") ? select.closest("label").firstChild.textContent.trim() : "");
  if (label) trigger.setAttribute("aria-label", label);
  const current = el("span", "", "select-value");
  trigger.append(current, icon("m6 9 6 6 6-6"));
  const menu = el("div", null, "select-menu");
  menu.setAttribute("role", "listbox");
  menu.hidden = true;
  const items = [...select.options].map((option) => {
    const item = el("button", null, "select-item");
    item.type = "button";
    item.setAttribute("role", "option");
    item.dataset.value = option.value;
    item.append(el("span", option.textContent), icon("m5 12 5 5 9-10"));
    item.addEventListener("click", () => {
      closeDropdown();
      trigger.focus();
      if (select.value === option.value) return;
      select.value = option.value;
      sync();
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    menu.append(item);
    return item;
  });
  function sync() {
    const chosen = select.options[select.selectedIndex];
    current.textContent = chosen ? chosen.textContent : "";
    for (const item of items) item.setAttribute("aria-selected", String(item.dataset.value === select.value));
  }
  const self = { wrap, trigger, menu, sync };
  function open() {
    closeDropdown();
    menu.hidden = false;
    wrap.classList.add("open");
    trigger.setAttribute("aria-expanded", "true");
    openDropdown = self;
    (items.find((i) => i.dataset.value === select.value) || items[0]).focus();
  }
  trigger.addEventListener("click", () => (openDropdown === self ? closeDropdown() : open()));
  trigger.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); open(); }
  });
  menu.addEventListener("keydown", (e) => {
    const i = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown") { e.preventDefault(); items[Math.min(i + 1, items.length - 1)].focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[Math.max(i - 1, 0)].focus(); }
    else if (e.key === "Home") { e.preventDefault(); items[0].focus(); }
    else if (e.key === "End") { e.preventDefault(); items[items.length - 1].focus(); }
    else if (e.key === "Escape" || e.key === "Tab") { closeDropdown(); trigger.focus(); if (e.key === "Escape") e.preventDefault(); }
  });
  select.addEventListener("change", sync);
  select.classList.add("native-select");
  select.tabIndex = -1;
  select.setAttribute("aria-hidden", "true");
  wrap.append(trigger, menu);
  select.after(wrap);
  sync();
  dropdowns.push(self);
}

// syncSelects refreshes the dropdowns after code sets a select's value.
function syncSelects() {
  for (const d of dropdowns) d.sync();
}

document.addEventListener("click", (e) => {
  if (openDropdown && !openDropdown.wrap.contains(e.target)) closeDropdown();
});

// Tabs and tokens. The sidebar indicator slides to the active entry.
function moveIndicator() {
  const active = document.querySelector("#tabs button.active");
  const bar = $("nav-indicator");
  if (!active || !active.offsetParent) return;
  bar.style.transform = "translateY(" + active.offsetTop + "px)";
  requestAnimationFrame(() => bar.classList.add("ready"));
}

function showTab(name, load) {
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === name);
  for (const s of document.querySelectorAll("section.tab")) s.hidden = s.id !== name;
  $("page-title").textContent = $(name).dataset.title || name;
  moveIndicator();
  if (name !== "approvals") closePlan();
  if (name === "status") scheduleStatus(); else clearTimeout(statusTimer);
  if (!load) return;
  const loaders = { approvals: [loadPlans, "reviewer"], grants: [loadGrants, "reviewer"], status: [loadStatus, "admin"], config: [loadConfig, "admin"] };
  const [loader, role] = loaders[name] || [];
  if (loader && hasCredentials(role)) loader();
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
    $("tokens").open = false;
    refreshGateway(true);
    if (store.getItem(pendingPlanKey)) openPendingPlan(); else showTab(document.querySelector("#tabs button.active").dataset.tab, true);
  });
  $("clear-tokens").addEventListener("click", () => {
    store.clear();
    $("reviewer-token").value = "";
    $("admin-token").value = "";
    renderGateway(null);
    notify("令牌已清除");
  });
}

// Approvals. One list call (all states, newest 200) feeds the stat cards,
// the filter counts and the rows; filtering and search are local.
const day = 24 * 3600 * 1000;
let plans = [];
let planFilter = "planned";
let selectedPlan = "";
let current = null; // the plan shown in the drawer

const filters = {
  planned: (p) => p.State === "planned",
  approved: (p) => p.State === "approved",
  executing: (p) => p.State === "executing",
  succeeded: (p) => p.State === "succeeded",
  failed: (p) => p.State === "failed" || p.State === "unknown",
  closed: (p) => p.State === "rejected" || p.State === "expired",
  "": () => true,
};

function startOfDay(t) {
  const d = new Date(t);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

// decidedAt is when the plan reached its quorum: the last approval.
function decidedAt(p) {
  const at = (p.Approvals || []).map((a) => Date.parse(a.at)).filter((t) => !isNaN(t));
  return at.length ? Math.max(...at) : NaN;
}

function fmtDuration(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return s + " 秒";
  const m = Math.floor(s / 60);
  if (m < 60) return m + " 分 " + String(s % 60).padStart(2, "0") + " 秒";
  return Math.floor(m / 60) + " 小时 " + (m % 60) + " 分";
}

function fmtClock(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(s / 60);
  return m >= 60 ? Math.floor(m / 60) + "h" + String(m % 60).padStart(2, "0") : m + ":" + String(s % 60).padStart(2, "0");
}

// series buckets values over the last 7 days (oldest first).
function series(items, when, value) {
  const today = startOfDay(Date.now());
  const out = Array.from({ length: 7 }, () => []);
  for (const it of items) {
    const t = when(it);
    if (isNaN(t)) continue;
    const i = 6 - Math.floor((today - startOfDay(t)) / day);
    if (i >= 0 && i < 7) out[i].push(value ? value(it) : 1);
  }
  return out;
}

const sum = (xs) => xs.reduce((a, b) => a + b, 0);

// drawSpark draws a 7-day trend. It is not redrawn when unchanged, so the
// 30s refresh does not replay the draw-in animation.
function drawSpark(svg, values) {
  const key = values.join(",");
  if (svg.dataset.values === key) return;
  svg.dataset.values = key;
  svg.replaceChildren();
  const max = Math.max(...values, 1);
  const pts = values.map((v, i) => [Math.round((i / (values.length - 1)) * 92 * 10) / 10, Math.round((30 - (v / max) * 26) * 10) / 10]);
  const line = "M" + pts.map((p) => p.join(" ")).join(" L");
  const area = document.createElementNS(svgNS, "path");
  area.setAttribute("d", line + " L92 34 L0 34Z");
  area.setAttribute("class", "spark-area");
  const path = document.createElementNS(svgNS, "path");
  path.setAttribute("d", line);
  path.setAttribute("class", "spark-line");
  const dot = document.createElementNS(svgNS, "circle");
  const last = pts[pts.length - 1];
  dot.setAttribute("cx", last[0]);
  dot.setAttribute("cy", last[1]);
  dot.setAttribute("r", "3");
  dot.setAttribute("class", "spark-dot");
  svg.append(area, path, dot);
}

function setStat(key, value, fmt, sub, quiet) {
  countUp(document.querySelector('[data-stat="' + key + '"]'), value, fmt);
  const s = document.querySelector('[data-sub="' + key + '"]');
  s.textContent = sub || " ";
  s.classList.toggle("quiet", Boolean(quiet));
}

function renderStats() {
  const now = Date.now();
  const today = startOfDay(now);
  const pending = plans.filter(filters.planned);
  const soonest = Math.min(...pending.map((p) => Date.parse(p.Expires)).filter((t) => !isNaN(t)));
  setStat("pending", pending.length, null, pending.length ? (isFinite(soonest) ? "最早 " + fmtDuration(soonest - now) + "后过期" : "") : "队列已清空", !pending.length);
  $("stat-pending").classList.toggle("hot", pending.length > 0);
  drawSpark(document.querySelector('[data-spark="pending"]'), series(plans, (p) => Date.parse(p.Created)).map((d) => d.length));

  const decided = plans.filter((p) => !isNaN(decidedAt(p)));
  const approvedDays = series(decided, decidedAt).map((d) => d.length);
  const todayN = approvedDays[6];
  const yesterday = approvedDays[5];
  const delta = yesterday ? Math.round(((todayN - yesterday) / yesterday) * 100) : null;
  setStat("approved", todayN, null, delta === null ? "昨日 0" : (delta >= 0 ? "↑ " : "↓ ") + Math.abs(delta) + "% 较昨日", delta === null);
  drawSpark(document.querySelector('[data-spark="approved"]'), approvedDays);

  const latency = series(decided, decidedAt, (p) => decidedAt(p) - Date.parse(p.Created));
  const all = latency.flat().filter((v) => v >= 0);
  const avg = all.length ? sum(all) / all.length : 0;
  const latNode = document.querySelector('[data-stat="latency"]');
  if (all.length) {
    setStat("latency", avg, (v) => fmtDuration(v), "近 7 天 " + all.length + " 个计划", true);
  } else {
    latNode.dataset.value = "0";
    latNode.textContent = "—";
    setSub("latency", "近 7 天没有审批");
  }
  drawSpark(document.querySelector('[data-spark="latency"]'), latency.map((d) => (d.length ? sum(d) / d.length : 0)));

  const closed = plans.filter(filters.closed);
  const closedDays = series(closed, (p) => Date.parse(p.Created));
  const todayClosed = closedDays[6];
  const rejected = todayClosed.length ? closed.filter((p) => p.State === "rejected" && Date.parse(p.Created) >= today).length : 0;
  setStat("rejected", todayClosed.length, null, todayClosed.length ? "拒绝 " + rejected + " · 过期 " + (todayClosed.length - rejected) : "今日无", !todayClosed.length);
  drawSpark(document.querySelector('[data-spark="rejected"]'), closedDays.map((d) => d.length));

  const badgeNode = $("pending-count");
  if (badgeNode.textContent !== String(pending.length)) {
    badgeNode.classList.remove("bump");
    void badgeNode.offsetWidth;
    if (badgeNode.textContent) badgeNode.classList.add("bump");
  }
  badgeNode.textContent = String(pending.length);
  badgeNode.hidden = pending.length === 0;
}

function setSub(key, text) {
  const s = document.querySelector('[data-sub="' + key + '"]');
  s.textContent = text;
  s.classList.add("quiet");
}

function moveThumb() {
  const on = document.querySelector("#plan-filter button.on");
  const thumb = document.querySelector(".segmented-thumb");
  if (!on || !on.offsetWidth) return;
  thumb.style.width = on.offsetWidth + "px";
  thumb.style.transform = "translateX(" + (on.offsetLeft - 3) + "px)";
}

function setFilter(state) {
  planFilter = state;
  for (const b of document.querySelectorAll("#plan-filter button")) {
    b.classList.toggle("on", b.dataset.state === state);
    b.setAttribute("aria-selected", String(b.dataset.state === state));
  }
  moveThumb();
  renderPlans();
}

const toolIcons = [
  [/^(k8s|kube)/, "M12 2 3 7v10l9 5 9-5V7l-9-5ZM3 7l9 5 9-5M12 12v10"],
  [/^(db|sql|pg|mysql)/, "M4 6c0 1.7 3.6 3 8 3s8-1.3 8-3-3.6-3-8-3-8 1.3-8 3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
  [/^(git|repo)/, "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM18 9a9 9 0 0 1-9 9"],
];

function planIcon(p) {
  const found = toolIcons.find(([re]) => re.test(p.Tool || ""));
  const tone = p.BreakGlass ? "danger" : tones[p.State] || "neutral";
  const box = el("span", null, "risk " + tone);
  box.append(icon(found ? found[1] : "M13 2 4 14h7l-1 8 9-12h-7l1-8Z"));
  return box;
}

function faces(p) {
  const box = el("span", null, "quorum");
  const f = el("span", null, "faces");
  const approvals = p.Approvals || [];
  const quorum = Math.max(p.Quorum || 1, approvals.length);
  approvals.forEach((a) => f.append(avatar(a.subject)));
  for (let i = approvals.length; i < Math.min(quorum, 4); i++) f.append(el("span", "?", "avatar empty"));
  box.append(f, el("span", approvals.length + " / " + (p.Quorum || 1), "sub"));
  return box;
}

function expiry(p) {
  const box = el("span", null, "expiry");
  const text = el("span");
  const track = el("span", null, "bar");
  const fill = el("i");
  track.append(fill);
  box.append(text, track);
  const created = Date.parse(p.Created);
  const ends = Date.parse(p.Expires);
  if (p.State !== "planned" || isNaN(ends)) {
    text.textContent = fmtTime(p.Created);
    track.hidden = true;
    return box;
  }
  box.dataset.created = String(created);
  box.dataset.expires = String(ends);
  tickExpiry(box);
  return box;
}

// tickExpiry refreshes one countdown (row bar or drawer ring).
function tickExpiry(box) {
  const created = Number(box.dataset.created);
  const ends = Number(box.dataset.expires);
  const left = ends - Date.now();
  const ratio = Math.max(0, Math.min(1, left / Math.max(1, ends - created)));
  const level = ratio < 0.2 ? "low" : ratio < 0.5 ? "mid" : "";
  if (box.classList.contains("ring")) {
    $("plan-ring-arc").style.strokeDashoffset = String(157.08 * (1 - ratio));
    $("plan-expires").textContent = left > 0 ? fmtClock(left) : "过期";
    box.classList.toggle("mid", level === "mid");
    box.classList.toggle("low", level === "low");
    return;
  }
  box.firstChild.textContent = left > 0 ? fmtDuration(left) + "后过期" : "已过期";
  const fill = box.querySelector("i");
  fill.style.transform = "scaleX(" + ratio.toFixed(4) + ")";
  fill.className = level;
}

setInterval(() => {
  for (const box of document.querySelectorAll("[data-expires]")) tickExpiry(box);
}, 1000);

function matches(p, q) {
  if (!q) return true;
  return [p.ID, p.Tool, p.Owner, p.Impact, p.TraceID].some((v) => String(v || "").toLowerCase().includes(q));
}

function renderPlans() {
  const body = $("plans");
  const q = $("plan-search").value.trim().toLowerCase();
  const shown = plans.filter(filters[planFilter]).filter((p) => matches(p, q));
  body.replaceChildren();
  shown.forEach((p, i) => {
    const r = el("button", null, "plan-row");
    r.type = "button";
    r.setAttribute("role", "listitem");
    r.dataset.plan = p.ID;
    r.style.animationDelay = Math.min(i, 12) * 0.05 + "s";
    r.classList.toggle("selected", p.ID === selectedPlan);
    const main = el("span", null, "plan-main");
    main.append(el("span", p.Tool, "plan-tool"), el("span", (p.Owner || "—") + " · " + shortID(p.ID), "sub"));
    main.title = p.ID;
    const state = el("span");
    state.append(badge(p.State));
    const chev = icon("m9 6 6 6-6 6");
    chev.classList.add("chev");
    r.append(planIcon(p), main, el("span", p.Impact || "—", "plan-impact"), faces(p), expiry(p), state, chev);
    r.addEventListener("click", () => viewPlan(p.ID));
    body.append(r);
  });
  if (!shown.length) {
    const empty = el("div", null, "plan-empty");
    empty.append(icon(q ? "m21 21-4.3-4.3M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14Z" : "M9 12l2 2 4-4m6 2a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z"));
    empty.append(el("b", q ? "没有匹配“" + q + "”的计划" : planFilter === "planned" ? "暂无待审批的计划" : "没有该状态的计划"));
    empty.append(el("span", q ? "搜索覆盖工具、发起人、影响范围、计划 ID 与 traceId" : "新计划到达时会出现在这里"));
    body.append(empty);
  }
  for (const b of document.querySelectorAll("#plan-filter button")) {
    const n = plans.filter(filters[b.dataset.state]).length;
    b.querySelector("em").textContent = b.dataset.state === "" || !n ? "" : String(n);
  }
  moveThumb();
}

function skeleton() {
  const body = $("plans");
  body.replaceChildren();
  for (let i = 0; i < 3; i++) {
    const r = el("div", null, "plan-row skeleton");
    const lines = el("span");
    lines.append(el("span", null, "sk"), el("span", null, "sk short"));
    r.append(el("span", null, "sk block"), lines, el("span", null, "sk"), el("span", null, "sk short"), el("span", null, "sk"), el("span", null, "sk short"), el("span"));
    body.append(r);
  }
}

let loadedOnce = false;
const loadPlans = guard(async () => {
  const button = $("load-plans");
  if (!loadedOnce) skeleton();
  button.classList.add("busy");
  try {
    const data = await api("reviewer", "GET", "/approvals?limit=200");
    plans = data.plans || [];
    loadedOnce = true;
    renderStats();
    renderPlans();
  } finally {
    button.classList.remove("busy");
  }
});

function diffLines(text) {
  const pre = $("plan-dryrun");
  pre.replaceChildren();
  for (const line of String(text).split("\n")) {
    const cls = /^\+(?!\+\+)/.test(line) ? "add" : /^-(?!--)/.test(line) ? "del" : /^(@@|\+\+\+|---)/.test(line) ? "hunk" : "";
    pre.append(el("span", line || " ", cls));
  }
}

function timeline(p) {
  const list = $("plan-timeline");
  list.replaceChildren();
  const step = (state, text, small) => {
    const li = el("li", null, state);
    li.append(el("i"), document.createTextNode(text));
    if (small) li.append(el("small", small));
    list.append(li);
  };
  step("done", "Agent 创建计划", fmtTime(p.Created) + (p.TraceID ? " · trace " + shortID(p.TraceID) : ""));
  const roles = (p.ApproverRoles || []).join(", ");
  step("done", "策略要求审批：会签 " + (p.Quorum || 1) + " 人" + (roles ? "（" + roles + "）" : ""), p.PolicyVersion ? "policy " + p.PolicyVersion : "");
  for (const a of p.Approvals || []) step("done", a.subject + " 已同意", fmtTime(a.at));
  if (p.BreakGlass) step("bad", "破窗执行", p.BreakGlassReason || "");
  const n = (p.Approvals || []).length;
  const last = {
    planned: ["now", "等待审批人", n + " / " + (p.Quorum || 1)],
    approved: ["now", "已批准，等待执行", ""],
    executing: ["now", "执行中", p.ExecutionID ? "execution " + shortID(p.ExecutionID) : ""],
    unknown: ["now", "执行结果待对账", p.ExecutionID ? "execution " + shortID(p.ExecutionID) : ""],
    succeeded: ["done", "执行成功", p.ExecutionID ? "execution " + shortID(p.ExecutionID) : ""],
    failed: ["bad", "执行失败", ""],
    rejected: ["bad", "已拒绝", ""],
    expired: ["bad", "已过期", fmtTime(p.Expires)],
  }[p.State];
  if (last) step(...last);
  if (["planned", "approved"].includes(p.State)) step("todo", "执行并回写结果");
}

// showPlan loads one plan into the drawer (Dry-Run, impact, quorum,
// timeline and the TOTP form) and returns it.
async function showPlan(id) {
  const plan = await api("reviewer", "GET", "/approvals/" + encodeURIComponent(id));
  selectedPlan = id;
  current = plan;
  $("plan-icon").replaceWith(Object.assign(planIcon(plan), { id: "plan-icon" }));
  $("plan-icon").classList.add("risk-lg");
  $("plan-id").textContent = plan.ID;
  $("plan-tool").textContent = plan.Tool || "";
  $("plan-owner").textContent = plan.Owner || "—";
  const status = badge(plan.State);
  $("plan-status").textContent = status.textContent + (plan.BreakGlass ? " · 破窗" : "");
  $("plan-status").className = status.className;
  $("plan-impact").textContent = plan.Impact || "—";
  const approvals = (plan.Approvals || []).map((a) => a.subject).join(", ");
  $("plan-quorum").textContent = (plan.Approvals || []).length + " / " + (plan.Quorum || 1) + (approvals ? " · " + approvals : "");
  diffLines(plan.DryRun || "（无 Dry-Run 结果）");
  timeline(plan);
  $("plan-json").textContent = JSON.stringify(plan, null, 2);
  const ring = $("plan-ring");
  const ends = Date.parse(plan.Expires);
  ring.hidden = plan.State !== "planned" || isNaN(ends);
  if (!ring.hidden) {
    ring.dataset.created = String(Date.parse(plan.Created));
    ring.dataset.expires = String(ends);
    tickExpiry(ring);
  } else {
    delete ring.dataset.expires;
  }
  const open = plan.State === "planned";
  $("plan-decision").hidden = !open;
  for (const node of [...otpBoxes(), $("plan-reason"), $("approve-plan"), $("reject-plan")]) node.disabled = !open;
  $("approve-plan").classList.remove("done");
  $("approve-plan").lastChild.textContent = "同意";
  clearOTP();
  for (const r of $("plans").children) r.classList.toggle("selected", r.dataset.plan === selectedPlan);
  openDrawer();
  return plan;
}

const viewPlan = guard(showPlan);

let drawerReturn = null;
function openDrawer() {
  const drawer = $("plan-detail");
  if (!document.body.classList.contains("drawer-open")) drawerReturn = document.activeElement;
  drawer.inert = false;
  document.body.classList.add("drawer-open");
  const first = otpBoxes()[0];
  setTimeout(() => (first && !first.disabled ? first : $("close-plan")).focus({ preventScroll: true }), 80);
}

function closePlan() {
  if (!document.body.classList.contains("drawer-open")) return;
  document.body.classList.remove("drawer-open");
  $("plan-detail").inert = true;
  delete $("plan-ring").dataset.expires;
  selectedPlan = "";
  for (const r of $("plans").children) r.classList.remove("selected");
  if (drawerReturn && drawerReturn.isConnected) drawerReturn.focus({ preventScroll: true });
}

// TOTP: six boxes with auto-advance, backspace and paste of a whole code.
function otpBoxes() {
  return [...$("plan-totp").querySelectorAll("input")];
}

function otpValue() {
  return otpBoxes().map((b) => b.value).join("");
}

function clearOTP() {
  for (const b of otpBoxes()) { b.value = ""; b.classList.remove("filled"); }
}

function fillOTP(from, digits) {
  const boxes = otpBoxes();
  let i = from;
  for (const d of digits) {
    if (i >= boxes.length) break;
    boxes[i].value = d;
    boxes[i].classList.add("filled");
    i++;
  }
  (boxes[Math.min(i, boxes.length - 1)]).focus();
}

function initOTP() {
  otpBoxes().forEach((box, i, boxes) => {
    box.addEventListener("input", () => {
      const digits = box.value.replace(/\D/g, "");
      box.value = "";
      box.classList.remove("filled");
      if (digits) fillOTP(i, digits);
      if (otpValue().length === 6) $("approve-plan").focus();
    });
    box.addEventListener("keydown", (e) => {
      if (e.key === "Backspace" && !box.value && i > 0) { boxes[i - 1].value = ""; boxes[i - 1].classList.remove("filled"); boxes[i - 1].focus(); e.preventDefault(); }
      else if (e.key === "ArrowLeft" && i > 0) boxes[i - 1].focus();
      else if (e.key === "ArrowRight" && i < boxes.length - 1) boxes[i + 1].focus();
      else if (e.key === "Enter" && otpValue().length === 6) $("approve-plan").click();
    });
    box.addEventListener("paste", (e) => {
      const digits = (e.clipboardData.getData("text") || "").replace(/\D/g, "");
      if (!digits) return;
      e.preventDefault();
      fillOTP(i, digits);
    });
    box.addEventListener("focus", () => box.select());
  });
}

// Deep link: /ui/?plan=<id> from a notification. The ID survives an SSO
// round trip in sessionStorage and is cleared once the plan is shown.
const pendingPlanKey = "pending-plan";

async function openPendingPlan() {
  const id = store.getItem(pendingPlanKey);
  if (!id) return;
  showTab("approvals");
  let plan;
  try {
    plan = await showPlan(id);
  } catch (err) {
    if (!store.getItem("reviewer-token") && !sso) {
      notify("打开计划 " + id + " 需要先 SSO 登录，或在“令牌”中填写 Reviewer Token", true);
      return; // keep it pending until the reviewer signs in
    }
    store.removeItem(pendingPlanKey);
    notify("无法打开计划 " + id + "：" + err.message, true);
    return;
  }
  store.removeItem(pendingPlanKey);
  const filter = Object.keys(filters).find((k) => k && filters[k](plan)) || "";
  await loadPlans();
  setFilter(filter);
  for (const r of $("plans").children) r.classList.toggle("selected", r.dataset.plan === id);
  const row = [...$("plans").children].find((r) => r.dataset.plan === id);
  if (row) row.scrollIntoView({ block: "nearest" });
  notify(plan.State === "planned" ? "请核对 Dry-Run 后填写 TOTP 审批" : "当前状态：" + (labels[plan.State] || plan.State), false, "已定位计划 " + shortID(id));
}

const reviewPlan = (action) => guard(async () => {
  if (!selectedPlan) throw new Error("请先选择一个计划");
  const body = {};
  const totp = otpValue();
  const reason = $("plan-reason").value.trim();
  if (totp) {
    if (!/^[0-9]{6}$/.test(totp)) {
      const group = $("plan-totp");
      group.classList.remove("shake");
      void group.offsetWidth;
      group.classList.add("shake");
      throw new Error("TOTP 必须是 6 位数字");
    }
    body.totp = totp;
  }
  if (reason) body.reason = reason;
  const id = selectedPlan;
  const tool = current ? current.Tool : "";
  const path = "/approvals/" + encodeURIComponent(id) + (action === "reject" ? "/reject" : "");
  await api("reviewer", "POST", path, body);
  clearOTP();
  $("plan-reason").value = "";
  if (action === "approve") {
    const b = $("approve-plan");
    b.classList.add("done");
    b.lastChild.textContent = "已同意";
  }
  const plan = await showPlan(id);
  const n = (plan.Approvals || []).length;
  const left = (plan.Quorum || 1) - n;
  notify(action === "reject" ? "计划已关闭，Agent 会收到拒绝结果" : left > 0 ? "会签 " + n + " / " + plan.Quorum + " · 还需 " + left + " 名审批人" : "会签已满足，计划进入执行", false, (action === "reject" ? "已拒绝 " : "已同意 ") + tool);
  await loadPlans();
});

// Gateway status card in the sidebar (admin credentials only).

function renderGateway(s) {
  const live = $("gw-live");
  const bars = $("gw-bars");
  bars.replaceChildren();
  if (!s) {
    live.className = "live unknown";
    $("gw-state").textContent = "未连接";
    $("gw-health").textContent = "需 Admin 令牌";
    $("gw-version").textContent = "";
    return;
  }
  const ups = s.upstreams || [];
  const ok = ups.filter((u) => u.healthy && !u.driftPaused).length;
  ups.forEach((u, i) => {
    const b = el("i", null, !u.healthy ? "bad" : u.driftPaused ? "paused" : "");
    b.title = u.name + (u.healthy ? (u.driftPaused ? " · 漂移暂停" : " · 正常") : " · 异常");
    b.style.animationDelay = i * 0.05 + "s";
    bars.append(b);
  });
  const state = !ups.length || ok === ups.length ? ["", "运行中"] : ok === 0 ? ["down", "异常"] : ["degraded", "降级"];
  live.className = "live " + state[0];
  $("gw-state").textContent = state[1];
  $("gw-health").replaceChildren(el("b", ok + "/" + ups.length), document.createTextNode(" 上游正常"));
  $("gw-version").textContent = s.configVersion ? "cfg " + String(s.configVersion).slice(0, 8) : "";
  $("gw-version").title = "配置 " + (s.configVersion || "—") + " · 策略 " + (s.policyVersion || "—");
}

// gatewayDenied stops background polling after a rejected call until the
// credentials change (an SSO reviewer may have no admin role).
let gatewayDenied = false;
async function refreshGateway(force) {
  if (force) gatewayDenied = false;
  if (!hasCredentials("admin") || gatewayDenied) return renderGateway(null);
  try {
    renderGateway(await api("admin", "GET", "/admin/status"));
  } catch (_) {
    gatewayDenied = true;
    renderGateway(null);
  }
}

// JIT grants.
const loadGrants = guard(async () => {
  const data = await api("reviewer", "GET", "/grants");
  const body = $("grant-list");
  body.replaceChildren();
  for (const g of data.grants || []) {
    const actions = el("span", null, "actions");
    if (g.state === "pending") actions.append(grantButton(g.id, "approve", "批准"));
    if (g.state === "pending" || g.state === "active") actions.append(grantButton(g.id, "revoke", "吊销"));
    const scope = tags([...(g.namespaces || []), ...(g.upstreams || [])]);
    body.append(row([el("span", shortID(g.id), "mono"), g.subject, g.environment, scope, badge(g.state), actions]));
  }
  if (!body.children.length) emptyRow(body, "暂无 JIT 窗口");
});

function grantButton(id, action, label) {
  const b = el("button", label, action === "revoke" ? "danger-outline" : "success");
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

// Runtime status. While the tab is open and "实时" is on, it polls every
// 5s (one request in flight at a time) and appends only stderr lines whose
// seq is newer than the last one shown.
const livePeriod = 5000;
const stderrSeen = new Map(); // upstream name -> last seq shown
const maxStderrLines = 500;
let statusTimer = 0;
let statusAt = 0;

function clock(value) {
  const d = new Date(value);
  return isNaN(d) ? "" : d.toLocaleTimeString([], { hour12: false });
}

const stderrHue = new Map(); // upstream name -> colour slot, by config order
function hue(name) {
  return stderrHue.get(name) || 0;
}

function logLine(l, fresh) {
  const row = el("span", null, fresh ? "log-line fresh" : "log-line");
  const ts = el("span", clock(l.time), "log-time");
  ts.title = fmtTime(l.time);
  row.append(ts, el("span", l.src, "log-src src-" + hue(l.src)), document.createTextNode(l.line));
  return row;
}

// renderStderr merges every upstream's redacted stderr into one stream,
// ordered by time. Upstreams with no output take no space, and the whole
// card stays hidden until some upstream has written something.
function renderStderr(upstreams) {
  const pre = $("stderr-log");
  const card = $("stderr");
  const fresh = pre.childElementCount > 0;
  const stick = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 24;
  const all = [];
  let kept = 0, dropped = 0, truncated = 0, sources = 0;
  for (const u of upstreams) {
    const snap = u.stderr;
    const lines = (snap && snap.lines) || [];
    kept += lines.length;
    dropped += (snap && snap.dropped) || 0;
    truncated += (snap && snap.truncated) || 0;
    if (lines.length) sources++;
    for (const l of lines) all.push({ ...l, src: u.name });
  }
  upstreams.forEach((u, i) => stderrHue.set(u.name, i % 6));
  const names = new Set(upstreams.map((u) => u.name));
  for (const name of stderrSeen.keys()) if (!names.has(name)) stderrSeen.delete(name);
  for (const name of stderrHue.keys()) if (!names.has(name)) stderrHue.delete(name);
  const byTime = (a, b) => String(a.time).localeCompare(String(b.time));
  let added = [];
  if (!all.every((l) => typeof l.seq === "number")) {
    pre.replaceChildren(...all.sort(byTime).map((l) => logLine(l, false))); // gateway without seq: redraw
  } else {
    const items = [];
    for (const u of upstreams) {
      const last = stderrSeen.get(u.name) || 0;
      const newer = all.filter((l) => l.src === u.name && l.seq > last);
      if (!newer.length) continue;
      if (last && newer[0].seq > last + 1) {
        items.push({ time: newer[0].time, src: u.name, gap: newer[0].seq - last - 1 });
      }
      items.push(...newer);
      stderrSeen.set(u.name, newer[newer.length - 1].seq);
    }
    added = items.sort(byTime);
    for (const l of added) {
      if (l.gap) {
        const g = el("span", null, "log-line log-gap");
        g.append(el("span", l.src, "log-src src-" + hue(l.src)), document.createTextNode("… 期间有 " + l.gap + " 行已滚出缓冲区"));
        pre.append(g);
      } else pre.append(logLine(l, fresh));
    }
  }
  while (pre.childElementCount > maxStderrLines) pre.firstChild.remove();
  card.hidden = pre.childElementCount === 0;
  if (stick || !fresh) pre.scrollTop = pre.scrollHeight;
  card.classList.toggle("active", fresh && added.length > 0);
  $("stderr-meta").textContent = "已脱敏 · " + sources + " 个上游 · 保留 " + kept + " 行" +
    (dropped ? " · 丢弃 " + dropped : "") + (truncated ? " · 截断 " + truncated : "");
}

async function fetchStatus() {
  const s = await api("admin", "GET", "/admin/status");
  statusAt = Date.now();
  renderGateway(s);
  $("status-meta").textContent = "配置 " + (s.configVersion || "—") + " · 策略 " + (s.policyVersion || "—") +
    (s.lockSha256 ? " · 锁文件 " + s.lockSha256.slice(0, 12) : "") + (s.loaded ? " · 加载于 " + fmtTime(s.loaded) : "");
  const body = $("upstreams");
  body.replaceChildren();
  for (const u of s.upstreams || []) {
    const health = badge(u.healthy ? "正常" : "异常", u.healthy ? "success" : "danger");
    if (!u.healthy && u.error) health.title = u.error;
    const circuit = badge(u.circuit || "closed");
    const drift = u.driftPaused ? badge("已暂停", "danger") : el("span", "—", "dim");
    const action = el("span", null, "actions");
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
    body.append(row([el("span", u.name, "mono"), u.transport, health, circuit, drift, u.pins, action]));
  }
  if (!body.children.length) emptyRow(body, "没有配置 upstream");
  renderStderr(s.upstreams || []);
  updatedLabel();
}

const loadStatus = guard(fetchStatus);

function updatedLabel() {
  if (!statusAt) { $("status-updated").textContent = ""; return; }
  const s = Math.round((Date.now() - statusAt) / 1000);
  $("status-updated").textContent = s < 2 ? "刚刚更新" : s + " 秒前更新";
}
setInterval(updatedLabel, 1000);

// scheduleStatus polls while the status tab is visible and live is on.
function scheduleStatus() {
  clearTimeout(statusTimer);
  const live = $("status-live").classList.contains("on");
  if (!live || $("status").hidden || !hasCredentials("admin")) return;
  statusTimer = setTimeout(async () => {
    if (!document.hidden && !$("status").hidden) {
      try {
        await fetchStatus();
      } catch (err) {
        setLive(false); // one error, not one every period
        notify("实时刷新已暂停：" + err.message, true);
        return;
      }
    }
    scheduleStatus();
  }, livePeriod);
}

function setLive(on) {
  const b = $("status-live");
  b.classList.toggle("on", on);
  b.setAttribute("aria-pressed", String(on));
  b.lastChild.textContent = on ? "实时" : "已暂停";
  if (on) loadStatus().then(scheduleStatus); else clearTimeout(statusTimer);
}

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
    const trace = el("span", e.trace_id || "", "mono truncate");
    const tr = row([fmtTime(e.time), trace, e.principal, el("span", e.tool || "", "mono"), e.decision ? badge(e.decision) : "", e.result ? badge(e.result) : "", el("span", e.reason || "", "truncate")]);
    trace.title = e.trace_id || "";
    tr.className = "clickable";
    tr.addEventListener("click", () => {
      for (const other of body.children) other.classList.toggle("selected", other === tr);
      $("audit-json").textContent = JSON.stringify(e, null, 2);
      $("audit-json").hidden = false;
      $("audit-json").scrollIntoView({ block: "nearest", behavior: "smooth" });
    });
    body.append(tr);
  }
  if (!body.children.length) emptyRow(body, "没有匹配的事件");
});

// Read-only configuration.
const loadConfig = guard(async () => {
  const s = await api("admin", "GET", "/admin/snapshot");
  const ups = $("cfg-upstreams");
  ups.replaceChildren();
  for (const u of s.upstreams || []) ups.append(row([el("span", u.name, "mono"), badge(u.transport, "info"), el("span", u.endpoint || u.command || "", "mono")]));
  if (!ups.children.length) emptyRow(ups, "没有 upstream");
  const tools = $("cfg-tools");
  tools.replaceChildren();
  for (const t of s.exports || []) {
    const locks = t.paramLocks ? Object.entries(t.paramLocks).map(([k, v]) => k + "=" + JSON.stringify(v)).join(", ") + " (" + t.paramLockMode + ")" : "";
    tools.append(row([el("span", t.name, "mono"), t.upstream, badge(t.risk), tags(t.roles), locks ? el("span", locks, "mono") : el("span", "—", "dim")]));
  }
  if (!tools.children.length) emptyRow(tools, "没有导出工具");
  const plugins = $("cfg-plugins");
  plugins.replaceChildren();
  for (const p of s.plugins || []) plugins.append(row([el("span", p.name, "mono"), p.kind, badge(p.enabled ? "已启用" : "未启用", p.enabled ? "success" : "neutral")]));
  if (!plugins.children.length) emptyRow(plugins, "未安装插件");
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
  for (const select of document.querySelectorAll("select")) enhanceSelect(select);
  initTokens();
  $("sso-logout").addEventListener("click", logout);
  const linked = planFromSearch(window.location.search);
  if (linked) {
    store.setItem(pendingPlanKey, linked);
    history.replaceState(null, "", window.location.pathname + searchWithoutPlan(window.location.search) + window.location.hash);
  }
  initOTP();
  moveIndicator();
  refreshSSO().then(() => {
    refreshGateway();
    if (store.getItem(pendingPlanKey)) return openPendingPlan();
    if (hasCredentials("reviewer")) loadPlans();
  });
  setInterval(() => {
    if (document.hidden) return;
    if (hasCredentials("reviewer") && loadedOnce) loadPlans();
    refreshGateway();
  }, 30000);
  $("gw-card").addEventListener("click", () => showTab("status", true));
  for (const b of document.querySelectorAll("#plan-filter button")) b.addEventListener("click", () => setFilter(b.dataset.state));
  $("plan-search").addEventListener("input", () => {
    if ($("approvals").hidden) showTab("approvals", !loadedOnce);
    renderPlans();
  });
  $("search-key").textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl K";
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $("plan-search").focus(); $("plan-search").select(); }
    else if (e.key === "Escape" && document.body.classList.contains("drawer-open") && !openDropdown) closePlan();
  });
  $("scrim").addEventListener("click", closePlan);
  $("close-plan").addEventListener("click", closePlan);
  $("toast-close").addEventListener("click", () => notify(""));
  window.addEventListener("resize", () => { moveIndicator(); moveThumb(); });
  for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => showTab(b.dataset.tab, true));
  $("load-plans").addEventListener("click", loadPlans);
  $("approve-plan").addEventListener("click", reviewPlan("approve"));
  $("reject-plan").addEventListener("click", reviewPlan("reject"));
  $("load-grants").addEventListener("click", loadGrants);
  $("request-grant").addEventListener("click", requestGrant);
  $("load-status").addEventListener("click", loadStatus);
  $("status-live").addEventListener("click", () => setLive(!$("status-live").classList.contains("on")));
  document.addEventListener("visibilitychange", () => { if (!document.hidden && !$("status").hidden) loadStatus().then(scheduleStatus); });
  $("search-audit").addEventListener("click", searchAudit);
  $("load-config").addEventListener("click", loadConfig);
  $("generate").addEventListener("click", generate);
  for (const field of document.querySelectorAll("#generator input, #generator select")) {
    field.addEventListener(field.tagName === "SELECT" ? "change" : "input", generate);
  }
  $("download-upstreams").addEventListener("click", () => download("gen-upstreams", "upstreams.yaml"));
  $("download-exports").addEventListener("click", () => download("gen-exports", "exports.yaml"));
  generate();
});
