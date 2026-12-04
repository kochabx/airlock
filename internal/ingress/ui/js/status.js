import { $, badge, confirmAction, el, emptyRow, fmtTime, notify, row } from "./core.js";
import { renderGateway } from "./gateway.js";
import { api, guard } from "./api.js";
import { hasCredentials } from "./auth.js";

// Runtime status. While the tab is open and "实时" is on, it polls every
// 5s (one request in flight at a time) and appends only stderr lines whose
// seq is newer than the last one shown.
export const livePeriod = 5000;
export const stderrSeen = new Map(); // upstream name -> last seq shown
export const maxStderrLines = 500;
export let statusTimer = 0;
export let statusAt = 0;

export function clock(value) {
  const d = new Date(value);
  return isNaN(d) ? "" : d.toLocaleTimeString([], { hour12: false });
}

export const stderrHue = new Map(); // upstream name -> colour slot, by config order
export function hue(name) {
  return stderrHue.get(name) || 0;
}

export function logLine(l, fresh) {
  const row = el("span", null, fresh ? "log-line fresh" : "log-line");
  const ts = el("span", clock(l.time), "log-time");
  ts.title = fmtTime(l.time);
  row.append(ts, el("span", l.src, "log-src src-" + hue(l.src)), document.createTextNode(l.line));
  return row;
}

// renderStderr merges every upstream's redacted stderr into one stream,
// ordered by time. Upstreams with no output take no space, and the whole
// card stays hidden until some upstream has written something.
export function renderStderr(upstreams) {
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
  // Compare instants, not strings: RFC 3339 times omit trailing zero
  // fractions, so "…05Z" sorts after "…05.5Z" as text. Same-source ties keep
  // seq order; the sort is stable, so a gap marker stays before its lines.
  const ms = (t) => { const v = Date.parse(t); return Number.isNaN(v) ? 0 : v; };
  const byTime = (a, b) => ms(a.time) - ms(b.time) || (a.src === b.src && !a.gap && !b.gap ? (a.seq || 0) - (b.seq || 0) : 0);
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

export async function fetchStatus() {
  const s = await api("admin", "GET", "/admin/status");
  statusAt = Date.now();
  pulseLive();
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
        if (!await confirmAction("解除暂停", "确认已审查「" + u.name + "」的描述变更？", "解除暂停")) return;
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

export const loadStatus = guard(fetchStatus);

export function updatedLabel() {
  if (!statusAt) { $("status-updated").textContent = ""; return; }
  const s = Math.round((Date.now() - statusAt) / 1000);
  $("status-updated").textContent = " · " + (s < 2 ? "刚刚" : s + " 秒前");
}

// pulseLive rings the live dot once per fresh snapshot instead of forever.
export function pulseLive() {
  const b = $("status-live");
  if (!b.classList.contains("on")) return;
  b.classList.remove("pulse");
  void b.offsetWidth; // restart the animation
  b.classList.add("pulse");
}
setInterval(updatedLabel, 1000);

// scheduleStatus polls while the status tab is visible and live is on.
export function scheduleStatus() {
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

export function setLive(on) {
  const b = $("status-live");
  b.classList.toggle("on", on);
  b.setAttribute("aria-pressed", String(on));
  b.classList.remove("pulse");
  $("status-live-label").textContent = on ? "实时" : "已暂停";
  if (on) loadStatus().then(scheduleStatus); else clearTimeout(statusTimer);
}
