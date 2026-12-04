import { $, badge, confirmAction, el, emptyRow, fmtTime, notify, row } from "./core.js";
import { api, guard } from "./api.js";

// Tool review. Approvers accept the downstream descriptors that exposure
// rules match; the detail panel shows a pending descriptor against the
// version currently approved for the same tool.
let reviews = [];
let approved = new Map(); // "upstream/tool" -> approved review
const selected = new Set(); // ids picked for batch approval
let detailID = null; // review shown in the detail panel
const approvable = (r) => r.state === "pending" || r.state === "rejected";

const key = (r) => r.upstream + "/" + r.tool;

export const loadExports = guard(async () => {
  const state = $("export-state").value;
  const [shown, live] = await Promise.all([
    api("reviewer", "GET", "/exports" + (state ? "?state=" + encodeURIComponent(state) : "")),
    api("reviewer", "GET", "/exports?state=approved"),
  ]);
  reviews = shown.reviews || [];
  const present = new Set(reviews.filter(approvable).map((r) => r.id));
  for (const id of [...selected]) if (!present.has(id)) selected.delete(id);
  approved = new Map((live.reviews || []).map((r) => [key(r), r]));
  if (detailID && !reviews.some((r) => r.id === detailID)) { detailID = null; $("export-detail").hidden = true; }
  render();
  const pending = state === "pending" ? reviews.length : null;
  if (pending !== null) {
    $("export-count").textContent = pending ? String(pending) : "";
    $("export-count").hidden = !pending;
  }
});

function render() {
  const body = $("export-list");
  body.replaceChildren();
  for (const r of reviews) {
    const pick = el("input");
    pick.type = "checkbox";
    pick.setAttribute("aria-label", "选择 " + key(r));
    pick.disabled = !approvable(r);
    pick.checked = selected.has(r.id);
    pick.addEventListener("change", () => {
      if (pick.checked) selected.add(r.id); else selected.delete(r.id);
      syncSelection();
    });
    const name = el("button", key(r), "link mono");
    name.addEventListener("click", () => showDetail(r));
    const signals = r.signals?.length ? badge("可疑", "danger") : el("span", "—", "dim");
    if (r.signals?.length) signals.title = r.signals.join(", ");
    const actions = el("span", null, "actions");
    if (r.state === "pending" || r.state === "rejected") actions.append(action(r, "approve", "批准"));
    if (r.state === "pending" || r.state === "approved") actions.append(action(r, "reject", r.state === "approved" ? "撤回" : "拒绝"));
    const changed = r.state === "pending" && approved.has(key(r)) ? badge("变更", "warning") : null;
    const state = el("span");
    state.append(badge(r.state, r.state === "superseded" ? "neutral" : undefined));
    if (changed) state.append(" ", changed);
    body.append(row([pick, name, ruleCell(r), el("span", r.sha256.slice(0, 12), "mono"), signals, state, fmtTime(r.discovered), actions]));
  }
  if (!body.children.length) emptyRow(body, $("export-state").value === "pending" ? "没有待审核的工具" : "暂无记录");
  syncSelection();
}

// accessLabel localizes a rule's access level for the list and detail.
const accessLabels = { deny: ["永不暴露", "danger"], read: ["只读", "success"], write: ["写", "warning"] };
const accessLabel = (a) => accessLabels[a] || [a, "neutral"];

// ruleCell shows the policy side: which exposure rule matches the tool now
// and what it exposes. A record no rule matches is history (prunable).
function ruleCell(r) {
  const box = el("span", null, "rule-cell");
  if (!r.rule) {
    const b = badge("未命中规则", "neutral");
    b.title = "exports.yaml 里已没有规则匹配这个工具：即使已批准也不会暴露，可清理";
    box.append(b);
    return box;
  }
  const label = "#" + r.rule.index + (r.rule.name ? " " + r.rule.name : "");
  box.append(el("span", label, "mono"), " ");
  const access = accessLabel(r.rule.access);
  box.append(badge(access[0], access[1]));
  if (r.rule.approval) box.append(" ", badge("需审批", "violet"));
  if (r.rule.access !== "deny" && r.rule.exposed !== key(r).replace("/", ".")) box.title = "暴露为 " + r.rule.exposed;
  return box;
}

export const pruneExports = guard(async () => {
  const stale = reviews.filter((r) => !r.rule).length;
  const count = stale ? "当前列表中有 " + stale + " 条未命中记录。\n" : "";
  if (!await confirmAction("清理未命中规则的记录",
    count + "此操作会删除所有未命中规则的审核记录。工具日后再次匹配规则时，需要重新审核。",
    "确认清理")) return;
  const res = await api("reviewer", "POST", "/exports/prune");
  notify("已清理 " + res.removed + " 条未命中规则的记录");
  await loadExports();
});

function syncSelection() {
  const candidates = reviews.filter(approvable);
  const all = $("export-select-all");
  all.disabled = !candidates.length;
  all.checked = candidates.length > 0 && candidates.every((r) => selected.has(r.id));
  all.indeterminate = selected.size > 0 && !all.checked;
  const button = $("approve-selected");
  button.disabled = selected.size === 0;
  button.textContent = selected.size ? "批准选中（" + selected.size + "）" : "批准选中";
}

export function selectAllExports() {
  const on = $("export-select-all").checked;
  for (const r of reviews.filter(approvable)) {
    if (on) selected.add(r.id); else selected.delete(r.id);
  }
  render();
}

function readTOTP() {
  const totp = $("export-totp").value.trim();
  if (!/^[0-9]{6}$/.test(totp)) throw new Error("批准需要 6 位 TOTP");
  return totp;
}

export const approveSelected = guard(async () => {
  const picked = reviews.filter((r) => selected.has(r.id));
  if (!picked.length) return;
  const totp = readTOTP();
  const flagged = picked.filter((r) => r.signals?.length);
  if (flagged.length && !await confirmAction("确认批量批准",
    "请先人工核对以下命中注入检测的工具描述：\n" + flagged.map(key).join("\n"),
    "批准选中")) return;
  const res = await api("reviewer", "POST", "/exports/approve", { ids: picked.map((r) => r.id), totp });
  $("export-totp").value = "";
  selected.clear();
  const failed = Object.keys(res.failed || {}).length;
  let message = "已批准 " + res.approved.length + " 个工具";
  if (failed) message += "；" + failed + " 个已不是待审核状态，已跳过";
  if (res.live === false) message += "；本副本重载失败，稍后自动生效";
  notify(message, failed > 0);
  $("export-detail").hidden = true;
  await loadExports();
});

function action(r, kind, label) {
  const b = el("button", label, kind === "approve" ? "success" : "danger-outline");
  b.addEventListener("click", guard(async () => {
    const body = {};
    if (kind === "approve") {
      const totp = readTOTP();
      if (r.signals?.length && !await confirmAction("确认批准 " + key(r),
        "该描述命中注入检测（" + r.signals.join(", ") + "）。请先人工核对工具描述。",
        "批准")) return;
      body.totp = totp;
    }
    const res = await api("reviewer", "POST", "/exports/" + encodeURIComponent(r.id) + "/" + kind, body);
    $("export-totp").value = "";
    const done = kind === "approve" ? "已批准 " + key(r) : "已" + (r.state === "approved" ? "撤回 " : "拒绝 ") + key(r);
    notify(res && res.live === false ? done + "；本副本重载失败，稍后自动生效" : done);
    $("export-detail").hidden = true;
    await loadExports();
  }));
  return b;
}

// pretty renders a descriptor without its fingerprint, keys sorted, so two
// versions line up.
function pretty(d) {
  const sort = (v) => Array.isArray(v) ? v.map(sort)
    : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v;
  const { sha256, ...rest } = d || {};
  return JSON.stringify(sort(rest), null, 2).split("\n");
}

// diffLines is a longest-common-subsequence line diff.
function diffLines(a, b) {
  const n = a.length, m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const out = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { out.push([" ", a[i]]); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) out.push(["-", a[i++]]);
    else out.push(["+", b[j++]]);
  }
  while (i < n) out.push(["-", a[i++]]);
  while (j < m) out.push(["+", b[j++]]);
  return out;
}

function showDetail(r) {
  detailID = r.id;
  const current = approved.get(key(r));
  const compare = current && current.id !== r.id ? current : null;
  $("export-detail-title").textContent = key(r);
  const policy = r.rule
    ? "规则 #" + r.rule.index + (r.rule.name ? "（" + r.rule.name + "）" : "") + " · " + accessLabel(r.rule.access)[0] + (r.rule.approval ? " · 需审批" : "") + " · 暴露为 " + r.rule.exposed + " · "
    : "未命中任何规则 · ";
  $("export-detail-hint").textContent = policy + (compare
    ? "对比当前批准版本 " + compare.sha256.slice(0, 12) + " → " + r.sha256.slice(0, 12)
    : "指纹 " + r.sha256.slice(0, 12) + (r.decidedBy ? " · " + r.decidedBy + " 于 " + fmtTime(r.decided) : ""));
  const sig = $("export-signals");
  sig.hidden = !r.signals?.length;
  sig.textContent = r.signals?.length ? "描述里有像是给模型下指令的文字（" + r.signals.join(", ") + "），批准前请逐字核对。" : "";
  const pre = $("export-diff");
  pre.replaceChildren();
  const lines = compare ? diffLines(pretty(compare.descriptor), pretty(r.descriptor)) : pretty(r.descriptor).map((l) => [" ", l]);
  for (const [op, text] of lines) {
    pre.append(el("span", op + " " + text, op === "+" ? "add" : op === "-" ? "del" : ""));
  }
  $("export-detail").hidden = false;
  $("export-detail").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

export const discoverExports = guard(async () => {
  const res = await api("reviewer", "POST", "/exports/discover");
  const failed = Object.keys(res.failed || {});
  notify("发现完成：新增待审核 " + (res.pending || 0) + " 个" + (failed.length ? "；不可达：" + failed.join(", ") : ""), failed.length > 0);
  await loadExports();
});
