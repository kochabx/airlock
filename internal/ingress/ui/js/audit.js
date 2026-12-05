import { $, badge, el, emptyRow, fmtTime, isIntent, label, row } from "./core.js";
import { api, guard } from "./api.js";

// Audit search.
export const searchAudit = guard(async () => {
  const params = new URLSearchParams();
  for (const [key, id] of [["traceId", "audit-trace"], ["tool", "audit-tool"], ["subject", "audit-subject"], ["outcome", "audit-outcome"], ["limit", "audit-limit"]]) {
    const v = $(id).value.trim();
    if (v) params.set(key, v);
  }
  const data = await api("admin", "GET", "/admin/audit?" + params.toString());
  const body = $("audit-events");
  body.replaceChildren();
  const hidePre = $("audit-hide-intents").checked;
  for (const e of data.events || []) {
    if (hidePre && isPreRecord(e.result)) continue;
    const trace = el("span", e.trace_id || "", "mono truncate");
    const tr = row([fmtTime(e.time), trace, e.principal, el("span", e.tool || "", "mono"), e.decision ? badge(e.decision) : "", resultCell(e.result), el("span", e.reason || "", "truncate")]);
    trace.title = "点击行查看详情；双击按此 traceId 检索";
    tr.className = "clickable";
    tr.addEventListener("click", () => {
      for (const other of body.children) other.classList.toggle("selected", other === tr);
      $("audit-json").textContent = JSON.stringify(e, null, 2);
      $("audit-json").hidden = false;
      $("audit-json").scrollIntoView({ block: "nearest", behavior: "smooth" });
    });
    tr.addEventListener("dblclick", () => {
      $("audit-trace").value = e.trace_id || "";
      searchAudit();
    });
    body.append(tr);
  }
  if (!body.children.length) emptyRow(body, "没有匹配的事件");
});

// Pre-records are written before the action they describe happens: intents
// (the outcome is a later event with the same traceId) and planned writes
// (the call only created a plan; it runs later through
// gateway.execute_plan). They are shown apart from real results.
const preLabels = { planned: "已提交审批" };

function isPreRecord(result) {
  return isIntent(result) || result in preLabels;
}

function resultCell(result) {
  if (!result) return "";
  if (!isPreRecord(result)) return badge(result);
  const note = el("span", "事前记录 · " + (preLabels[result] || label(result) || result), "intent-note");
  note.title = result in preLabels
    ? "调用只创建了待审批的计划（" + result + "），没有执行；实际执行见之后的 gateway.execute_plan 事件"
    : "操作执行前写入的审计记录（" + result + "）；结果见同一 traceId 的后续事件，双击该行可按 traceId 检索";
  return note;
}
