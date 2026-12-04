import { $, badge, el, emptyRow, fmtTime, row } from "./core.js";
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
