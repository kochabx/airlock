// airlock management console. Every request goes to this gateway's own
// authenticated API; tokens live in sessionStorage only. All dynamic text is
// inserted with textContent; no HTML string is ever parsed.
//
// Modules: core (DOM helpers, toast), session (API client, sign-in), nav
// (tabs), select and otp (widgets), and one module per page: approvals,
// grants, status (with gateway), audit, config, generator, accounts.
import { bindAccounts } from "./accounts.js";
import { guard } from "./api.js";
import { closePlan, loadPlans, loadedOnce, moveThumb, openPendingPlan, pendingPlanKey, renderPlans, reviewPlan, setFilter } from "./approvals.js";
import { searchAudit } from "./audit.js";
import { loadConfig } from "./config.js";
import { $, notify, store } from "./core.js";
import { approveSelected, discoverExports, loadExports, pruneExports, selectAllExports } from "./exports.js";
import { refreshGateway } from "./gateway.js";
import { copyYAML, generate } from "./generator.js";
import { loadGrants, requestGrant } from "./grants.js";
import { moveIndicator, showTab } from "./nav.js";
import { enhanceSelect, openDropdown } from "./select.js";
import { authError, bindAuth, hasCredentials, refreshSSO } from "./auth.js";
import { loadStatus, scheduleStatus, setLive } from "./status.js";

document.addEventListener("DOMContentLoaded", () => {
  for (const select of document.querySelectorAll("select:not([data-dynamic])")) enhanceSelect(select);
  bindAuth();
  bindAccounts();
  const linked = planFromSearch(window.location.search);
  if (linked) {
    store.setItem(pendingPlanKey, linked);
    history.replaceState(null, "", window.location.pathname + searchWithoutPlan(window.location.search) + window.location.hash);
  }
  moveIndicator();
  refreshSSO().then(() => {
    refreshGateway();
    if (store.getItem(pendingPlanKey)) return openPendingPlan();
    if (hasCredentials("reviewer")) { loadPlans(); loadExports(); }
  }).catch(authError);
  setInterval(() => {
    if (document.hidden) return;
    if (hasCredentials("reviewer") && loadedOnce) { loadPlans(); loadExports(); }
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
  $("load-exports").addEventListener("click", loadExports);
  $("discover-exports").addEventListener("click", discoverExports);
  $("export-state").addEventListener("change", loadExports);
  $("export-select-all").addEventListener("change", selectAllExports);
  $("approve-selected").addEventListener("click", approveSelected);
  $("prune-exports").addEventListener("click", pruneExports);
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
  $("copy-upstreams").addEventListener("click", guard(async () => { await copyYAML("gen-upstreams"); notify("已复制 upstreams.yaml 片段"); }));
  $("copy-exports").addEventListener("click", guard(async () => { await copyYAML("gen-exports"); notify("已复制 exports.yaml 片段"); }));
  generate();
});
