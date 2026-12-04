import { loadAccount, loadUsers, showAccountSecret } from "./accounts.js";
import { closePlan, loadPlans } from "./approvals.js";
import { loadConfig } from "./config.js";
import { loadExports } from "./exports.js";
import { $ } from "./core.js";
import { loadGrants } from "./grants.js";
import { hasCredentials } from "./auth.js";
import { loadStatus, scheduleStatus, statusTimer } from "./status.js";

// Tabs and tokens. The sidebar indicator slides to the active entry.
// syncNavLabels hides a group heading when every entry under it is hidden.
export function syncNavLabels() {
  for (const label of document.querySelectorAll("#tabs .nav-label")) {
    let any = false;
    for (let n = label.nextElementSibling; n && !n.classList.contains("nav-label"); n = n.nextElementSibling) {
      if (n.tagName === "BUTTON" && !n.hidden) any = true;
    }
    label.hidden = !any;
  }
}

// Tabs reached from inside another entry keep that entry highlighted.
export const navParent = { generator: "config" };

export function moveIndicator() {
  const active = document.querySelector("#tabs button.active");
  const bar = $("nav-indicator");
  if (!active || !active.offsetParent) { bar.classList.remove("ready"); return; }
  bar.style.transform = "translateY(" + active.offsetTop + "px)";
  requestAnimationFrame(() => bar.classList.add("ready"));
}

export function showTab(name, load) {
  if (name !== "account") showAccountSecret("token");
  if (name !== "users") {
    showAccountSecret("user");
    showAccountSecret("service-token");
    $("service-token-editor").hidden = true;
  }
  const navTab = navParent[name] || name;
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === navTab);
  for (const b of document.querySelectorAll(".config-switch button")) b.classList.toggle("on", b.dataset.sub === name);
  for (const s of document.querySelectorAll("section.tab")) s.hidden = s.id !== name;
  $("page-title").textContent = $(name).dataset.title || name;
  moveIndicator();
  if (name !== "approvals") closePlan();
  if (name === "status") scheduleStatus(); else clearTimeout(statusTimer);
  if (!load) return;
  const loaders = { approvals: [loadPlans, "reviewer"], exports: [loadExports, "reviewer"], grants: [loadGrants, "requester"], status: [loadStatus, "admin"], config: [loadConfig, "admin"], account: [loadAccount, "requester"], users: [loadUsers, "admin"] };
  const [loader, role] = loaders[name] || [];
  if (loader && hasCredentials(role)) loader();
}
