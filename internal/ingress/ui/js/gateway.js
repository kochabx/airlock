import { $, el } from "./core.js";
import { api } from "./api.js";
import { hasCredentials } from "./auth.js";

// Gateway status card in the sidebar (admin credentials only).

export function renderGateway(s) {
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
export let gatewayDenied = false;
export async function refreshGateway(force) {
  if (force) gatewayDenied = false;
  if (!hasCredentials("admin") || gatewayDenied) return renderGateway(null);
  try {
    renderGateway(await api("admin", "GET", "/admin/status"));
  } catch (_) {
    gatewayDenied = true;
    renderGateway(null);
  }
}
