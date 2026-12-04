import { $, badge, el, emptyRow, fmtTime, list, notify, row, shortID, tags } from "./core.js";
import { checked, choices, fillSelect } from "./select.js";
import { api, guard } from "./api.js";
import { sso } from "./auth.js";
import { askTOTP } from "./otp.js";

// JIT grants. Anyone signed in with SSO requests windows for themselves,
// choosing only what /access/options offers; reviewers approve below.
export let grantOptions = null;

export const loadGrants = guard(async () => {
  const signedIn = Boolean(sso);
  $("grant-form").hidden = !signedIn;
  const mine = $("my-grant-list");
  mine.replaceChildren();
  if (signedIn) {
    const [opts, data] = await Promise.all([api("requester", "GET", "/access/options"), api("requester", "GET", "/access")]);
    renderGrantOptions(opts);
    for (const g of data.grants || []) {
      const actions = el("span", null, "actions");
      if (g.state === "pending" || g.state === "active") actions.append(grantButton(g.id, "withdraw", "撤回"));
      mine.append(row([el("span", shortID(g.id), "mono"), g.environment, grantScope(g), badge(g.state), fmtTime(g.expires), actions]));
    }
  }
  if (!mine.children.length) emptyRow(mine, signedIn ? "还没有申请过窗口" : "登录后查看自己的窗口");

  const reviewer = sso?.roles?.includes("approver");
  $("grant-review").hidden = !reviewer;
  if (!reviewer) return;
  const all = await api("reviewer", "GET", "/grants");
  const body = $("grant-list");
  body.replaceChildren();
  for (const g of all.grants || []) {
    const actions = el("span", null, "actions");
    if (g.state === "pending") actions.append(grantButton(g.id, "approve", "批准"));
    if (g.state === "pending" || g.state === "active") actions.append(grantButton(g.id, "revoke", "吊销"));
    body.append(row([el("span", shortID(g.id), "mono"), g.subject, g.environment, grantScope(g), badge(g.state), actions]));
  }
  if (!body.children.length) emptyRow(body, "暂无 JIT 窗口");
});

export function grantScope(g) {
  return tags([...(g.namespaces || []), ...(g.upstreams || [])]);
}


export function renderGrantOptions(opts) {
  grantOptions = opts;
  fillSelect($("grant-env"), (opts.environments || []).map((e) => [e, e]));
  const max = opts.maxTtlSeconds || 14400;
  const ttl = [[900, "15 分钟"], [3600, "1 小时"], [7200, "2 小时"], [14400, "4 小时"], [28800, "8 小时"], [86400, "24 小时"]]
    .filter(([v]) => v <= max).map(([v, label]) => [String(v), label]);
  fillSelect($("grant-ttl"), ttl);
  choices($("grant-upstreams"), opts.upstreams || [], "grant-upstream");
  // Namespaces only matter for namespace-scoped (Kubernetes) write tools.
  const k8s = opts.kubernetes;
  const noWriteTools = !opts.upstreams?.length;
  $("grant-up-field").hidden = noWriteTools;
  $("grant-ns-field").hidden = noWriteTools || !k8s;
  const open = Boolean(k8s?.open);
  $("grant-namespaces").hidden = open;
  $("grant-ns-input").hidden = !open;
  if (!k8s) {
    choices($("grant-namespaces"), [], "grant-namespace");
  } else if (open) {
    $("grant-ns-list").replaceChildren(...(k8s.namespaces || []).map((n) => { const o = el("option"); o.value = n; return o; }));
  } else {
    choices($("grant-namespaces"), k8s.namespaces || [], "grant-namespace");
  }
  const noEnvironment = !opts.environments?.length;
  $("grant-empty").textContent = noWriteTools
    ? "当前账号没有可申请 JIT 的写工具。只读查询无需申请。"
    : noEnvironment ? "当前账号没有可申请 JIT 的环境。" : "";
  $("request-grant").disabled = noWriteTools || noEnvironment;
}


export function grantButton(id, action, label) {
  const b = el("button", label, action === "approve" ? "success" : "danger-outline");
  b.addEventListener("click", guard(async () => {
    if (action === "withdraw") {
      await api("requester", "POST", "/access/" + encodeURIComponent(id) + "/revoke");
      notify("窗口已撤回");
      await loadGrants();
      return;
    }
    const path = "/grants/" + encodeURIComponent(id) + "/" + action;
    if (action === "approve") {
      const done = await askTOTP("批准 JIT 窗口", "批准后申请人在窗口有效期内可直接执行范围内的写操作。",
        (totp) => api("reviewer", "POST", path, { totp }));
      if (!done) return;
    } else {
      await api("reviewer", "POST", path, {});
    }
    notify(action === "approve" ? "窗口已批准" : "窗口已吊销");
    await loadGrants();
  }));
  return b;
}

export const requestGrant = guard(async () => {
  const k8s = grantOptions?.kubernetes;
  const body = {
    environment: $("grant-env").value,
    namespaces: !k8s ? [] : k8s.open ? list($("grant-ns-input").value) : checked($("grant-namespaces")),
    upstreams: checked($("grant-upstreams")),
    ttlSeconds: Number($("grant-ttl").value),
    reason: $("grant-reason").value.trim(),
  };
  if (!body.namespaces.length && !body.upstreams.length) throw new Error(k8s ? "至少选择一个 upstream 或命名空间" : "至少选择一个 upstream");
  if (!body.reason) throw new Error("请填写理由");
  await api("requester", "POST", "/access", body);
  $("grant-reason").value = "";
  notify("申请已提交，等待另一名审批人批准");
  await loadGrants();
});
