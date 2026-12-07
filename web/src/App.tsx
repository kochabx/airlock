import { useCallback, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { SignIn } from "./components/Auth.tsx";
import { useFeedback } from "./components/feedback.tsx";
import { Logo } from "./components/Logo.tsx";
import { Avatar, Icon, icons } from "./components/ui.tsx";
import { clearCache, get, post, prefetch } from "./lib/api.ts";
import { planFromSearch, searchWithoutPlan } from "./lib/deeplink.ts";
import { isConsentHash } from "./lib/oauth.ts";
import { fmtTime } from "./lib/format.ts";
import { useInterval } from "./lib/hooks.ts";
import { useMe, useSession } from "./lib/session.tsx";
import type { GatewayStatus, Plan, Role, ToolReview } from "./lib/types.ts";
import { Account } from "./pages/Account.tsx";
import { Approvals } from "./pages/Approvals.tsx";
import { Audit } from "./pages/Audit.tsx";
import { Registry } from "./pages/Registry.tsx";
import { Config } from "./pages/Config.tsx";
import { Exports } from "./pages/Exports.tsx";
import { Generator } from "./pages/Generator.tsx";
import { OAuthConsent } from "./pages/OAuthConsent.tsx";
import { GrantReview } from "./pages/Grants.tsx";
import { Status } from "./pages/Status.tsx";
import { Users } from "./pages/Users.tsx";

export type Tab = "approvals" | "grants" | "registry" | "status" | "audit" | "config" | "generator" | "exports" | "users" | "account";

interface TabSpec {
  title: string;
  // roles that may open the tab; empty means any signed-in user.
  roles: Role[];
}

// Tabs and the roles that may open them; navigation shows only what the
// signed-in user can use, and a hash for any other tab falls back.
export const tabs: Record<Tab, TabSpec> = {
  approvals: { title: "审批中心", roles: ["approver", "break-glass"] },
  grants: { title: "提权审批", roles: ["approver"] },
  registry: { title: "工具市场", roles: [] },
  status: { title: "运行观测", roles: ["admin", "auditor"] },
  audit: { title: "审计检索", roles: ["admin", "auditor"] },
  config: { title: "配置概览", roles: ["admin", "auditor"] },
  generator: { title: "YAML 生成", roles: ["admin"] },
  exports: { title: "工具版本审核", roles: ["approver"] },
  users: { title: "账户管理", roles: ["admin"] },
  account: { title: "我的账号", roles: [] },
};

const navGroups: { label: string; items: { tab: Tab; label: string; icon: ReactNode }[] }[] = [
  {
    label: "审批",
    items: [{ tab: "approvals", label: "审批中心", icon: <><circle cx="12" cy="12" r="9" /><path d="m8.5 12 2.5 2.5 4.5-5" /></> }],
  },
  {
    label: "观测",
    items: [
      { tab: "status", label: "运行观测", icon: <path d="M3 12h4l3-8 4 16 3-8h4" /> },
      { tab: "audit", label: "审计检索", icon: <><circle cx="11" cy="11" r="7" /><path d="m20 20-4-4" /></> },
    ],
  },
  {
    label: "管理",
    items: [
      {
        tab: "config",
        label: "配置",
        icon: <><path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12" /><circle cx="16" cy="6" r="2" /><circle cx="10" cy="12" r="2" /><circle cx="18" cy="18" r="2" /></>,
      },
      { tab: "registry", label: "工具", icon: <><path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z" /><path d="m9 12 2 2 4-4" /></> },
      {
        tab: "users",
        label: "用户",
        icon: <path d="M9 11.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM2.5 20c1.2-3.4 3.7-5 6.5-5s5.3 1.6 6.5 5M16 4.5a3.5 3.5 0 0 1 0 7M18 15c1.8.6 3 2.2 3.5 5" />,
      },
    ],
  },
];

const navPrefetch: Partial<Record<Tab, string[]>> = {
  approvals: ["/approvals?limit=200"],
  status: ["/admin/status"],
  audit: ["/admin/audit?limit=50"],
  config: ["/admin/snapshot"],
  registry: ["/registry"],
  users: ["/admin/users", "/admin/tokens"],
};

function prefetchTab(tab: Tab) {
  for (const path of navPrefetch[tab] ?? []) prefetch(path);
}

// Hash routing: #/approvals. The hash never reaches the server.
function subscribeHash(notify: () => void) {
  window.addEventListener("hashchange", notify);
  return () => window.removeEventListener("hashchange", notify);
}
function useHashTab(): Tab | "" {
  const hash = useSyncExternalStore(subscribeHash, () => window.location.hash);
  const name = hash.replace(/^#\/?/, "");
  return name in tabs ? (name as Tab) : "";
}
export function go(tab: Tab) {
  window.location.hash = "/" + tab;
}

// pendingPlanKey keeps a deep-linked plan across a sign-in round trip.
export const pendingPlanKey = "pending-plan";

export function App() {
  const { state } = useSession();
  // Capture ?plan=<id> before anything else and drop it from the address.
  useEffect(() => {
    const linked = planFromSearch(window.location.search);
    if (!linked) return;
    sessionStorage.setItem(pendingPlanKey, linked);
    history.replaceState(null, "", window.location.pathname + searchWithoutPlan(window.location.search) + "#/approvals");
  }, []);
  // Nothing renders until the session is known: no flash of the console
  // for a signed-out visitor and no flash of sign-in for a signed-in one.
  if (state.status === "loading") return <div className="boot" aria-busy="true" />;
  if (state.status === "signed-out") return <SignIn pending={state.pending} />;
  // An MCP client's authorization request: consent after sign-in.
  if (isConsentHash(window.location.hash)) return <OAuthConsent />;
  return <Console />;
}

function Console() {
  const me = useMe();
  const { hasRole } = useSession();
  const allowed = useCallback((t: Tab) => tabs[t].roles.length === 0 || hasRole(...tabs[t].roles), [hasRole]);
  const hashTab = useHashTab();
  const fallback: Tab = allowed("approvals") ? "approvals" : allowed("status") ? "status" : "registry";
  const tab: Tab = hashTab && allowed(hashTab) ? hashTab : fallback;
  useEffect(() => {
    if (hashTab !== tab) history.replaceState(null, "", "#/" + tab);
  }, [hashTab, tab]);
  const [search, setSearch] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const counts = usePendingCounts(allowed("approvals"), allowed("exports"));

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchRef.current?.focus();
        searchRef.current?.select();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const navTab: Tab = tab === "grants" ? "approvals" : tab === "generator" ? "config" : tab === "exports" ? "registry" : tab;
  return (
    <>
      <aside className="sidebar">
        <div className="brand">
          <Logo />
          <div className="brand-name">airlock</div>
        </div>
        <nav aria-label="控制台" className="nav">
          {navGroups.map((group) => {
            const items = group.items.filter((i) => allowed(i.tab));
            if (!items.length) return null;
            return (
              <div key={group.label} className="nav-group">
                <span className="nav-label" aria-hidden="true">
                  {group.label}
                </span>
                {items.map((item) => (
                  <button
                    key={item.tab}
                    type="button"
                    className={item.tab === navTab ? "active" : ""}
                    aria-current={item.tab === navTab ? "page" : undefined}
                    onMouseEnter={() => prefetchTab(item.tab)}
                    onFocus={() => prefetchTab(item.tab)}
                    onClick={() => go(item.tab)}
                  >
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      {item.icon}
                    </svg>
                    <span>{item.label}</span>
                    {item.tab === "approvals" && counts.plans > 0 && <span className="nav-count">{counts.plans}</span>}
                    {item.tab === "registry" && counts.exports > 0 && <span className="nav-count">{counts.exports}</span>}
                  </button>
                ))}
              </div>
            );
          })}
        </nav>
        {hasRole("admin", "auditor") && <GatewayCard />}
      </aside>
      <div className="shell">
        <header className="topbar">
          <div className="crumbs">
            <span className="crumb-muted">airlock</span>
            <span className="crumb-sep">/</span>
            <span>{tabs[tab].title}</span>
          </div>
          {allowed("approvals") && (
            <label className="search">
              <Icon d={icons.search} />
              <input
                ref={searchRef}
                type="search"
                placeholder="搜索计划、工具、发起人、traceId…"
                aria-label="搜索计划"
                autoComplete="off"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  if (tab !== "approvals") go("approvals");
                }}
              />
              <kbd>{/Mac|iPhone|iPad/.test(navigator.userAgent) ? "⌘K" : "Ctrl K"}</kbd>
            </label>
          )}
          <div className="topbar-actions">
            <UserMenu subject={me.subject} roles={me.roles ?? []} />
          </div>
        </header>
        <main>
          {(tab === "approvals" || tab === "grants") && (
            <ApprovalsSwitch tab={tab} canReviewGrants={allowed("grants")} search={search} onPlans={counts.setPlans} />
          )}
          {(tab === "registry" || tab === "exports") && (
            <ToolsSwitch tab={tab} canReview={allowed("exports")} onPending={counts.setExports} />
          )}
          {tab === "status" && <Status />}
          {tab === "audit" && <Audit />}
          {(tab === "config" || tab === "generator") && <ConfigSwitch tab={tab} />}
          {tab === "account" && <Account />}
          {tab === "users" && <Users />}
        </main>
      </div>
    </>
  );
}

function ApprovalsSwitch({
  tab,
  canReviewGrants,
  search,
  onPlans,
}: {
  tab: "approvals" | "grants";
  canReviewGrants: boolean;
  search: string;
  onPlans: (plans: Plan[]) => void;
}) {
  if (!canReviewGrants) {
    return <Approvals search={search} onPlans={onPlans} />;
  }
  const toggle = (
    <div className="segmented account-switch config-switch" role="tablist" aria-label="审批">
      <button type="button" role="tab" aria-selected={tab === "approvals"} className={tab === "approvals" ? "on" : ""} onClick={() => go("approvals")}>
        变更审批
      </button>
      <button type="button" role="tab" aria-selected={tab === "grants"} className={tab === "grants" ? "on" : ""} onClick={() => go("grants")}>
        提权审批
      </button>
    </div>
  );
  return tab === "approvals" ? <Approvals search={search} onPlans={onPlans} toggle={toggle} /> : <GrantReview toggle={toggle} />;
}

function ToolsSwitch({ tab, canReview, onPending }: { tab: "registry" | "exports"; canReview: boolean; onPending: (n: number) => void }) {
  if (!canReview) {
    return <Registry />;
  }
  const toggle = (
    <div className="segmented account-switch config-switch" role="tablist" aria-label="工具">
      <button type="button" role="tab" aria-selected={tab === "registry"} className={tab === "registry" ? "on" : ""} onClick={() => go("registry")}>
        工具市场
      </button>
      <button type="button" role="tab" aria-selected={tab === "exports"} className={tab === "exports" ? "on" : ""} onClick={() => go("exports")}>
        版本审核
      </button>
    </div>
  );
  return tab === "registry" ? <Registry toggle={toggle} /> : <Exports onPending={onPending} toggle={toggle} />;
}

function ConfigSwitch({ tab }: { tab: "config" | "generator" }) {
  const toggle = (
    <div className="segmented account-switch config-switch" role="tablist" aria-label="配置">
      <button type="button" role="tab" aria-selected={tab === "config"} className={tab === "config" ? "on" : ""} onClick={() => go("config")}>
        配置概览
      </button>
      <button type="button" role="tab" aria-selected={tab === "generator"} className={tab === "generator" ? "on" : ""} onClick={() => go("generator")}>
        YAML 生成
      </button>
    </div>
  );
  return tab === "config" ? <Config toggle={toggle} /> : <Generator toggle={toggle} />;
}

// usePendingCounts keeps the sidebar badges: plans waiting for approval and
// tool versions waiting for review, polled every 30 s while visible.
function usePendingCounts(plansAllowed: boolean, exportsAllowed: boolean) {
  const [plans, setPlanCount] = useState(0);
  const [exports, setExports] = useState(0);
  const load = useCallback(() => {
    if (plansAllowed) {
      get<{ plans?: Plan[] }>("/approvals?state=planned&limit=200")
        .then((d) => setPlanCount((d.plans ?? []).length))
        .catch(() => undefined);
    }
    if (exportsAllowed) {
      get<{ reviews?: ToolReview[] }>("/exports?state=pending")
        .then((d) => setExports((d.reviews ?? []).length))
        .catch(() => undefined);
    }
  }, [plansAllowed, exportsAllowed]);
  useEffect(load, [load]);
  useInterval(load, 30000);
  const setPlans = useCallback((list: Plan[]) => setPlanCount(list.filter((p) => p.state === "planned").length), []);
  return { plans, exports, setPlans, setExports };
}

function UserMenu({ subject, roles }: { subject: string; roles: string[] }) {
  const [open, setOpen] = useState(false);
  const { guard } = useFeedback();
  const wrap = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("click", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("click", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);
  const logout = () =>
    guard(async () => {
      await post("/ui/auth/logout").catch(() => undefined);
      clearCache();
      location.reload();
    });
  return (
    <div id="me" ref={wrap}>
      <button type="button" className="user-chip" aria-haspopup="menu" aria-expanded={open} title={roles.join(" · ")} onClick={() => setOpen(!open)}>
        <Avatar name={subject} />
        <span className="user-text">
          <b>{subject}</b>
        </span>
        <Icon d={icons.chevronDown} className="chev" />
      </button>
      {open && (
        <div className="me-menu" role="menu">
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              go("account");
            }}
          >
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="12" cy="8" r="4" />
              <path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6" />
            </svg>
            我的账号
          </button>
          <div className="me-sep" role="separator" />
          <button type="button" role="menuitem" className="me-danger" onClick={() => void logout()}>
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 16l-4-4 4-4M6 12h10" />
            </svg>
            退出登录
          </button>
        </div>
      )}
    </div>
  );
}

// GatewayCard summarizes upstream health in the sidebar (admins only).
function GatewayCard() {
  const [status, setStatus] = useState<GatewayStatus | null>(null);
  const [denied, setDenied] = useState(false);
  const load = useCallback(() => {
    if (denied) return;
    get<GatewayStatus>("/admin/status")
      .then(setStatus)
      .catch(() => {
        setDenied(true);
        setStatus(null);
      });
  }, [denied]);
  useEffect(load, [load]);
  useInterval(load, 30000, !denied);
  const ups = status?.upstreams ?? [];
  const ok = ups.filter((u) => u.healthy && !u.driftPaused).length;
  const [cls, text] = !status
    ? ["unknown", "未连接"]
    : !ups.length || ok === ups.length
      ? ["", "运行中"]
      : ok === 0
        ? ["down", "异常"]
        : ["degraded", "降级"];
  const versions = status
    ? "配置 " + (status.configVersion || "—") + "\n策略 " + (status.policyVersion || "—") + (status.loaded ? "\n加载于 " + fmtTime(status.loaded) : "")
    : "";
  return (
    <button className="gw-card" type="button" title="查看运行观测" onClick={() => go("status")}>
      <span className="gw-top">
        <span>网关状态</span>
        <span className={"live " + cls}>
          <i />
          <span>{text}</span>
        </span>
      </span>
      <span className="gw-bars" aria-hidden="true">
        {ups.map((u) => (
          <i
            key={u.name}
            className={!u.healthy ? "bad" : u.driftPaused ? "paused" : ""}
            title={u.name + (u.healthy ? (u.driftPaused ? " · 漂移暂停" : " · 正常") : " · 异常")}
          />
        ))}
      </span>
      <span className="gw-meta">
        <span title={versions}>
          {status ? (
            <>
              <b>
                {ok}/{ups.length}
              </b>{" "}
              上游正常
            </>
          ) : (
            "状态不可用"
          )}
        </span>
      </span>
    </button>
  );
}
