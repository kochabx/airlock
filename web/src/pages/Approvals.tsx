import { useCallback, useEffect, useState, type ReactNode } from "react";
import { pendingPlanKey } from "../lib/deeplink.ts";
import { useFeedback } from "../components/feedback.tsx";
import { Badge, Icon, icons, Tooltip, } from "../components/ui.tsx";
import { get, peek, } from "../lib/api.ts";
import { byNewest, label, shortID, } from "../lib/format.ts";
import { useLatest, useNow, usePending } from "../lib/hooks.ts";
import { useSession } from "../lib/session.tsx";
import type { Plan } from "../lib/types.ts";
import { PlanDrawer } from "./approvals/PlanDrawer.tsx";
import { Expiry, PlanIcon, Quorum } from "./approvals/parts.tsx";
import { Stats } from "./approvals/Stats.tsx";
import { filterLabels, filters, type Filter } from "./approvals/filters.ts";

// Approvals. One list call (all states, newest 200) feeds the stat cards,
// the filter counts and the rows; filtering and search are local.

function matches(p: Plan, q: string): boolean {
  if (!q) return true;
  return [p.id, p.tool, p.owner, p.impact, p.traceId].some((v) => String(v || "").toLowerCase().includes(q));
}

export function Approvals({ search, onPlans, toggle }: { search: string; onPlans: (plans: Plan[]) => void; toggle?: ReactNode }) {
  const { guard, notify, fail } = useFeedback();
  const { state } = useSession();
  const [plans, setPlans] = useState<Plan[] | null>(() => {
    const cached = peek<{ plans?: Plan[] }>("/approvals?limit=200");
    return cached ? byNewest(cached.plans ?? [], (p) => p.created) : null;
  });
  const [filter, setFilter] = useState<Filter>("planned");
  const [selected, setSelected] = useState<Plan | null>(null);
  const q = search.trim().toLowerCase();

  // The list refreshes when the event stream reports a plan change; there
  // is no polling. Only the newest load or opened plan counts, so a slow
  // answer never replaces a newer one.
  const [loading, runLoad] = useLatest();
  const [, runOpen] = useLatest();
  const load = useCallback(
    () =>
      runLoad(async (signal) => {
        const data = await get<{ plans?: Plan[] }>("/approvals?limit=200", { signal });
        const sorted = byNewest(data.plans ?? [], (p) => p.created);
        setPlans(sorted);
        onPlans(sorted);
      }),
    [runLoad, onPlans],
  );
  useEffect(() => {
    void guard(load);
  }, [guard, load]);
  usePending("plans", () => void load().catch(() => undefined));

  const open = useCallback(
    (id: string) =>
      runOpen(async (signal) => {
        const plan = await get<Plan>("/approvals/" + encodeURIComponent(id), { signal });
        setSelected(plan);
        return plan;
      }),
    [runOpen],
  );

  // Deep link: /ui/?plan=<id> from a notification, kept across sign-in.
  useEffect(() => {
    const id = sessionStorage.getItem(pendingPlanKey);
    if (!id || state.status !== "active") return;
    sessionStorage.removeItem(pendingPlanKey);
    open(id)
      .then((plan) => {
        if (!plan) return;
        setFilter((Object.keys(filters) as Filter[]).find((k) => k && filters[k](plan)) ?? "");
        notify(plan.state === "planned" ? "请核对 Dry-Run 后填写 TOTP 审批" : "当前状态：" + (label(plan.state) || plan.state), "已定位计划 " + shortID(id));
      })
      .catch((err) => fail(new Error("无法打开计划 " + id + "：" + (err as Error).message)));
  }, [open, notify, fail, state.status]);

  const list = plans ?? [];
  const shown = list.filter(filters[filter]).filter((p) => matches(p, q));
  const hasExpiring = shown.some((p) => p.state === "planned");
  // Countdown bars tick only while some visible row has one.
  const now = useNow(1000, hasExpiring);

  return (
    <section className="tab">
      <div className="page-head reveal">
        <div>
          <h1>审批中心</h1>
          <p>核对写操作计划的 Dry-Run 和影响范围，同意后才会执行。</p>
        </div>
        {toggle && <div className="head-actions">{toggle}</div>}
      </div>
      <Stats plans={list} />
      <div className="panel reveal">
        <div className="panel-head">
          <div className="segmented" role="tablist" aria-label="计划状态">
            {filterLabels.map(([key, text]) => {
              const n = list.filter(filters[key]).length;
              return (
                <button
                  key={key || "all"}
                  type="button"
                  role="tab"
                  data-state={key}
                  aria-selected={filter === key}
                  className={filter === key ? "on" : ""}
                  onClick={() => setFilter(key)}
                >
                  {text}
                  <em>{key === "" || !n ? "" : n}</em>
                </button>
              );
            })}
          </div>
          <button id="load-plans" type="button" className={"secondary" + (loading ? " busy" : "")} onClick={() => void guard(load)}>
            <Icon d={icons.refresh} className="spin" />
            刷新
          </button>
        </div>
        <div className="plan-list">
          {plans === null &&
            [0, 1, 2].map((i) => (
              <div key={i} className="plan-row skeleton">
                <span className="sk block" />
                <span>
                  <span className="sk" />
                  <span className="sk short" />
                </span>
                <span className="sk" />
                <span className="sk short" />
                <span className="sk" />
                <span className="sk short" />
                <span />
              </div>
            ))}
          {shown.map((p) => (
            <button
              key={p.id}
              type="button"
              className={"plan-row" + (p.id === selected?.id ? " selected" : "")}
              onClick={() => void guard(() => open(p.id))}
            >
              <PlanIcon plan={p} />
              <span className="plan-main">
                <Tooltip content={(p.owner || "—") + " · " + p.id}>
                  <span className="plan-tool">{p.tool}</span>
                </Tooltip>
              </span>
              <span className="plan-impact">{p.impact || "—"}</span>
              <Quorum plan={p} />
              <Expiry plan={p} now={now} />
              <span>
                <Badge value={p.state} />
              </span>
              <Icon d={icons.chevronRight} className="chev" />
            </button>
          ))}
          {plans !== null && !shown.length && (
            <div className="plan-empty">
              <Icon d={q ? icons.search : icons.ok} />
              <b>{q ? "没有匹配“" + q + "”的计划" : filter === "planned" ? "暂无待审批的计划" : "没有该状态的计划"}</b>
              <span>{q ? "搜索覆盖工具、发起人、影响范围、计划 ID 与 traceId" : "新计划到达时会出现在这里"}</span>
            </div>
          )}
        </div>
      </div>
      {selected && (
        <PlanDrawer
          plan={selected}
          onClose={() => setSelected(null)}
          onChanged={async (id) => {
            const [fresh] = await Promise.all([open(id), load()]);
            return fresh;
          }}
        />
      )}
    </section>
  );
}
