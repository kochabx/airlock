import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { pendingPlanKey } from "../App.tsx";
import { useFeedback } from "../components/feedback.tsx";
import { Avatar, Badge, Icon, icons, OTPInput, Tooltip, useShake } from "../components/ui.tsx";
import { get, peek, post } from "../lib/api.ts";
import { dryRunClass } from "../lib/diff.ts";
import { byNewest, fmtClock, fmtDuration, fmtTime, label, shortID, tone } from "../lib/format.ts";
import { useBusy, useInterval, useNow } from "../lib/hooks.ts";
import { useMe, useSession } from "../lib/session.tsx";
import type { Plan } from "../lib/types.ts";

// Approvals. One list call (all states, newest 200) feeds the stat cards,
// the filter counts and the rows; filtering and search are local.

const day = 24 * 3600 * 1000;

type Filter = "planned" | "approved" | "executing" | "succeeded" | "failed" | "closed" | "";

const filters: Record<Filter, (p: Plan) => boolean> = {
  planned: (p) => p.state === "planned",
  approved: (p) => p.state === "approved",
  executing: (p) => p.state === "executing",
  succeeded: (p) => p.state === "succeeded",
  failed: (p) => p.state === "failed" || p.state === "unknown",
  closed: (p) => p.state === "rejected" || p.state === "expired",
  "": () => true,
};

const filterLabels: [Filter, string][] = [
  ["planned", "待审批"],
  ["approved", "已批准"],
  ["executing", "执行中"],
  ["succeeded", "已成功"],
  ["failed", "失败 / 待对账"],
  ["closed", "已拒绝 / 过期"],
  ["", "全部"],
];

function startOfDay(t: number): number {
  const d = new Date(t);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

// decidedAt is when the plan reached its quorum: the last approval.
function decidedAt(p: Plan): number {
  const at = (p.approvals ?? []).map((a) => Date.parse(a.at)).filter((t) => !isNaN(t));
  return at.length ? Math.max(...at) : NaN;
}

// series buckets values over the last 7 days (oldest first).
function series(items: Plan[], when: (p: Plan) => number, value?: (p: Plan) => number): number[][] {
  const today = startOfDay(Date.now());
  const out: number[][] = Array.from({ length: 7 }, () => []);
  for (const it of items) {
    const t = when(it);
    if (isNaN(t)) continue;
    const i = 6 - Math.floor((today - startOfDay(t)) / day);
    if (i >= 0 && i < 7) out[i].push(value ? value(it) : 1);
  }
  return out;
}
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);

function Spark({ values }: { values: number[] }) {
  const max = Math.max(...values, 1);
  const pts = values.map((v, i) => [Math.round((i / (values.length - 1)) * 920) / 10, Math.round((30 - (v / max) * 26) * 10) / 10]);
  const line = "M" + pts.map((p) => p.join(" ")).join(" L");
  const last = pts[pts.length - 1];
  return (
    <svg className="spark" viewBox="0 0 92 34" preserveAspectRatio="none" aria-hidden="true">
      <path className="spark-area" d={line + " L92 34 L0 34Z"} />
      <path className="spark-line" d={line} />
      <circle className="spark-dot" cx={last[0]} cy={last[1]} r="3" />
    </svg>
  );
}

function Stat({ kind, title, value, hint, spark, icon, hot }: { kind: string; title: string; value: string; hint: string; spark: number[]; icon: string; hot?: boolean }) {
  return (
    <div className={"stat stat-" + kind + (hot ? " hot" : "")}>
      <Tooltip content={hint}>
        <div className="stat-label">
          <span className="stat-icon">
            <Icon d={icon} />
          </span>
          {title}
        </div>
      </Tooltip>
      <div className="stat-value">
        <span>{value}</span>
      </div>
      <Spark values={spark} />
    </div>
  );
}

function Stats({ plans }: { plans: Plan[] }) {
  const now = Date.now();
  const today = startOfDay(now);
  const pending = plans.filter(filters.planned);
  const soonest = Math.min(...pending.map((p) => Date.parse(p.expires)).filter((t) => !isNaN(t)));
  const decided = plans.filter((p) => !isNaN(decidedAt(p)));
  const approvedDays = series(decided, decidedAt).map((d) => d.length);
  const delta = approvedDays[5] ? Math.round(((approvedDays[6] - approvedDays[5]) / approvedDays[5]) * 100) : null;
  const latency = series(decided, decidedAt, (p) => decidedAt(p) - Date.parse(p.created));
  const all = latency.flat().filter((v) => v >= 0);
  const avg = all.length ? sum(all) / all.length : 0;
  const closed = plans.filter(filters.closed);
  const closedDays = series(closed, (p) => Date.parse(p.created));
  const todayClosed = closedDays[6].length;
  const rejected = closed.filter((p) => p.state === "rejected" && Date.parse(p.created) >= today).length;
  return (
    <div className="stats">
      <Stat
        kind="warning"
        hot={pending.length > 0}
        title="待审批"
        icon="M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 7v5l3 2"
        value={String(pending.length)}
        hint={pending.length ? (isFinite(soonest) ? "最早 " + fmtDuration(soonest - now) + "后过期" : "") : "队列已清空"}
        spark={series(plans, (p) => Date.parse(p.created)).map((d) => d.length)}
      />
      <Stat
        kind="success"
        title="今日已批准"
        icon={icons.check}
        value={String(approvedDays[6])}
        hint={delta === null ? "昨日 0" : (delta >= 0 ? "↑ " : "↓ ") + Math.abs(delta) + "% 较昨日"}
        spark={approvedDays}
      />
      <Stat
        kind="info"
        title="平均审批耗时（7 天）"
        icon="M3 12h4l3-8 4 16 3-8h4"
        value={fmtDuration(avg)}
        hint={all.length ? "近 7 天 " + all.length + " 个计划" : "近 7 天没有审批"}
        spark={latency.map((d) => (d.length ? sum(d) / d.length : 0))}
      />
      <Stat
        kind="danger"
        title="今日拒绝 / 过期"
        icon="M12 3 2 20h20L12 3ZM12 10v4M12 17h0"
        value={String(todayClosed)}
        hint={todayClosed ? "拒绝 " + rejected + " · 过期 " + (todayClosed - rejected) : "今日无"}
        spark={closedDays.map((d) => d.length)}
      />
    </div>
  );
}

const toolIcons: [RegExp, string][] = [
  [/^(k8s|kube)/, "M12 2 3 7v10l9 5 9-5V7l-9-5ZM3 7l9 5 9-5M12 12v10"],
  [/^(db|sql|pg|mysql)/, "M4 6c0 1.7 3.6 3 8 3s8-1.3 8-3-3.6-3-8-3-8 1.3-8 3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
  [/^(git|repo)/, "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM18 9a9 9 0 0 1-9 9"],
];

function PlanIcon({ plan, large }: { plan: Plan; large?: boolean }) {
  const found = toolIcons.find(([re]) => re.test(plan.tool || ""));
  const t = plan.breakGlass ? "danger" : tone(plan.state);
  return (
    <span className={"risk " + t + (large ? " risk-lg" : "")}>
      <Icon d={found ? found[1] : icons.bolt} />
    </span>
  );
}

function Quorum({ plan }: { plan: Plan }) {
  const approvals = plan.approvals ?? [];
  const quorum = Math.max(plan.quorum || 1, approvals.length);
  return (
    <span className="quorum">
      <span className="faces">
        {approvals.map((a) => (
          <Avatar key={a.subject} name={a.subject} />
        ))}
        {Array.from({ length: Math.max(0, Math.min(quorum, 4) - approvals.length) }, (_, i) => (
          <Avatar key={"empty" + i} name="" empty />
        ))}
      </span>
      <span>
        {approvals.length} / {plan.quorum || 1}
      </span>
    </span>
  );
}

function ratioLeft(plan: Plan, now: number): [number, number, string] {
  const created = Date.parse(plan.created);
  const ends = Date.parse(plan.expires);
  const left = ends - now;
  const ratio = Math.max(0, Math.min(1, left / Math.max(1, ends - created)));
  return [left, ratio, ratio < 0.2 ? "low" : ratio < 0.5 ? "mid" : ""];
}

function Expiry({ plan, now }: { plan: Plan; now: number }) {
  if (plan.state !== "planned" || isNaN(Date.parse(plan.expires))) {
    return (
      <span className="expiry">
        <span>{fmtTime(plan.created)}</span>
      </span>
    );
  }
  const [left, ratio, level] = ratioLeft(plan, now);
  return (
    <span className="expiry">
      <span>{left > 0 ? fmtDuration(left) + "后过期" : "已过期"}</span>
      <span className="bar">
        <i className={level} style={{ transform: "scaleX(" + ratio.toFixed(4) + ")" }} />
      </span>
    </span>
  );
}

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
  const [loading, setLoading] = useState(false);
  const q = search.trim().toLowerCase();

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<{ plans?: Plan[] }>("/approvals?limit=200");
      const sorted = byNewest(data.plans ?? [], (p) => p.created);
      setPlans(sorted);
      onPlans(sorted);
    } finally {
      setLoading(false);
    }
  }, [onPlans]);
  useEffect(() => {
    void guard(load);
  }, [guard, load]);
  useInterval(() => void load().catch(() => undefined), 30000);

  const open = useCallback(
    async (id: string) => {
      const plan = await get<Plan>("/approvals/" + encodeURIComponent(id));
      setSelected(plan);
      return plan;
    },
    [],
  );

  // Deep link: /ui/?plan=<id> from a notification, kept across sign-in.
  useEffect(() => {
    const id = sessionStorage.getItem(pendingPlanKey);
    if (!id || state.status !== "active") return;
    sessionStorage.removeItem(pendingPlanKey);
    open(id)
      .then((plan) => {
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
        <div className="plan-list" role="list">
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
              role="listitem"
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
            await open(id);
            await load();
          }}
        />
      )}
    </section>
  );
}

function Timeline({ plan }: { plan: Plan }) {
  const steps: [string, string, string?][] = [];
  steps.push(["done", "Agent 创建计划", fmtTime(plan.created) + (plan.traceId ? " · trace " + shortID(plan.traceId) : "")]);
  const roles = (plan.approverRoles ?? []).join(", ");
  steps.push(["done", "策略要求审批：会签 " + (plan.quorum || 1) + " 人" + (roles ? "（" + roles + "）" : ""), plan.policyVersion ? "policy " + plan.policyVersion : ""]);
  for (const a of plan.approvals ?? []) steps.push(["done", a.subject + " 已同意", fmtTime(a.at)]);
  if (plan.breakGlass) steps.push(["bad", "破窗执行", plan.breakGlassReason || ""]);
  const n = (plan.approvals ?? []).length;
  const exec = plan.executionId ? "execution " + shortID(plan.executionId) : "";
  const last: Record<string, [string, string, string]> = {
    planned: ["now", "等待审批人", n + " / " + (plan.quorum || 1)],
    approved: ["now", "已批准，等待执行", ""],
    executing: ["now", "执行中", exec],
    unknown: ["now", "执行结果待对账", exec],
    succeeded: ["done", "执行成功", exec],
    failed: ["bad", "执行失败", ""],
    rejected: ["bad", "已拒绝", ""],
    expired: ["bad", "已过期", fmtTime(plan.expires)],
  };
  if (last[plan.state]) steps.push(last[plan.state]);
  if (plan.state === "planned" || plan.state === "approved") steps.push(["todo", "执行并回写结果"]);
  return (
    <ol className="timeline">
      {steps.map(([cls, text, detail], i) => (
        <li key={i} className={cls}>
          <i />
          <Tooltip content={detail || undefined}>
            <span>{text}</span>
          </Tooltip>
        </li>
      ))}
    </ol>
  );
}

type Mode = "review" | "break-glass" | "resolve";

function PlanDrawer({ plan, onClose, onChanged }: { plan: Plan; onClose: () => void; onChanged: (id: string) => Promise<void> }) {
  const me = useMe();
  const { hasRole } = useSession();
  const { guard, notify } = useFeedback();
  const [busy, run] = useBusy();
  const [code, setCode] = useState("");
  const [reason, setReason] = useState("");
  const [otpKey, setOTPKey] = useState(0);
  const [shake, replay] = useShake();
  const [mode, setMode] = useState<Mode>("review");
  const [resolveState, setResolveState] = useState<"succeeded" | "failed">("succeeded");
  const [executionId, setExecutionId] = useState(plan.executionId ?? "");
  const returnFocus = useRef<Element | null>(null);
  const planned = plan.state === "planned";
  const canBreakGlass = planned && hasRole("break-glass") && plan.owner !== me.subject;
  const canResolve = plan.state === "unknown" && hasRole("approver");
  const ringActive = planned && !isNaN(Date.parse(plan.expires));
  const now = useNow(1000, ringActive);

  useEffect(() => {
    setMode(plan.state === "unknown" ? "resolve" : "review");
    setCode("");
    setReason("");
    setExecutionId(plan.executionId ?? "");
    setOTPKey((k) => k + 1);
  }, [plan.id, plan.state, plan.executionId]);
  useEffect(() => {
    returnFocus.current = document.activeElement;
    document.body.classList.add("drawer-open");
    const esc = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !document.querySelector("dialog[open]")) onClose();
    };
    document.addEventListener("keydown", esc);
    return () => {
      document.body.classList.remove("drawer-open");
      document.removeEventListener("keydown", esc);
      (returnFocus.current as HTMLElement | null)?.focus?.({ preventScroll: true });
    };
  }, [onClose]);

  const totpOK = () => {
    if (code && !/^[0-9]{6}$/.test(code)) {
      replay();
      throw new Error("TOTP 必须是 6 位数字");
    }
  };
  const act = (action: "approve" | "reject" | "break-glass" | "resolve") =>
    run(() =>
      guard(async () => {
        const base = "/approvals/" + encodeURIComponent(plan.id);
        if (action === "resolve") {
          await post(base + "/resolve", { state: resolveState, ...(executionId.trim() ? { executionId: executionId.trim() } : {}) });
          notify("已记录执行结果：" + label(resolveState), "已对账 " + plan.tool);
          await onChanged(plan.id);
          return;
        }
        totpOK();
        const body: Record<string, string> = {};
        if (code) body.totp = code;
        if (reason.trim()) body.reason = reason.trim();
        if (action === "break-glass") {
          if (!body.reason) throw new Error("破窗执行必须填写理由");
          await post(base + "/break-glass", body);
          notify("计划已破窗放行，将立即执行；此操作已记入审计", "已破窗 " + plan.tool);
        } else {
          await post(base + (action === "reject" ? "/reject" : ""), body);
        }
        setCode("");
        setReason("");
        setOTPKey((k) => k + 1);
        await onChanged(plan.id);
        if (action === "break-glass") return;
        const fresh = await get<Plan>(base);
        const n = (fresh.approvals ?? []).length;
        const left = (fresh.quorum || 1) - n;
        notify(
          action === "reject"
            ? "计划已关闭，Agent 会收到拒绝结果"
            : left > 0
              ? "会签 " + n + " / " + fresh.quorum + " · 还需 " + left + " 名审批人"
              : "会签已满足，计划进入执行",
          (action === "reject" ? "已拒绝 " : "已同意 ") + plan.tool,
        );
      }),
    );

  const [left, ratio, level] = ratioLeft(plan, now);
  const dryRun = useMemo(() => String(plan.dryRun || "（无 Dry-Run 结果）").split("\n"), [plan.dryRun]);
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-labelledby="plan-tool">
        <div className="drawer-head">
          <PlanIcon plan={plan} large />
          <div className="drawer-title">
            <h2 id="plan-tool" className="mono">
              {plan.tool}
            </h2>
            <div className="drawer-meta">
              <Badge value={plan.state}>{(label(plan.state) || plan.state) + (plan.breakGlass ? " · 破窗" : "")}</Badge>
              <span className="mono dim">{plan.id}</span>
            </div>
          </div>
          {ringActive && (
            <Tooltip content="剩余有效期">
              <div className={"ring " + level}>
                <svg viewBox="0 0 58 58" aria-hidden="true">
                  <circle className="ring-track" cx="29" cy="29" r="25" />
                  <circle className="ring-arc" cx="29" cy="29" r="25" style={{ strokeDashoffset: String(157.08 * (1 - ratio)) }} />
                </svg>
                <b>{left > 0 ? fmtClock(left) : "过期"}</b>
              </div>
            </Tooltip>
          )}
          <button className="ghost icon-only" type="button" aria-label="关闭" onClick={onClose}>
            <Icon d={icons.close} />
          </button>
        </div>
        <div className="drawer-body">
          <dl className="kv">
            <div>
              <dt>发起人</dt>
              <dd>{plan.owner || "—"}</dd>
            </div>
            <div>
              <dt>会签</dt>
              <dd>
                {(plan.approvals ?? []).length} / {plan.quorum || 1}
                {(plan.approvals ?? []).length ? " · " + (plan.approvals ?? []).map((a) => a.subject).join(", ") : ""}
              </dd>
            </div>
            <div className="wide">
              <dt>影响范围</dt>
              <dd>{plan.impact || "—"}</dd>
            </div>
          </dl>
          <div>
            <h3 className="section-label">Dry-Run</h3>
            <pre className="code diff">
              {dryRun.map((line, i) => (
                <span key={i} className={dryRunClass(line)}>
                  {line || " "}
                </span>
              ))}
            </pre>
          </div>
          <div>
            <h3 className="section-label">进度</h3>
            <Timeline plan={plan} />
          </div>
          <details className="disclosure">
            <summary>完整计划（JSON）</summary>
            <pre className="code">{JSON.stringify(plan, null, 2)}</pre>
          </details>
        </div>
        {(planned || canResolve) && (
          <div className="drawer-foot">
            {planned && canBreakGlass && (
              <div className="segmented account-switch" role="tablist" aria-label="处理方式">
                <button type="button" role="tab" aria-selected={mode === "review"} className={mode === "review" ? "on" : ""} onClick={() => setMode("review")}>
                  会签审批
                </button>
                <button type="button" role="tab" aria-selected={mode === "break-glass"} className={mode === "break-glass" ? "on" : ""} onClick={() => setMode("break-glass")}>
                  紧急破窗
                </button>
              </div>
            )}
            {mode === "resolve" ? (
              <>
                <p className="callout warn">执行结果未知（下游超时或连接中断）。请到目标系统核实后记录真实结果，记入审计。</p>
                <div className="form-grid">
                  <label className="field">
                    执行结果{" "}
                    <span className="segmented account-switch" role="radiogroup" aria-label="执行结果">
                      {(["succeeded", "failed"] as const).map((s) => (
                        <button key={s} type="button" role="radio" aria-checked={resolveState === s} className={resolveState === s ? "on" : ""} onClick={() => setResolveState(s)}>
                          {label(s)}
                        </button>
                      ))}
                    </span>
                  </label>
                  <label className="field">
                    executionId <input maxLength={128} placeholder="目标系统的执行 ID（可选）" value={executionId} onChange={(e) => setExecutionId(e.target.value)} />
                  </label>
                </div>
                <div className="decision">
                  <button type="button" className="approve lg" disabled={busy} onClick={() => void act("resolve")}>
                    <Icon d={icons.check} />
                    <span>记录结果</span>
                  </button>
                </div>
              </>
            ) : (
              <>
                {mode === "break-glass" && (
                  <p className="callout warn">破窗跳过会签直接执行，只用于事故处置。理由与操作人会记入审计并通知审批人。</p>
                )}
                <div className="otp-head">
                  <span className="section-label">TOTP 验证码</span>
                </div>
                <OTPInput key={otpKey} className={shake.trim()} disabled={busy} onChange={setCode} onEnter={() => void act(mode === "break-glass" ? "break-glass" : "approve")} />
                <div className="decision">
                  <input
                    maxLength={500}
                    placeholder={mode === "break-glass" ? "破窗理由（必填，记入审计）" : "审批理由（可选，记入审计）"}
                    aria-label="理由"
                    value={reason}
                    disabled={busy}
                    onChange={(e) => setReason(e.target.value)}
                  />
                  {mode === "break-glass" ? (
                    <button type="button" className="danger lg" disabled={busy || !reason.trim()} onClick={() => void act("break-glass")}>
                      破窗执行
                    </button>
                  ) : (
                    <>
                      <button type="button" className="danger-outline lg" disabled={busy} onClick={() => void act("reject")}>
                        拒绝
                      </button>
                      <button type="button" className="approve lg" disabled={busy} onClick={() => void act("approve")}>
                        <Icon d={icons.check} />
                        <span>{busy ? "提交中…" : "同意"}</span>
                      </button>
                    </>
                  )}
                </div>
              </>
            )}
          </div>
        )}
      </aside>
    </>
  );
}
