import { PlanIcon, ratioLeft } from "./parts.tsx";
import { useEffect, useMemo, useRef, useState, } from "react";
import { useFeedback } from "../../components/feedback.tsx";
import { Badge, Icon, icons, OTPInput, Tooltip, useShake } from "../../components/ui.tsx";
import { post } from "../../lib/api.ts";
import { dryRunClass } from "../../lib/diff.ts";
import { fmtClock, fmtTime, label, shortID, } from "../../lib/format.ts";
import { useBusy, useNow, } from "../../lib/hooks.ts";
import { useMe, useSession } from "../../lib/session.tsx";
import type { Plan } from "../../lib/types.ts";

export function Timeline({ plan }: { plan: Plan }) {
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
      {steps.map(([cls, text, detail]) => (
        <li key={`${cls}:${text}`} className={cls}>
          <i />
          <Tooltip content={detail || undefined}>
            <span>{text}</span>
          </Tooltip>
        </li>
      ))}
    </ol>
  );
}

export type Mode = "review" | "break-glass" | "resolve";

export function PlanDrawer({
  plan,
  onClose,
  onChanged,
}: {
  plan: Plan;
  onClose: () => void;
  // onChanged reloads the plan (and the list) after an action and returns
  // the fresh plan, so the drawer never fetches it a second time.
  onChanged: (id: string) => Promise<Plan | undefined>;
}) {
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
  const ringActive = planned && !Number.isNaN(Date.parse(plan.expires));
  const now = useNow(1000, ringActive);

  useEffect(() => {
    void plan.id;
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
        const fresh = await onChanged(plan.id);
        if (action === "break-glass" || !fresh) return;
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
  const dryRun = useMemo(
    () =>
      String(plan.dryRun || "（无 Dry-Run 结果）")
        .split("\n")
        .map((text, i) => ({ id: `dr-${i}`, text })),
    [plan.dryRun],
  );
  return (
    <>
      <button type="button" className="scrim" aria-label="关闭抽屉" tabIndex={-1} onClick={onClose} />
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
              {dryRun.map(({ id, text: line }) => (
                <span key={id} className={dryRunClass(line)}>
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
                  <div className="field">
                    执行结果{" "}
                    <fieldset className="segmented account-switch" aria-label="执行结果">
                      {(["succeeded", "failed"] as const).map((s) => (
                        <button key={s} type="button" aria-pressed={resolveState === s} className={resolveState === s ? "on" : ""} onClick={() => setResolveState(s)}>
                          {label(s)}
                        </button>
                      ))}
                    </fieldset>
                  </div>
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
