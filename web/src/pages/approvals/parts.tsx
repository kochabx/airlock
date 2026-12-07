
import { Avatar, Icon, icons, } from "../../components/ui.tsx";
import { fmtDuration, fmtTime, tone } from "../../lib/format.ts";
import type { Plan } from "../../lib/types.ts";

export const toolIcons: [RegExp, string][] = [
  [/^(k8s|kube)/, "M12 2 3 7v10l9 5 9-5V7l-9-5ZM3 7l9 5 9-5M12 12v10"],
  [/^(db|sql|pg|mysql)/, "M4 6c0 1.7 3.6 3 8 3s8-1.3 8-3-3.6-3-8-3-8 1.3-8 3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
  [/^(git|repo)/, "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM18 9a9 9 0 0 1-9 9"],
];

export function PlanIcon({ plan, large }: { plan: Plan; large?: boolean }) {
  const found = toolIcons.find(([re]) => re.test(plan.tool || ""));
  const t = plan.breakGlass ? "danger" : tone(plan.state);
  return (
    <span className={"risk " + t + (large ? " risk-lg" : "")}>
      <Icon d={found ? found[1] : icons.bolt} />
    </span>
  );
}

export function Quorum({ plan }: { plan: Plan }) {
  const approvals = plan.approvals ?? [];
  const quorum = Math.max(plan.quorum || 1, approvals.length);
  const emptySlots = Array.from({ length: Math.max(0, Math.min(quorum, 4) - approvals.length) }, (_, i) => `empty-${i}`);
  return (
    <span className="quorum">
      <span className="faces">
        {approvals.map((a) => (
          <Avatar key={a.subject} name={a.subject} />
        ))}
        {emptySlots.map((slot) => (
          <Avatar key={slot} name="" empty />
        ))}
      </span>
      <span>
        {approvals.length} / {plan.quorum || 1}
      </span>
    </span>
  );
}

export function ratioLeft(plan: Plan, now: number): [number, number, string] {
  const created = Date.parse(plan.created);
  const ends = Date.parse(plan.expires);
  const left = ends - now;
  const ratio = Math.max(0, Math.min(1, left / Math.max(1, ends - created)));
  return [left, ratio, ratio < 0.2 ? "low" : ratio < 0.5 ? "mid" : ""];
}

export function Expiry({ plan, now }: { plan: Plan; now: number }) {
  if (plan.state !== "planned" || Number.isNaN(Date.parse(plan.expires))) {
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
