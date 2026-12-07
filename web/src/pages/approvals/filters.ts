
import type { Plan } from "../../lib/types.ts";

export type Filter = "planned" | "approved" | "executing" | "succeeded" | "failed" | "closed" | "";

export const filters: Record<Filter, (p: Plan) => boolean> = {
  planned: (p) => p.state === "planned",
  approved: (p) => p.state === "approved",
  executing: (p) => p.state === "executing",
  succeeded: (p) => p.state === "succeeded",
  failed: (p) => p.state === "failed" || p.state === "unknown",
  closed: (p) => p.state === "rejected" || p.state === "expired",
  "": () => true,
};

export const filterLabels: [Filter, string][] = [
  ["planned", "待审批"],
  ["approved", "已批准"],
  ["executing", "执行中"],
  ["succeeded", "已成功"],
  ["failed", "失败 / 待对账"],
  ["closed", "已拒绝 / 过期"],
  ["", "全部"],
];
