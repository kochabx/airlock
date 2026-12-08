import type { ReactNode } from "react";
import { go, type Tab } from "../lib/tabs.ts";
import type { Grant } from "../lib/types.ts";
import { Approvals, Config, Exports, Generator, GrantReview, Registry } from "../pages/lazy.ts";
import { SegmentedSwitch } from "./SegmentedSwitch.tsx";

// Pages that share one navigation entry switch between their views with a
// segmented control in the page head.

function TabSwitch<T extends Tab>({
  label,
  tab,
  options,
}: {
  label: string;
  tab: T;
  options: { value: T; label: ReactNode; badge?: number | string; badgeTitle?: string }[];
}) {
  return <SegmentedSwitch label={label} value={tab} options={options} onChange={go} />;
}

export function ApprovalsSwitch({
  tab,
  canReviewGrants,
  search,
  plans,
  grants,
  plansAtLimit,
  onGrants,
}: {
  tab: "approvals" | "grants";
  canReviewGrants: boolean;
  search: string;
  plans: number;
  grants: number;
  plansAtLimit: boolean;
  onGrants: (grants: Grant[]) => void;
}) {
  if (!canReviewGrants) return <Approvals search={search} />;
  const plansBadge = plansAtLimit ? `${plans}+` : plans;
  const toggle = (
    <TabSwitch
      label="审批"
      tab={tab}
      options={[
        { value: "approvals", label: "变更审批", badge: plansBadge, badgeTitle: `${plansBadge} 个计划待审批` },
        { value: "grants", label: "提权审批", badge: grants, badgeTitle: `${grants} 个提权申请待批准` },
      ]}
    />
  );
  return tab === "approvals" ? <Approvals search={search} toggle={toggle} /> : <GrantReview toggle={toggle} onPending={onGrants} />;
}

export function ToolsSwitch({
  tab,
  canReview,
  pending,
  onPending,
}: {
  tab: "registry" | "exports";
  canReview: boolean;
  pending: number;
  onPending: (n: number) => void;
}) {
  if (!canReview) return <Registry />;
  const toggle = (
    <TabSwitch
      label="工具"
      tab={tab}
      options={[
        { value: "registry", label: "工具市场" },
        { value: "exports", label: "版本审核", badge: pending, badgeTitle: `${pending} 个工具版本待审核` },
      ]}
    />
  );
  return tab === "registry" ? <Registry toggle={toggle} /> : <Exports onPending={onPending} toggle={toggle} />;
}

// ConfigSwitch offers the YAML generator only to roles that may open it:
// an auditor reads the configuration but never sees the generator.
export function ConfigSwitch({ tab, canGenerate }: { tab: "config" | "generator"; canGenerate: boolean }) {
  if (!canGenerate) return <Config />;
  const toggle = (
    <TabSwitch
      label="配置"
      tab={tab}
      options={[
        { value: "config", label: "配置概览" },
        { value: "generator", label: "YAML 生成" },
      ]}
    />
  );
  return tab === "config" ? <Config toggle={toggle} /> : <Generator toggle={toggle} />;
}
