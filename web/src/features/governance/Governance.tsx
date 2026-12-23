import { lazy, Suspense } from "react";
import {
	type GovernanceSection,
	nextGovKey,
	useGovernanceState,
} from "@/features/governance/useGovernanceState.ts";
import { SegmentedSwitch } from "@/shared/ui/SegmentedSwitch.tsx";
import { RefreshButton } from "@/shared/ui/ui.tsx";

const EgressPanel = lazy(() =>
	import("@/features/governance/EgressPanel.tsx").then((module) => ({
		default: module.EgressPanel,
	})),
);
const EgressRules = lazy(() =>
	import("@/features/governance/EgressRules.tsx").then((module) => ({
		default: module.EgressRules,
	})),
);
const ExtensionsPanel = lazy(() =>
	import("@/features/governance/ExtensionsPanel.tsx").then((module) => ({
		default: module.ExtensionsPanel,
	})),
);
const LimitsPanel = lazy(() =>
	import("@/features/governance/LimitsPanel.tsx").then((module) => ({
		default: module.LimitsPanel,
	})),
);
const NotifyPanel = lazy(() =>
	import("@/features/governance/NotifyPanel.tsx").then((module) => ({
		default: module.NotifyPanel,
	})),
);
const PoliciesPanel = lazy(() =>
	import("@/features/governance/PoliciesPanel.tsx").then((module) => ({
		default: module.PoliciesPanel,
	})),
);

const sections: { value: GovernanceSection; label: string }[] = [
	{ value: "egress", label: "出站脱敏" },
	{ value: "limits", label: "限流防护" },
	{ value: "notify", label: "审批通知" },
	{ value: "policies", label: "OPA 策略" },
	{ value: "extensions", label: "扩展路由" },
];

export function Governance({ readOnly = false }: { readOnly?: boolean }) {
	const g = useGovernanceState();

	return (
		<section className="tab">
			<div className="editorial-header">
				<div>
					<h1 className="editorial-title">运行治理</h1>
				</div>
				<RefreshButton
					busy={g.busy || g.saving || g.loadingExtensions}
					onClick={g.reloadCurrent}
				/>
			</div>

			<div className="gov-tabs">
				<SegmentedSwitch
					label="治理模块"
					value={g.section}
					options={sections}
					onChange={g.setSection}
				/>
			</div>

			<Suspense fallback={<div className="view-loading" aria-busy="true" />}>
				{g.section === "egress" && (
					<EgressPanel
						egress={g.egress.config}
						conflict={g.conflict}
						draftText={g.egressDraft?.text ?? null}
						setDraftText={g.updateEgressDraft}
						preview={
							g.preview?.draftKey === (g.egressDraft?.text ?? null)
								? g.preview
								: null
						}
						runPreview={g.runPreview}
						saveEgress={g.saveEgress}
						readOnly={readOnly}
						busy={!g.egressLoaded || g.busy || g.saving || g.previewing}
						rulesSlot={
							<EgressRules
								config={g.egress.config}
								version={g.egress.version}
								conflict={g.conflict}
								draftText={g.egressDraft?.text ?? null}
								setDraftText={g.updateEgressDraft}
								saveEgress={g.saveEgress}
								readOnly={readOnly}
								busy={!g.egressLoaded || g.busy || g.saving || g.previewing}
							/>
						}
					/>
				)}
				{g.section === "limits" && (
					<LimitsPanel
						limits={g.limits}
						setLimits={g.setLimits}
						saveLimits={g.saveLimits}
						readOnly={readOnly}
						busy={g.busy || g.saving}
					/>
				)}
				{g.section === "notify" && (
					<NotifyPanel
						notifyTargets={g.notifyTargets}
						setNotifyTargets={g.setNotifyTargets}
						nextKey={nextGovKey}
						notifyMsg={g.notifyMsg}
						setNotifyMsg={g.setNotifyMsg}
						saveNotify={g.saveNotify}
						sendNotifyTest={g.sendNotifyTest}
						readOnly={readOnly}
						busy={g.busy || g.saving}
						saving={g.saving}
					/>
				)}
				{g.section === "policies" && (
					<PoliciesPanel
						policies={g.policies}
						polDraft={g.polDraft}
						setPolDraft={g.setPolDraft}
						savePolicy={g.savePolicy}
						onDeletePolicy={g.deletePolicy}
						readOnly={readOnly}
						busy={g.busy || g.saving}
						saving={g.saving}
					/>
				)}
				{g.section === "extensions" && (
					<ExtensionsPanel
						extKind={g.extKind}
						setExtKind={g.setExtKind}
						extName={g.extName}
						setExtName={g.setExtName}
						extSpec={g.extSpec}
						setExtSpec={g.setExtSpec}
						extItems={g.extItems}
						saveExt={g.saveExt}
						onDeleteExt={g.deleteExt}
						readOnly={readOnly}
						busy={g.busy || g.saving}
						saving={g.saving}
					/>
				)}
			</Suspense>
		</section>
	);
}
