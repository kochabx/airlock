import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import {
	type GovernanceSection,
	nextGovKey,
} from "@/features/governance/governance.ts";
import { useEgressState } from "@/features/governance/hooks/useEgressState.ts";
import { useExtensionsState } from "@/features/governance/hooks/useExtensionsState.ts";
import { useLimitsState } from "@/features/governance/hooks/useLimitsState.ts";
import { useNotifyState } from "@/features/governance/hooks/useNotifyState.ts";
import { usePoliciesState } from "@/features/governance/hooks/usePoliciesState.ts";
import { queryKeys } from "@/shared/query/client.ts";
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

function EgressSection({
	active,
	readOnly,
}: {
	active: boolean;
	readOnly: boolean;
}) {
	const g = useEgressState(active);
	return (
		<div hidden={!active}>
			<EgressPanel
				egress={g.egress.config}
				conflict={g.conflict}
				draftText={g.draftText}
				setDraftText={g.updateEgressDraft}
				preview={g.preview}
				runPreview={g.runPreview}
				saveEgress={g.saveEgress}
				readOnly={readOnly}
				busy={g.busy}
				rulesSlot={
					<EgressRules
						config={g.egress.config}
						version={g.egress.version}
						conflict={g.conflict}
						draftText={g.draftText}
						setDraftText={g.updateEgressDraft}
						saveEgress={g.saveEgress}
						readOnly={readOnly}
						busy={g.busy}
					/>
				}
			/>
		</div>
	);
}

function LimitsSection({
	active,
	readOnly,
}: {
	active: boolean;
	readOnly: boolean;
}) {
	const g = useLimitsState(active);
	return (
		<div hidden={!active}>
			<LimitsPanel
				limits={g.limits}
				setLimits={g.setLimits}
				saveLimits={g.saveLimits}
				readOnly={readOnly}
				busy={g.busy}
			/>
		</div>
	);
}

function NotifySection({
	active,
	readOnly,
}: {
	active: boolean;
	readOnly: boolean;
}) {
	const g = useNotifyState(active);
	return (
		<div hidden={!active}>
			<NotifyPanel
				notifyTargets={g.notifyTargets}
				setNotifyTargets={g.setNotifyTargets}
				nextKey={nextGovKey}
				notifyMsg={g.notifyMsg}
				setNotifyMsg={g.setNotifyMsg}
				saveNotify={g.saveNotify}
				sendNotifyTest={g.sendNotifyTest}
				readOnly={readOnly}
				busy={g.busy}
				saving={g.saving}
			/>
		</div>
	);
}

function PoliciesSection({
	active,
	readOnly,
}: {
	active: boolean;
	readOnly: boolean;
}) {
	const g = usePoliciesState(active);
	return (
		<div hidden={!active}>
			<PoliciesPanel
				policies={g.policies}
				polDraft={g.polDraft}
				setPolDraft={g.setPolDraft}
				savePolicy={g.savePolicy}
				onDeletePolicy={g.deletePolicy}
				readOnly={readOnly}
				busy={g.busy}
				saving={g.saving}
			/>
		</div>
	);
}

function ExtensionsSection({
	active,
	readOnly,
}: {
	active: boolean;
	readOnly: boolean;
}) {
	const g = useExtensionsState(active);
	return (
		<div hidden={!active}>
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
				busy={g.busy}
				saving={g.saving}
			/>
		</div>
	);
}

export function Governance({ readOnly = false }: { readOnly?: boolean }) {
	const queryClient = useQueryClient();
	const [section, setSection] = useState<GovernanceSection>("egress");
	const [visited, setVisited] = useState<Set<GovernanceSection>>(
		() => new Set(["egress"]),
	);
	const fetching = useIsFetching({ queryKey: queryKeys.governance }) > 0;

	const selectSection = (next: GovernanceSection) => {
		setSection(next);
		setVisited((prev) => {
			if (prev.has(next)) return prev;
			const updated = new Set(prev);
			updated.add(next);
			return updated;
		});
	};

	const reloadCurrent = () => {
		void queryClient.invalidateQueries({
			queryKey: [...queryKeys.governance, section],
		});
	};

	return (
		<section className="tab">
			<div className="editorial-header">
				<div>
					<h1 className="editorial-title">运行治理</h1>
				</div>
				<RefreshButton busy={fetching} onClick={reloadCurrent} />
			</div>

			<div className="gov-tabs">
				<SegmentedSwitch
					label="治理模块"
					value={section}
					options={sections}
					onChange={selectSection}
				/>
			</div>

			<Suspense fallback={<div className="view-loading" aria-busy="true" />}>
				{visited.has("egress") && (
					<EgressSection active={section === "egress"} readOnly={readOnly} />
				)}
				{visited.has("limits") && (
					<LimitsSection active={section === "limits"} readOnly={readOnly} />
				)}
				{visited.has("notify") && (
					<NotifySection active={section === "notify"} readOnly={readOnly} />
				)}
				{visited.has("policies") && (
					<PoliciesSection
						active={section === "policies"}
						readOnly={readOnly}
					/>
				)}
				{visited.has("extensions") && (
					<ExtensionsSection
						active={section === "extensions"}
						readOnly={readOnly}
					/>
				)}
			</Suspense>
		</section>
	);
}
