import type {
	DLPFinding,
	EgressConfig,
} from "@/features/governance/governance.ts";

type Profiles = NonNullable<EgressConfig["profiles"]>;

export const actionLabels = {
	redact: "脱敏替换",
	mask: "掩码",
	pseudonymize: "假名化",
	hash: "哈希",
	withhold: "扣留响应",
	audit: "仅审计",
} satisfies Record<DLPFinding["action"], string>;

const builtinThresholds: Record<string, number> = {
	standard: 0.75,
	strict: 0.55,
	maximum: 0.5,
};

export function profileNames(config: EgressConfig) {
	return [
		...new Set([
			...Object.keys(builtinThresholds),
			...Object.keys(config.profiles ?? {}),
		]),
	];
}

export function ruleAction(
	config: EgressConfig,
	builtinProfiles: Profiles | undefined,
	profileName: string,
	rule: { id: string; infoType: string; confidence?: number },
) {
	const profile = config.profiles?.[profileName];
	const baseline = builtinProfiles?.[profileName];
	const actions = { ...baseline?.actions, ...profile?.actions };
	const threshold = profile?.minConfidence ?? baseline?.minConfidence ?? 0;
	if (rule.confidence !== undefined && rule.confidence < threshold)
		return "低于置信度门槛";

	const action = [rule.id, rule.infoType, "*"]
		.filter((key) => Object.hasOwn(actions, key))
		.map((key) => actions[key])[0];
	if (action) return actionLabels[action.kind];
	return !builtinProfiles && Object.hasOwn(builtinThresholds, profileName)
		? "动作未知"
		: "无动作";
}

export function setRuleAction(
	config: EgressConfig,
	profileName: string,
	ruleID: string,
	kind: DLPFinding["action"] | "",
): EgressConfig {
	const profile = Object.hasOwn(config.profiles ?? {}, profileName)
		? config.profiles?.[profileName]
		: undefined;
	const previous = Object.hasOwn(profile?.actions ?? {}, ruleID)
		? profile?.actions[ruleID]
		: undefined;
	const actions = kind
		? {
				...profile?.actions,
				[ruleID]: previous?.kind === kind ? previous : { kind },
			}
		: { ...profile?.actions };
	if (!kind) delete actions[ruleID];
	return {
		...config,
		profiles: {
			...config.profiles,
			[profileName]: {
				minConfidence: Object.hasOwn(builtinThresholds, profileName)
					? builtinThresholds[profileName]
					: 0,
				...profile,
				actions,
			},
		},
	};
}
