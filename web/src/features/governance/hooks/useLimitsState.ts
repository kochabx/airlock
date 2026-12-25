import { useState } from "react";
import type { LimitsConfig } from "@/features/governance/governance.ts";
import {
	useLimitsQuery,
	useSaveLimitsMutation,
} from "@/features/governance/queries.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export function useLimitsState(enabled = true) {
	const { fail, askTOTP } = useFeedback();
	const limitsQ = useLimitsQuery(enabled);
	const saveLimitsMut = useSaveLimitsMutation();
	const [limitsDraft, setLimitsDraft] = useState<LimitsConfig | null>(null);

	const limits = limitsDraft ?? limitsQ.data ?? {};
	const setLimits = (
		next: LimitsConfig | ((prev: LimitsConfig) => LimitsConfig),
	) => {
		setLimitsDraft((prev) =>
			typeof next === "function" ? next(prev ?? limitsQ.data ?? {}) : next,
		);
	};

	const saveLimits = async () => {
		if (
			Object.values(limits).some(
				(v) => typeof v === "number" && (!Number.isSafeInteger(v) || v < 0),
			) ||
			(limits.repeatFailureLimit ?? 0) > 100
		) {
			fail(new Error("限额必须为非负整数，连续失败阈值最多为 100"));
			return;
		}
		const saved = await askTOTP(
			"保存限流配置",
			"请输入管理员 TOTP 验证码",
			(code) => saveLimitsMut.mutateAsync({ cfg: limits, totp: code }),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (saved) setLimitsDraft(null);
	};

	return {
		limits,
		setLimits,
		saveLimits,
		busy: limitsQ.isFetching || saveLimitsMut.isPending,
	};
}
