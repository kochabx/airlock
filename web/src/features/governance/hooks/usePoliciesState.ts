import { useState } from "react";
import type { CustomPolicyRecord } from "@/features/governance/governance.ts";
import {
	useDeletePolicyMutation,
	usePoliciesQuery,
	useSavePolicyMutation,
} from "@/features/governance/queries.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export function usePoliciesState(enabled = true) {
	const { notify, fail, askTOTP } = useFeedback();
	const policiesQ = usePoliciesQuery(enabled);
	const savePolicyMut = useSavePolicyMutation();
	const deletePolicyMut = useDeletePolicyMutation();

	const [polDraft, setPolDraft] = useState<CustomPolicyRecord>({
		name: "",
		rego: 'package airlock.custom.rule\nimport rego.v1\ndefault decision := {"decision": "allow", "reasons": [], "obligations": {}}\n',
		testRego: "",
		mode: "shadow",
		enabled: true,
	});
	const policies = policiesQ.data ?? [];

	const savePolicy = async () => {
		const name = polDraft.name.trim();
		if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(name) || !polDraft.rego.trim()) {
			fail(new Error("请输入有效的策略名称和 Rego 源码"));
			return;
		}
		const saved = await askTOTP(
			"保存自定义策略",
			"请输入管理员 TOTP 验证码",
			(code) =>
				savePolicyMut.mutateAsync({
					name,
					rec: { ...polDraft, name },
					totp: code,
				}),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!saved || typeof saved !== "object") return;
		setPolDraft((cur) => (cur === polDraft ? saved : cur));
		notify(
			`策略 ${saved.name} 编译测试通过并已保存（v${saved.version}），后台同步中`,
		);
	};

	const deletePolicy = (name: string) =>
		void askTOTP(
			"删除策略",
			`请输入管理员 TOTP 验证码以删除「${name}」`,
			(code) => deletePolicyMut.mutateAsync({ name, totp: code }),
			"删除",
		).catch((err) => fail(err));

	const saving = savePolicyMut.isPending || deletePolicyMut.isPending;

	return {
		policies,
		polDraft,
		setPolDraft,
		savePolicy,
		deletePolicy,
		busy: policiesQ.isFetching || saving,
		saving,
	};
}
