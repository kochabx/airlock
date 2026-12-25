import { useState } from "react";
import type { ExtensionKind } from "@/features/governance/ExtensionsPanel.tsx";
import {
	useDeleteNamedMutation,
	useNamedExtensionsQuery,
	useSaveNamedMutation,
} from "@/features/governance/queries.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export function useExtensionsState(enabled = true) {
	const { fail, askTOTP } = useFeedback();
	const [extKind, setExtKind] = useState<ExtensionKind>("llm/routes");
	const extQ = useNamedExtensionsQuery(extKind, enabled);
	const saveExtMut = useSaveNamedMutation(extKind);
	const deleteExtMut = useDeleteNamedMutation(extKind);

	const [drafts, setDrafts] = useState<
		Partial<Record<ExtensionKind, { name: string; spec: string }>>
	>({});
	const extItems = extQ.data ?? [];
	const { name: extName, spec: extSpec } = drafts[extKind] ?? {
		name: "",
		spec: "{}",
	};
	const setExtName = (name: string) =>
		setDrafts((cur) => ({
			...cur,
			[extKind]: { spec: cur[extKind]?.spec ?? "{}", name },
		}));
	const setExtSpec = (spec: string) =>
		setDrafts((cur) => ({
			...cur,
			[extKind]: { name: cur[extKind]?.name ?? "", spec },
		}));

	const saveExt = async () => {
		const name = extName.trim();
		if (
			!name ||
			(extKind === "composites" &&
				!/^gateway\.composite\.[A-Za-z0-9_.-]+$/.test(name))
		) {
			fail(
				new Error(
					extKind === "composites"
						? "请输入有效的 gateway.composite.* 名称"
						: "请输入名称",
				),
			);
			return;
		}
		let spec: unknown;
		try {
			spec = JSON.parse(extSpec);
		} catch {
			fail(new Error("配置必须为有效的 JSON"));
			return;
		}
		if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
			fail(new Error("配置必须为 JSON 对象"));
			return;
		}
		const saved = await askTOTP(
			"保存扩展项",
			"请输入管理员 TOTP 验证码",
			(code) => saveExtMut.mutateAsync({ name, spec, totp: code }),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!saved || typeof saved !== "object") return;
		setExtName("");
	};

	const deleteExt = (name: string) =>
		void askTOTP(
			"删除扩展项",
			`请输入管理员 TOTP 验证码以删除「${name}」`,
			(code) => deleteExtMut.mutateAsync({ name, totp: code }),
			"删除",
		).catch((err) => fail(err));

	const saving = saveExtMut.isPending || deleteExtMut.isPending;

	return {
		extKind,
		setExtKind,
		extName,
		setExtName,
		extSpec,
		setExtSpec,
		extItems,
		saveExt,
		deleteExt,
		busy: extQ.isFetching || saving,
		saving,
	};
}
