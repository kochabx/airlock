import { useEffect, useState } from "react";
import {
	type NotifyDTO,
	nextGovKey,
} from "@/features/governance/governance.ts";
import type { KeyedNotifyDTO } from "@/features/governance/NotifyPanel.tsx";
import {
	useNotifyQuery,
	useSaveNotifyMutation,
	useTestNotifyMutation,
} from "@/features/governance/queries.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export function toNotifyPayload(targets: KeyedNotifyDTO[]): NotifyDTO[] {
	return targets.map(
		({
			_key: _,
			_mode: mode,
			id,
			type,
			url,
			urlEnv,
			hasUrl,
			secret,
			secretEnv,
			hasSecret,
			chatId,
			events,
		}) => {
			const base: NotifyDTO = {
				...(id ? { id } : {}),
				type: type === "feishu" ? "lark" : type,
				events,
			};
			if (mode === "store") {
				if (type === "slack") {
					return {
						...base,
						...(url?.trim() ? { url: url.trim() } : {}),
						...(hasUrl ? { hasUrl: true } : {}),
					};
				}
				if (type === "telegram") {
					return {
						...base,
						...(secret?.trim() ? { secret: secret.trim() } : {}),
						...(hasSecret ? { hasSecret: true } : {}),
						chatId: chatId?.trim(),
						...(url?.trim() ? { url: url.trim() } : {}),
						...(hasUrl ? { hasUrl: true } : {}),
					};
				}
				return {
					...base,
					...(url?.trim() ? { url: url.trim() } : {}),
					...(hasUrl ? { hasUrl: true } : {}),
					...(secret?.trim() ? { secret: secret.trim() } : {}),
					...(hasSecret ? { hasSecret: true } : {}),
				};
			}
			if (type === "slack") return { ...base, urlEnv: urlEnv?.trim() };
			if (type === "telegram") {
				return {
					...base,
					secretEnv: secretEnv?.trim(),
					chatId: chatId?.trim(),
					...(urlEnv?.trim() ? { urlEnv: urlEnv.trim() } : {}),
				};
			}
			return {
				...base,
				urlEnv: urlEnv?.trim(),
				...(secretEnv?.trim() ? { secretEnv: secretEnv.trim() } : {}),
			};
		},
	);
}

export function useNotifyState(enabled = true) {
	const { notify, fail, askTOTP } = useFeedback();
	const notifyQ = useNotifyQuery(enabled);
	const saveNotifyMut = useSaveNotifyMutation();
	const testNotifyMut = useTestNotifyMutation();

	const [notifyDraft, setNotifyDraft] = useState<KeyedNotifyDTO[] | null>(null);
	const [notifySynced, setNotifySynced] = useState<KeyedNotifyDTO[] | null>(
		null,
	);
	useEffect(() => {
		if (!notifyQ.data) return;
		const targets = Array.isArray(notifyQ.data) ? notifyQ.data : [];
		setNotifySynced(
			targets.map((n) => ({
				...n,
				type: n.type === "feishu" ? "lark" : n.type,
				_mode: n.urlEnv || n.secretEnv ? "ref" : "store",
				_key: nextGovKey(),
			})),
		);
	}, [notifyQ.data]);

	const notifyTargets = notifyDraft ?? notifySynced ?? [];
	const setNotifyTargets = (
		next: KeyedNotifyDTO[] | ((prev: KeyedNotifyDTO[]) => KeyedNotifyDTO[]),
	) => {
		setNotifyDraft((prev) =>
			typeof next === "function" ? next(prev ?? notifySynced ?? []) : next,
		);
	};
	const [notifyMsg, setNotifyMsg] = useState("Airlock 控制台测试通知");

	const saveNotify = async () => {
		const payload = toNotifyPayload(notifyTargets);
		const saved = await askTOTP(
			"保存通知配置",
			"请输入管理员 TOTP 验证码",
			(code) => saveNotifyMut.mutateAsync({ targets: payload, totp: code }),
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!saved || typeof saved !== "object") return;
		setNotifyDraft(null);
		setNotifySynced(
			saved.map((n) => ({
				...n,
				_mode: n.urlEnv || n.secretEnv ? "ref" : "store",
				_key: nextGovKey(),
			})),
		);
	};

	const sendNotifyTest = async () => {
		const res = await askTOTP(
			"发送测试通知",
			"请输入管理员 TOTP 验证码",
			(code) => testNotifyMut.mutateAsync({ message: notifyMsg, totp: code }),
			"发送",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!res || typeof res !== "object") return;
		notify(
			`测试通知已发送 ${res.sent} 条${res.errors?.length ? `，失败：${res.errors.join("; ")}` : ""}`,
		);
	};

	const saving = saveNotifyMut.isPending || testNotifyMut.isPending;

	return {
		notifyTargets,
		setNotifyTargets,
		notifyMsg,
		setNotifyMsg,
		saveNotify,
		sendNotifyTest,
		busy: notifyQ.isFetching || saving,
		saving,
	};
}
