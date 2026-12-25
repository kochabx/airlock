import { useEffect, useRef, useState } from "react";
import type {
	EgressConfig,
	EgressPreviewRequest,
	EgressPreviewResult,
	EgressSettings,
} from "@/features/governance/governance.ts";
import {
	useEgressQuery,
	usePreviewEgressMutation,
	useSaveEgressMutation,
} from "@/features/governance/queries.ts";
import { ApiError } from "@/shared/api/client.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export function useEgressState(enabled = true) {
	const { notify, fail, askTOTP } = useFeedback();
	const egressQ = useEgressQuery(enabled);
	const saveEgressMut = useSaveEgressMutation();
	const previewEgressMut = usePreviewEgressMutation();

	const [egress, setEgress] = useState<EgressSettings>({
		config: {},
		version: 0,
	});
	const [egressLoaded, setEgressLoaded] = useState(false);
	const [egressDraft, setEgressDraft] = useState<{
		text: string;
		version: number;
	} | null>(null);
	const [egressConflict, setEgressConflict] = useState(false);
	const conflict =
		egressConflict ||
		(egressDraft !== null && egressDraft.version !== egress.version);

	const updateEgressDraft = (text: string | null) => {
		setEgressDraft((current) =>
			text === null
				? null
				: { text, version: current?.version ?? egress.version },
		);
		if (text === null) setEgressConflict(false);
	};

	const [preview, setPreview] = useState<{
		input: string;
		result: EgressPreviewResult;
		draftKey: string | null;
		profile: string;
	} | null>(null);

	useEffect(() => {
		if (!egressQ.data) return;
		const eg = egressQ.data;
		setEgress((current) => (eg.version >= current.version ? eg : current));
		setEgressLoaded(true);
	}, [egressQ.data]);

	const saveEgress = async (draft: EgressConfig) => {
		if (!egressLoaded || conflict) return;
		const request = {
			config: draft,
			version: egressDraft?.version ?? egress.version,
		};
		const saved = await askTOTP(
			"保存脱敏规则",
			"请输入管理员 TOTP 验证码",
			async (code) => {
				try {
					return await saveEgressMut.mutateAsync({
						settings: request,
						totp: code,
					});
				} catch (error) {
					if (!(error instanceof ApiError) || error.status !== 409) throw error;
					setEgressDraft(
						(current) =>
							current ?? {
								text: JSON.stringify(request.config, null, 2),
								version: request.version,
							},
					);
					setEgressConflict(true);
					return "conflict" as const;
				}
			},
			"保存",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (saved === null || saved === true || typeof saved === "symbol") return;
		if (saved === "conflict") {
			void egressQ.refetch();
			return;
		}
		setEgress((current) =>
			saved.version >= current.version ? saved : current,
		);
		setEgressDraft(null);
		notify("出站脱敏配置已保存，后台同步中");
	};

	const previewReqSeq = useRef(0);
	const runPreview = (request: EgressPreviewRequest) => {
		const seq = ++previewReqSeq.current;
		setPreview(null);
		void previewEgressMut
			.mutateAsync(request)
			.then((result) => {
				if (seq !== previewReqSeq.current || typeof result !== "object") return;
				setPreview({
					input: request.text,
					result,
					draftKey: egressDraft?.text ?? null,
					profile:
						request.profile || request.draft?.defaultProfile || "standard",
				});
			})
			.catch(() => undefined);
	};

	const draftText = egressDraft?.text ?? null;

	return {
		egress,
		conflict,
		draftText,
		updateEgressDraft,
		preview: preview?.draftKey === draftText ? preview : null,
		runPreview,
		saveEgress,
		busy:
			!egressLoaded ||
			egressQ.isFetching ||
			saveEgressMut.isPending ||
			previewEgressMut.isPending,
	};
}
