import { type ReactNode, useMemo, useState } from "react";
import {
	actionLabels,
	profileNames,
	setRuleAction,
} from "@/features/governance/egressProfiles.ts";
import type {
	DLPFinding,
	EgressConfig,
	EgressPreviewRequest,
	EgressPreviewResult,
} from "@/features/governance/governance.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Select } from "@/shared/ui/Select.tsx";
import { Modal } from "@/shared/ui/ui.tsx";

const profileExample = JSON.stringify(
	{
		defaultProfile: "monitor",
		allowlist: { keys: ["build_id"], paths: ["$.metadata.uid"] },
		customRules: [
			{
				id: "corp.token",
				infoType: "CREDENTIAL_TOKEN",
				pattern: "\\bCORP-[0-9A-F]{16}\\b",
				keywords: ["CORP-"],
				confidence: 0.95,
			},
		],
		profiles: {
			monitor: {
				minConfidence: 0.75,
				actions: {
					"corp.token": { kind: "audit" },
					CREDENTIAL_TOKEN: { kind: "redact", tag: "token" },
					CREDENTIAL_SECRET: { kind: "redact", tag: "secret" },
				},
			},
		},
	},
	null,
	2,
);

function HighlightedText({
	text,
	findings,
}: {
	text: string;
	findings: DLPFinding[];
}) {
	const bytes = new TextEncoder().encode(text);
	const decoder = new TextDecoder();
	const spans = findings
		.filter(
			(finding) =>
				finding.start >= 0 &&
				finding.end > finding.start &&
				finding.end <= bytes.length,
		)
		.sort((a, b) => a.start - b.start || b.end - a.end);
	let end = 0;
	return (
		<pre className="code">
			{spans.map((span) => {
				if (span.end <= end) return null;
				const start = Math.max(end, span.start);
				const prefix = decoder.decode(bytes.subarray(end, start));
				end = span.end;
				return (
					<span key={`${start}-${end}`}>
						{prefix}
						<mark
							className="egress-match"
							title={`${span.ruleId} · ${span.action}`}
						>
							{decoder.decode(bytes.subarray(start, end))}
						</mark>
					</span>
				);
			})}
			{decoder.decode(bytes.subarray(end))}
		</pre>
	);
}

export function EgressPanel({
	egress,
	conflict = false,
	draftText,
	setDraftText,
	preview,
	runPreview,
	saveEgress,
	readOnly,
	busy,
	rulesSlot,
}: {
	egress: EgressConfig;
	conflict?: boolean;
	draftText: string | null;
	setDraftText: (draft: string | null) => void;
	preview: {
		input: string;
		result: EgressPreviewResult;
		profile?: string;
	} | null;
	runPreview: (request: EgressPreviewRequest) => void;
	saveEgress: (draft: EgressConfig) => void;
	readOnly: boolean;
	busy: boolean;
	rulesSlot?: ReactNode;
}) {
	const { copy } = useFeedback();
	const [draftError, setDraftError] = useState(false);
	const [input, setInput] = useState("password=example-password");
	const [profile, setProfile] = useState("");
	const [ruleOpen, setRuleOpen] = useState(false);
	const [ruleKind, setRuleKind] = useState<DLPFinding["action"]>("redact");
	const [ruleError, setRuleError] = useState("");
	const text = draftText ?? JSON.stringify(egress, null, 2);
	const currentConfig = useMemo<EgressConfig>(() => {
		try {
			const parsed = JSON.parse(text);
			if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
				return parsed as EgressConfig;
		} catch {
			// Keep the last saved options available while editing incomplete JSON.
		}
		return egress;
	}, [text, egress]);
	const defaultProfile = currentConfig.defaultProfile || "standard";
	const names = profileNames(currentConfig);
	const findings = preview?.result.report.findings ?? [];

	const withDraft = (action: (draft: EgressConfig) => void) => {
		let draft: EgressConfig;
		try {
			draft = JSON.parse(text);
			if (!draft || typeof draft !== "object" || Array.isArray(draft)) {
				throw new Error("Expected an object");
			}
		} catch {
			setDraftError(true);
			return;
		}
		setDraftError(false);
		action(draft);
	};

	const addRule = (form: FormData) => {
		if (readOnly || busy) return;
		const id = String(form.get("id") ?? "").trim();
		const pattern = String(form.get("pattern") ?? "");
		const kind = ruleKind;
		if (!/^[A-Za-z0-9_.-]{1,128}$/.test(id)) {
			setRuleError("规则名须为 1–128 位字母、数字、点、下划线或连字符。");
			return;
		}
		if (!pattern.trim() || new TextEncoder().encode(pattern).length > 4096) {
			setRuleError("请输入不超过 4096 字节的 Go RE2 正则。");
			return;
		}
		setRuleError("配置草稿不是有效的 JSON 对象，请修正后重试。");
		withDraft((draft) => {
			const rules = draft.customRules ?? [];
			const profileName = draft.defaultProfile || "standard";
			const profiles = draft.profiles ?? {};
			const activeProfile = Object.hasOwn(profiles, profileName)
				? profiles[profileName]
				: undefined;
			const actions = activeProfile?.actions ?? {};
			if (
				!Array.isArray(rules) ||
				rules.some((rule) => !rule || typeof rule.id !== "string") ||
				typeof profileName !== "string" ||
				typeof profiles !== "object" ||
				Array.isArray(profiles) ||
				(activeProfile !== undefined &&
					(!activeProfile ||
						typeof activeProfile !== "object" ||
						Array.isArray(activeProfile))) ||
				typeof actions !== "object" ||
				Array.isArray(actions)
			) {
				setRuleError("请修正草稿中的自定义规则或 Profile 配置后重试。");
				return;
			}
			if (rules.some((rule) => rule.id === id)) {
				setRuleError("草稿中已有同名规则。");
				return;
			}
			const next = setRuleAction(
				{
					...draft,
					customRules: [
						...rules,
						{ id, infoType: "CUSTOM", pattern, confidence: 1 },
					],
				},
				profileName,
				id,
				kind,
			);
			setDraftText(JSON.stringify(next, null, 2));
			setRuleOpen(false);
		});
	};

	return (
		<div className="egress-stack egress-panel">
			<section className="card egress-config-card">
				<div className="egress-config-bar">
					<div className="egress-config-left">
						<h2>出站脱敏配置</h2>
						<div className="egress-profile-inline">
							<span className="egress-profile-label">默认 Profile</span>
							<Select
								label="默认 Profile"
								value={defaultProfile}
								disabled={readOnly || busy}
								options={[...new Set([...names, defaultProfile])].map(
									(name) => ({
										value: name,
										label: name,
									}),
								)}
								onChange={(name) =>
									withDraft((draft) =>
										setDraftText(
											JSON.stringify(
												{ ...draft, defaultProfile: name },
												null,
												2,
											),
										),
									)
								}
							/>
						</div>
						<ExamplePopover
							title="Profile 动作与白名单示例"
							fields={[]}
							code={profileExample}
							onCopy={() => void copy(profileExample)}
						/>
					</div>
					<div className="egress-config-actions">
						{draftText !== null && (
							<span className="egress-draft-status" role="status">
								草稿待保存
							</span>
						)}
						<button
							type="button"
							className="btn btn-primary btn-mini"
							disabled={readOnly || busy}
							aria-haspopup="dialog"
							onClick={() => {
								setRuleError("");
								setRuleKind("redact");
								setRuleOpen(true);
							}}
						>
							新增规则
						</button>
						<button
							type="button"
							className="btn btn-ghost btn-mini"
							disabled={readOnly || busy || draftText === null}
							onClick={() => {
								setDraftText(null);
								setDraftError(false);
							}}
						>
							恢复已保存配置
						</button>
						<button
							type="button"
							className={
								"btn btn-mini " +
								(draftText !== null && !conflict
									? "btn-primary"
									: "btn-secondary")
							}
							disabled={readOnly || busy || conflict || draftText === null}
							onClick={() => withDraft(saveEgress)}
						>
							保存
						</button>
					</div>
				</div>
				<details className="disclosure">
					<summary>高级配置</summary>
					<CodeEditor
						language="json"
						rows={14}
						ariaLabel="出站脱敏配置草稿"
						value={text}
						onChange={(value) => {
							setDraftText(value);
							setDraftError(false);
						}}
						readOnly={readOnly || busy}
					/>
				</details>
				{conflict && (
					<p role="alert">
						配置已被其他管理员修改。你的草稿已保留。请复制需要保留的修改，再恢复最新保存的配置。
					</p>
				)}
				{draftError && <p role="alert">配置必须是有效的 JSON 对象。</p>}
			</section>

			<section className="card egress-sandbox-card">
				<div className="card-head">
					<h2>草稿预览</h2>
					<div className="egress-profile-inline">
						<span className="egress-profile-label">预览 Profile</span>
						<Select
							label="预览 Profile"
							value={names.includes(profile) ? profile : ""}
							options={[
								{
									value: "",
									label: `使用默认 Profile（${defaultProfile}）`,
								},
								...names.map((name) => ({ value: name, label: name })),
							]}
							onChange={setProfile}
						/>
					</div>
				</div>
				<div className="form-stack">
					<div className="egress-sandbox-row">
						<div className="code-wrap egress-sandbox-input-wrap">
							<textarea
								className="egress-sandbox-input"
								aria-label="测试输入文本"
								rows={2}
								spellCheck={false}
								value={input}
								onChange={(e) => setInput(e.target.value)}
							/>
							{input.trim() && (
								<button
									type="button"
									className="code-copy-btn"
									onClick={() => void copy(input)}
								>
									复制
								</button>
							)}
						</div>
						<button
							type="button"
							className="btn btn-secondary btn-mini"
							disabled={readOnly || busy}
							onClick={() =>
								withDraft((draft) =>
									runPreview({
										text: input,
										profile: names.includes(profile) ? profile : undefined,
										draft,
									}),
								)
							}
						>
							预览草稿
						</button>
					</div>
					{preview && (
						<div
							className="form-stack egress-preview-result"
							aria-live="polite"
						>
							<div className="field">
								<div className="egress-result-heading">
									<span>脱敏输出</span>
									{preview.profile && <code>{preview.profile}</code>}
								</div>
								<pre className="code">{preview.result.scrubbed}</pre>
							</div>
							<p>
								改写 {preview.result.report.redactions} 处 · 审计{" "}
								{preview.result.report.audited} 处
								{preview.result.report.withheld ? " · 已扣留" : ""}
							</p>
							{findings.length > 0 && (
								<details className="disclosure">
									<summary>命中原文与规则</summary>
									<HighlightedText text={preview.input} findings={findings} />
									<ul>
										{findings.map((finding, index) => (
											// biome-ignore lint/suspicious/noArrayIndexKey: repeated findings can have identical paths and spans.
											<li key={`${finding.ruleId}-${index}`}>
												<code>{finding.ruleId}</code> · {finding.action} ·{" "}
												{Math.round(100 * finding.confidence)}%
												{finding.path && (
													<>
														{" "}
														· <code>{finding.path}</code>
													</>
												)}
											</li>
										))}
									</ul>
								</details>
							)}
						</div>
					)}
				</div>
			</section>

			{rulesSlot}

			<Modal
				open={ruleOpen}
				title="新增规则"
				onClose={() => setRuleOpen(false)}
			>
				<form
					className="form-stack"
					onSubmit={(event) => {
						event.preventDefault();
						addRule(new FormData(event.currentTarget));
					}}
				>
					<label className="field">
						规则名
						<input
							name="id"
							required
							maxLength={128}
							placeholder="例如 corp.token"
						/>
					</label>
					<label className="field">
						正则（Go RE2）
						<input
							name="pattern"
							required
							spellCheck={false}
							className="mono"
						/>
					</label>
					<div className="field">
						命中后的动作（默认 Profile）
						<Select
							label="命中后的动作（默认 Profile）"
							value={ruleKind}
							options={Object.entries(actionLabels).map(([kind, label]) => ({
								value: kind,
								label,
							}))}
							onChange={(v) => setRuleKind(v as DLPFinding["action"])}
						/>
					</div>
					{ruleError && <p role="alert">{ruleError}</p>}
					<div className="actions">
						<button
							type="button"
							className="secondary"
							onClick={() => setRuleOpen(false)}
						>
							取消
						</button>
						<button type="submit" disabled={readOnly || busy}>
							添加到草稿
						</button>
					</div>
				</form>
			</Modal>
		</div>
	);
}
