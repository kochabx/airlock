import { useState } from "react";
import { CodeEditor } from "../../components/CodeEditor.tsx";
import type {
	DLPFinding,
	EgressConfig,
	EgressPreviewRequest,
	EgressPreviewResult,
} from "../../lib/governance.ts";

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
						<mark title={`${span.ruleId} · ${span.action}`}>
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
}: {
	egress: EgressConfig;
	conflict?: boolean;
	draftText: string | null;
	setDraftText: (draft: string | null) => void;
	preview: { input: string; result: EgressPreviewResult } | null;
	runPreview: (request: EgressPreviewRequest) => void;
	saveEgress: (draft: EgressConfig) => void;
	readOnly: boolean;
	busy: boolean;
}) {
	const [draftError, setDraftError] = useState(false);
	const [input, setInput] = useState("password=example-password");
	const [profile, setProfile] = useState("");
	const text = draftText ?? JSON.stringify(egress, null, 2);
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

	return (
		<div className="gov-grid">
			<section className="card">
				<div className="card-head">
					<h2>出站脱敏配置</h2>
				</div>
				<div className="form-stack">
					<div className="field">
						<span>配置草稿（JSON）</span>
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
						{conflict && (
							<p role="alert">
								配置已被其他管理员修改。你的草稿已保留。请复制需要保留的修改，再恢复最新保存的配置。
							</p>
						)}
						{draftError && <p role="alert">配置必须是有效的 JSON 对象。</p>}
					</div>
					<details>
						<summary>Profile 动作与白名单示例</summary>
						<pre className="code">{profileExample}</pre>
					</details>
				</div>
				<div className="card-foot">
					<button
						type="button"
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
						disabled={readOnly || busy || conflict}
						onClick={() => withDraft(saveEgress)}
					>
						保存
					</button>
				</div>
			</section>
			<section className="card">
				<div className="card-head">
					<h2>草稿预览</h2>
				</div>
				<div className="form-stack">
					<label className="field">
						Profile
						<input
							value={profile}
							placeholder="使用草稿默认 Profile"
							onChange={(event) => setProfile(event.target.value)}
						/>
					</label>
					<div className="field">
						<span>测试输入文本</span>
						<CodeEditor
							language="text"
							rows={4}
							ariaLabel="测试输入文本"
							value={input}
							onChange={setInput}
						/>
					</div>
					{preview && (
						<div className="form-stack" aria-live="polite">
							<div className="field">
								脱敏输出<pre className="code">{preview.result.scrubbed}</pre>
							</div>
							<p>
								改写 {preview.result.report.redactions} 处 · 审计{" "}
								{preview.result.report.audited} 处
								{preview.result.report.withheld ? " · 已扣留" : ""}
							</p>
							{findings.length > 0 && (
								<details>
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
				<div className="card-foot">
					<button
						type="button"
						className="secondary"
						disabled={readOnly || busy}
						onClick={() =>
							withDraft((draft) =>
								runPreview({
									text: input,
									profile: profile.trim() || undefined,
									draft,
								}),
							)
						}
					>
						预览草稿
					</button>
				</div>
			</section>
		</div>
	);
}
