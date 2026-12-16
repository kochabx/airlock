import { CodeEditor } from "../../components/CodeEditor.tsx";
import { ExamplePopover } from "../../components/ExamplePopover.tsx";
import { useFeedback } from "../../components/feedback.tsx";
import { copyText } from "../../lib/format.ts";
import type { EgressConfig, EgressRule } from "../../lib/governance.ts";

export type KeyedEgressRule = EgressRule & { _key: string };

const egressRuleExample = JSON.stringify(
	[
		{ name: "corp_token", pattern: "CORP-[0-9]{4}" },
		{
			name: "card_no",
			pattern: "(\\b[0-9]{4})[0-9]{4}([0-9]{4}\\b)",
			replace: "$1****$2",
		},
	],
	null,
	2,
);

export function EgressPanel({
	allowKeysText,
	setAllowKeysText,
	egressRules,
	setEgressRules,
	nextKey,
	previewInput,
	setPreviewInput,
	previewOutput,
	runPreview,
	saveEgress,
	readOnly,
	busy,
}: {
	egress: EgressConfig;
	allowKeysText: string;
	setAllowKeysText: (v: string) => void;
	egressRules: KeyedEgressRule[];
	setEgressRules: React.Dispatch<React.SetStateAction<KeyedEgressRule[]>>;
	nextKey: () => string;
	previewInput: string;
	setPreviewInput: (v: string) => void;
	previewOutput: string | null;
	runPreview: () => void;
	saveEgress: () => void;
	readOnly: boolean;
	busy: boolean;
}) {
	const { guard, notify } = useFeedback();

	return (
		<div className="gov-grid">
			<div className="card">
				<div className="card-head">
					<h2>出站脱敏规则</h2>
					<ExamplePopover
						title="脱敏规则示例"
						fields={[
							{ name: "name", desc: "规则标识，用于审计与脱敏标记" },
							{
								name: "pattern",
								desc: "Go RE2 正则表达式，支持用 () 定义捕获分组",
							},
							{
								name: "replace",
								desc: "可选，分组替换模板，如 $1****$2；留空则整段替换为 [redacted:secret]",
							},
						]}
						code={egressRuleExample}
						tip="保存后可在右侧实时脱敏预览输入 112399992345 验证输出 1123****2345"
						onApply={() =>
							setEgressRules((prev) => [
								...prev,
								{
									_key: nextKey(),
									name: "card_no",
									pattern: "(\\b[0-9]{4})[0-9]{4}([0-9]{4}\\b)",
									replace: "$1****$2",
								},
							])
						}
						onCopy={() =>
							void guard(async () => {
								await copyText(egressRuleExample);
								notify("已复制规则示例");
							})
						}
					/>
				</div>
				<div className="form-stack">
					<label className="field">
						跳过高熵检测的键名
						<input
							value={allowKeysText}
							placeholder="例如 build_id, artifact_id"
							onChange={(e) => setAllowKeysText(e.target.value)}
						/>
					</label>
					<div className="subcard">
						<div className="card-head">
							<h2>自定义规则</h2>
							<button
								type="button"
								className="secondary small"
								onClick={() =>
									setEgressRules((prev) => [
										...prev,
										{ _key: nextKey(), name: "", pattern: "" },
									])
								}
							>
								添加规则
							</button>
						</div>
						{egressRules.map((rule, idx) => (
							<div className="rule-item" key={rule._key}>
								<div className="inline-row">
									<input
										placeholder="规则名称"
										value={rule.name}
										onChange={(e) =>
											setEgressRules((prev) =>
												prev.map((r, i) =>
													i === idx ? { ...r, name: e.target.value } : r,
												),
											)
										}
									/>
									<input
										className="mono"
										placeholder="替换模板（留空替换为 [redacted:secret]，如 $1****$2）"
										value={rule.replace ?? ""}
										onChange={(e) =>
											setEgressRules((prev) =>
												prev.map((r, i) =>
													i === idx ? { ...r, replace: e.target.value } : r,
												),
											)
										}
									/>
									<button
										type="button"
										className="danger-outline small"
										onClick={() =>
											setEgressRules((prev) => prev.filter((_, i) => i !== idx))
										}
									>
										删除
									</button>
								</div>
								<input
									className="mono"
									placeholder="正则表达式（支持分组，如 (\b[0-9]{4})[0-9]{4}([0-9]{4}\b)）"
									value={rule.pattern}
									onChange={(e) =>
										setEgressRules((prev) =>
											prev.map((r, i) =>
												i === idx ? { ...r, pattern: e.target.value } : r,
											),
										)
									}
								/>
							</div>
						))}
						{egressRules.length === 0 && <p className="dim">暂无自定义规则</p>}
					</div>
				</div>
				<div className="card-foot">
					<button
						type="button"
						disabled={readOnly || busy}
						onClick={saveEgress}
					>
						保存
					</button>
				</div>
			</div>

			<div className="card">
				<div className="card-head">
					<h2>实时脱敏预览</h2>
				</div>
				<div className="form-stack">
					<div className="field">
						<span>测试输入文本</span>
						<CodeEditor
							language="text"
							rows={4}
							ariaLabel="测试输入文本"
							value={previewInput}
							onChange={setPreviewInput}
						/>
					</div>
					{previewOutput !== null && (
						<div className="field">
							脱敏输出
							<pre className="code">{previewOutput}</pre>
						</div>
					)}
				</div>
				<div className="card-foot">
					<button
						type="button"
						className="secondary"
						disabled={readOnly}
						onClick={runPreview}
					>
						测试脱敏效果
					</button>
				</div>
			</div>
		</div>
	);
}
