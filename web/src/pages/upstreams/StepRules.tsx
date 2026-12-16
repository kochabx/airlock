import { useState } from "react";
import { Select } from "../../components/ui.tsx";
import type { UpstreamRule } from "../../lib/types.ts";

const accessOptions = [
	{ value: "read", label: "只读 (read)" },
	{ value: "write", label: "写入 (write)" },
	{ value: "deny", label: "拒绝 (deny)" },
];

export function StepRules({
	rules,
	ruleKeys,
	upstreamTools,
	addRule,
	updateRule,
	removeRule,
}: {
	rules: UpstreamRule[];
	ruleKeys: string[];
	upstreamTools: string[];
	addRule: () => void;
	updateRule: (idx: number, patch: Partial<UpstreamRule>) => void;
	removeRule: (idx: number) => void;
}) {
	const [matchInputs, setMatchInputs] = useState<Record<string, string>>({});

	return (
		<div className="form-stack">
			<div className="subcard">
				<div className="card-head">
					<h2>暴露规则</h2>
					<button
						type="button"
						className="secondary small"
						onClick={addRule}
					>
						添加规则
					</button>
				</div>
				{rules.length === 0 && <p className="dim">暂无暴露规则</p>}
				{rules.map((r, idx) => (
					<div className="rule-item" key={ruleKeys[idx] ?? r.name}>
						<div className="rule-row">
							<input
								className="rule-name"
								placeholder="规则名"
								value={r.name}
								onChange={(e) => updateRule(idx, { name: e.target.value })}
							/>
							{upstreamTools.length > 0 ? (
								<div className="rule-tool">
									<Select
										label="选择工具"
										value=""
										options={[
											{ value: "", label: "添加工具…" },
											{ value: "*", label: "*（全部工具）" },
											...upstreamTools
												.filter((name) => !r.match.includes(name))
												.map((name) => ({ value: name, label: name })),
										]}
										onChange={(v) => {
											if (!v) return;
											if (v === "*") {
												updateRule(idx, { match: ["*"] });
												return;
											}
											const next = r.match.filter((m) => m !== "*");
											if (!next.includes(v)) {
												updateRule(idx, { match: [...next, v] });
											}
										}}
									/>
								</div>
							) : (
								<input
									className="rule-tool"
									placeholder="匹配工具（* 或逗号分隔）"
									value={
										matchInputs[ruleKeys[idx] ?? String(idx)] ??
										r.match.join(", ")
									}
									onChange={(e) => {
										const key = ruleKeys[idx] ?? String(idx);
										const raw = e.target.value;
										setMatchInputs((prev) => ({ ...prev, [key]: raw }));
										updateRule(idx, {
											match: raw
												.split(",")
												.map((s) => s.trim())
												.filter(Boolean),
										});
									}}
								/>
							)}
							<div className="rule-access">
								<Select
									label="权限"
									value={r.access}
									options={accessOptions}
									onChange={(v) =>
										updateRule(idx, { access: v as UpstreamRule["access"] })
									}
								/>
							</div>
							<label className="choice toggle">
								<input
									type="checkbox"
									checked={Boolean(r.approval)}
									onChange={(e) =>
										updateRule(idx, { approval: e.target.checked })
									}
								/>
								需审批
							</label>
							<button
								type="button"
								className="danger-outline small"
								onClick={() => removeRule(idx)}
							>
								删除
							</button>
						</div>
						{r.access === "write" && (
							<label className="field">
								写操作影响说明 (impact，必填)
								<input
									placeholder="例如：修改生产副本数或写入数据库"
									value={r.impact ?? ""}
									onChange={(e) => updateRule(idx, { impact: e.target.value })}
								/>
							</label>
						)}
						{r.access !== "deny" && (
							<div className="form-pair">
								<label className="field">
									作用域维度 (scope，可选)
									<input
										maxLength={64}
										placeholder="留空即不限，如 namespace / database"
										value={r.scope ?? ""}
										onChange={(e) => {
											const nextScope = e.target.value;
											updateRule(idx, {
												scope: nextScope,
												scopeArg: nextScope.trim() ? r.scopeArg : undefined,
											});
										}}
									/>
								</label>
								{Boolean(r.scope?.trim()) && (
									<label className="field">
										参数名 (scopeArg，可选)
										<input
											maxLength={64}
											placeholder="默认同 scope，如 dbname"
											value={r.scopeArg ?? ""}
											onChange={(e) =>
												updateRule(idx, { scopeArg: e.target.value })
											}
										/>
									</label>
								)}
							</div>
						)}
						{upstreamTools.length > 0 && r.match.length > 0 && (
							<div className="rule-chips">
								{r.match.map((m) => (
									<button
										key={m}
										type="button"
										className="secondary small mono"
										onClick={() =>
											updateRule(idx, {
												match: r.match.filter((x) => x !== m),
											})
										}
									>
										{m} ×
									</button>
								))}
							</div>
						)}
					</div>
				))}
			</div>
		</div>
	);
}
