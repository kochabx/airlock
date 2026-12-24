import type { CustomPolicyRecord } from "@/features/governance/governance.ts";
import { copyText } from "@/shared/lib/format.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Badge, EmptyRow, Select } from "@/shared/ui/ui.tsx";

const policyExample = `package airlock.custom.require_ticket

import rego.v1

default decision := {"decision": "allow", "reasons": [], "obligations": {}}

decision := {"decision": "deny", "reasons": ["写操作必须附带工单号"], "obligations": {}} if {
  input.tool.access == "write"
  not input.args.ticketId
}`;

export function PoliciesPanel({
	policies,
	polDraft,
	setPolDraft,
	savePolicy,
	onDeletePolicy,
	readOnly,
	busy,
	saving,
}: {
	policies: CustomPolicyRecord[];
	polDraft: CustomPolicyRecord;
	setPolDraft: (draft: CustomPolicyRecord) => void;
	savePolicy: () => void;
	onDeletePolicy: (name: string) => void;
	readOnly: boolean;
	busy: boolean;
	saving: boolean;
}) {
	const { guard, notify } = useFeedback();

	return (
		<>
			<div className="card">
				<div className="card-head">
					<h2>自定义 OPA 策略</h2>
					<ExamplePopover
						title="Rego 策略示例"
						fields={[
							{
								name: "package",
								desc: "必须以 airlock.custom.<名称> 声明",
							},
							{
								name: "decision",
								desc: "返回 allow / deny、reasons 与 obligations",
							},
							{
								name: "input",
								desc: "包含 tool、args、subject、facts 等上下文",
							},
						]}
						code={policyExample}
						tip="支持影子模式观测差异，确认无误再切到强制模式"
						onApply={
							readOnly
								? undefined
								: () =>
										setPolDraft({
											...polDraft,
											name: polDraft.name || "require_ticket",
											rego: policyExample,
										})
						}
						onCopy={() =>
							void guard(async () => {
								await copyText(policyExample);
								notify("已复制策略示例");
							})
						}
					/>
				</div>
				<fieldset
					disabled={readOnly}
					className="form-stack"
					style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
				>
					<div className="form-grid">
						<label className="field">
							策略名称
							<input
								placeholder="例如 require_ticket"
								value={polDraft.name}
								onChange={(e) => {
									const name = e.target.value;
									setPolDraft({
										...polDraft,
										name,
										version:
											name.trim() === polDraft.name.trim()
												? polDraft.version
												: undefined,
									});
								}}
							/>
						</label>
						<div className="field">
							执行模式
							<Select
								label="执行模式"
								disabled={readOnly}
								value={polDraft.mode}
								options={[
									{ value: "shadow", label: "影子模式" },
									{ value: "enforce", label: "强制模式" },
								]}
								onChange={(v) =>
									setPolDraft({
										...polDraft,
										mode: v as "enforce" | "shadow",
									})
								}
							/>
						</div>
						<label className="choice toggle">
							<input
								type="checkbox"
								checked={polDraft.enabled}
								onChange={(e) =>
									setPolDraft({ ...polDraft, enabled: e.target.checked })
								}
							/>
							启用该策略
						</label>
					</div>
					<div className="form-pair">
						<div className="field">
							<span>Rego 策略源码</span>
							<CodeEditor
								language="rego"
								rows={9}
								ariaLabel="Rego 策略源码"
								readOnly={readOnly}
								value={polDraft.rego}
								onChange={(rego) => setPolDraft({ ...polDraft, rego })}
							/>
						</div>
						<div className="field">
							<span>单元测试</span>
							<CodeEditor
								language="rego"
								label="REGO TEST"
								rows={9}
								ariaLabel="单元测试"
								readOnly={readOnly}
								value={polDraft.testRego ?? ""}
								onChange={(testRego) => setPolDraft({ ...polDraft, testRego })}
							/>
						</div>
					</div>
				</fieldset>
				<div className="card-foot">
					<button
						type="button"
						disabled={readOnly || busy}
						onClick={savePolicy}
					>
						保存
					</button>
				</div>
			</div>

			<div className="card table-card">
				<div className="card-head">
					<h2>已保存的自定义策略</h2>
				</div>
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>模式</th>
							<th>状态</th>
							<th>版本</th>
							<th />
						</tr>
					</thead>
					<tbody>
						{policies.map((p) => {
							const isStatic = p.source === "static";
							return (
								<tr key={`${p.source ?? "dynamic"}:${p.mode}:${p.name}`}>
									<td className="mono">
										{p.name} {isStatic && <Badge tone="neutral">静态</Badge>}
									</td>
									<td>
										<Badge tone={p.mode === "shadow" ? "warning" : "info"}>
											{p.mode}
										</Badge>
									</td>
									<td>
										{p.enabled ? (
											<Badge tone="success">启用</Badge>
										) : (
											<Badge tone="neutral">禁用</Badge>
										)}
									</td>
									<td>{isStatic ? "—" : `v${p.version ?? 1}`}</td>
									<td>
										<span className="actions">
											<button
												type="button"
												className="ghost small"
												onClick={() => setPolDraft(p)}
											>
												{isStatic ? "查看" : "编辑"}
											</button>
											<button
												type="button"
												className="danger-outline small"
												disabled={readOnly || saving || isStatic}
												onClick={() => onDeletePolicy(p.name)}
											>
												删除
											</button>
										</span>
									</td>
								</tr>
							);
						})}
						{!policies.length && (
							<EmptyRow cols={5} text="暂无自定义 OPA 策略" />
						)}
					</tbody>
				</table>
			</div>
		</>
	);
}
