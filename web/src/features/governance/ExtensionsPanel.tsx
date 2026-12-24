import type { NamedJSONRecord } from "@/features/governance/governance.ts";
import { copyText } from "@/shared/lib/format.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Badge, EmptyRow, Select } from "@/shared/ui/ui.tsx";

export type ExtensionKind = "llm/routes" | "a2a/agents" | "composites";

const extExamples: Record<
	ExtensionKind,
	{ fields: { name: string; desc: string }[]; code: string }
> = {
	"llm/routes": {
		fields: [{ name: "targets", desc: "后端 Provider 列表与权重/优先级" }],
		code: JSON.stringify(
			{
				targets: [{ provider: "openai", model: "gpt-4o", weight: 100 }],
			},
			null,
			2,
		),
	},
	"a2a/agents": {
		fields: [
			{ name: "endpoint", desc: "下游 Agent 服务地址" },
			{ name: "access", desc: "访问级别：read 或 write" },
		],
		code: JSON.stringify(
			{
				endpoint: "http://127.0.0.1:9000/a2a",
				access: "read",
			},
			null,
			2,
		),
	},
	composites: {
		fields: [
			{ name: "description", desc: "暴露给模型的工具描述" },
			{ name: "steps", desc: "只读工具步骤列表，支持 $ref 参数引用" },
		],
		code: JSON.stringify(
			{
				description: "查询 Pod 详情并拉取近期事件",
				inputSchema: {
					type: "object",
					properties: { name: { type: "string" } },
					required: ["name"],
				},
				steps: [
					{
						id: "pod",
						tool: "k8s.pods_get",
						arguments: { name: { $ref: "/input/name" } },
					},
					{ id: "events", tool: "k8s.events_list", dependsOn: ["pod"] },
				],
			},
			null,
			2,
		),
	},
};

export function ExtensionsPanel({
	extKind,
	setExtKind,
	extName,
	setExtName,
	extSpec,
	setExtSpec,
	extItems,
	saveExt,
	onDeleteExt,
	readOnly,
	busy,
	saving,
}: {
	extKind: ExtensionKind;
	setExtKind: (kind: ExtensionKind) => void;
	extName: string;
	setExtName: (name: string) => void;
	extSpec: string;
	setExtSpec: (spec: string) => void;
	extItems: NamedJSONRecord[];
	saveExt: () => void;
	onDeleteExt: (name: string) => void;
	readOnly: boolean;
	busy: boolean;
	saving: boolean;
}) {
	const { guard, notify } = useFeedback();

	return (
		<div className="gov-grid">
			<div className="card">
				<div className="card-head">
					<h2>编辑扩展配置</h2>
					<ExamplePopover
						title="扩展配置示例"
						fields={extExamples[extKind].fields}
						code={extExamples[extKind].code}
						onApply={
							readOnly ? undefined : () => setExtSpec(extExamples[extKind].code)
						}
						onCopy={() =>
							void guard(async () => {
								await copyText(extExamples[extKind].code);
								notify("已复制扩展配置示例");
							})
						}
					/>
				</div>
				<fieldset
					disabled={readOnly}
					className="form-stack"
					style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
				>
					<div className="form-pair">
						<div className="field">
							扩展类型
							<Select
								label="扩展类型"
								disabled={readOnly}
								value={extKind}
								options={[
									{ value: "llm/routes", label: "LLM 路由" },
									{ value: "a2a/agents", label: "A2A Agent" },
									{ value: "composites", label: "组合工具" },
								]}
								onChange={(v) => setExtKind(v as ExtensionKind)}
							/>
						</div>
						<label className="field">
							名称 / ID
							<input
								placeholder={
									extKind === "composites"
										? "gateway.composite.pod_details"
										: "例如 default"
								}
								value={extName}
								onChange={(e) => setExtName(e.target.value)}
							/>
						</label>
					</div>
					<div className="field">
						<span>配置 JSON</span>
						<CodeEditor
							language="json"
							rows={7}
							ariaLabel="配置 JSON"
							readOnly={readOnly}
							value={extSpec}
							onChange={setExtSpec}
						/>
					</div>
				</fieldset>
				<div className="card-foot">
					<button type="button" disabled={readOnly || busy} onClick={saveExt}>
						保存
					</button>
				</div>
			</div>

			<div className="card table-card">
				<div className="card-head">
					<h2>已配置的扩展项</h2>
				</div>
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>更新人</th>
							<th />
						</tr>
					</thead>
					<tbody>
						{extItems.map((item) => {
							const isStatic = item.source === "static";
							return (
								<tr key={item.name}>
									<td className="mono">
										{item.name} {isStatic && <Badge tone="neutral">静态</Badge>}
									</td>
									<td>{item.updatedBy || <span className="dim">—</span>}</td>
									<td>
										<span className="actions">
											<button
												type="button"
												className="ghost small"
												onClick={() => {
													setExtName(item.name);
													setExtSpec(JSON.stringify(item.spec, null, 2));
												}}
											>
												{isStatic ? "查看" : "编辑"}
											</button>
											<button
												type="button"
												className="danger-outline small"
												disabled={readOnly || saving || isStatic}
												onClick={() => onDeleteExt(item.name)}
											>
												删除
											</button>
										</span>
									</td>
								</tr>
							);
						})}
						{!extItems.length && <EmptyRow cols={3} text="暂无记录" />}
					</tbody>
				</table>
			</div>
		</div>
	);
}
