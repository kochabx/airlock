import { useEffect, useState } from "react";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";

type JSONSchema = Record<string, unknown>;
type SchemaProp = Record<string, unknown>;

function cloneSchema(src?: JSONSchema): JSONSchema {
	if (!src)
		return { type: "object", additionalProperties: false, properties: {} };
	return JSON.parse(JSON.stringify(src)) as JSONSchema;
}

const sampleSchema: JSONSchema = {
	type: "object",
	additionalProperties: false,
	properties: {
		namespace: { type: "string", minLength: 1, description: "命名空间名称" },
		tail: {
			type: "integer",
			minimum: 1,
			maximum: 2000,
			description: "末尾行数",
		},
	},
	required: ["namespace"],
};

export function SchemaEditor({
	value,
	downstreamSchema,
	onChange,
}: {
	value?: JSONSchema;
	downstreamSchema?: JSONSchema;
	onChange: (next?: JSONSchema) => void;
}) {
	const { copy } = useFeedback();
	const [rawMode, setRawMode] = useState(false);
	const [rawText, setRawText] = useState(() =>
		value ? JSON.stringify(value, null, 2) : "",
	);
	const [rawErr, setRawErr] = useState("");

	useEffect(() => {
		const nextText = value ? JSON.stringify(value, null, 2) : "";
		setRawText((prev) => {
			if (prev === nextText) return prev;
			try {
				if (prev.trim() && value) {
					const parsed = JSON.parse(prev);
					if (JSON.stringify(parsed, null, 2) === nextText) return prev;
				}
			} catch {
				// Overwrite invalid draft when prop updates externally
			}
			return nextText;
		});
		setRawErr("");
	}, [value]);

	const customized = value !== undefined;
	const schema = cloneSchema(value);
	const properties = (schema.properties ?? {}) as Record<string, SchemaProp>;
	const required = new Set(
		Array.isArray(schema.required) ? (schema.required as string[]) : [],
	);
	const propEntries = Object.entries(properties);

	const commit = (next?: JSONSchema) => {
		onChange(next);
		setRawText(next ? JSON.stringify(next, null, 2) : "");
		setRawErr("");
	};

	const toggleCustomize = (enabled: boolean) => {
		if (!enabled) {
			commit(undefined);
			return;
		}
		const base = cloneSchema(downstreamSchema);
		if (base.additionalProperties === undefined) {
			base.additionalProperties = false;
		}
		commit(base);
	};

	const updateProp = (key: string, patch: Partial<SchemaProp>) => {
		const next = cloneSchema(schema);
		const props = (next.properties ?? {}) as Record<string, SchemaProp>;
		const current = { ...(props[key] ?? {}) };
		for (const [k, v] of Object.entries(patch)) {
			if (v === undefined || v === "") delete current[k];
			else current[k] = v;
		}
		props[key] = current;
		next.properties = props;
		commit(next);
	};

	const toggleRequired = (key: string, req: boolean) => {
		const next = cloneSchema(schema);
		const set = new Set(
			Array.isArray(next.required) ? (next.required as string[]) : [],
		);
		if (req) set.add(key);
		else set.delete(key);
		if (set.size) next.required = [...set];
		else delete next.required;
		commit(next);
	};

	return (
		<div className="schema-editor">
			<div className="card-head">
				<label className="check">
					<input
						type="checkbox"
						checked={customized}
						onChange={(e) => toggleCustomize(e.target.checked)}
					/>
					<span>基于下游 Schema 定制输入约束 (inputSchema)</span>
				</label>
				{customized && (
					<div className="actions">
						<ExamplePopover
							title="inputSchema 约束示例"
							fields={[
								{
									name: "additionalProperties",
									desc: "设为 false 禁止 Agent 传入未声明参数",
								},
								{
									name: "minimum / maximum",
									desc: "限制数值参数范围（如 tail 1..2000）",
								},
								{ name: "required", desc: "必填参数列表" },
							]}
							code={JSON.stringify(sampleSchema, null, 2)}
							onApply={() => {
								commit(cloneSchema(sampleSchema));
								setRawMode(true);
							}}
							onCopy={() => void copy(JSON.stringify(sampleSchema, null, 2))}
						/>
						<button
							type="button"
							className="ghost small"
							onClick={() => setRawMode((v) => !v)}
						>
							{rawMode ? "可视化编辑" : "JSON 视图"}
						</button>
					</div>
				)}
			</div>

			{!customized && (
				<p className="dim small">
					未定制时默认透传下游原始 inputSchema。勾选上方开关可收紧字段约束（如
					minimum / maximum / minLength / required / additionalProperties）。
				</p>
			)}

			{customized && rawMode && (
				<div className="field">
					<CodeEditor
						language="json"
						rows={10}
						ariaLabel="inputSchema JSON"
						value={rawText}
						error={rawErr}
						onChange={(next) => {
							setRawText(next);
							try {
								const parsed = JSON.parse(next) as unknown;
								if (
									!parsed ||
									typeof parsed !== "object" ||
									Array.isArray(parsed)
								) {
									setRawErr("inputSchema 必须是 JSON 对象");
									return;
								}
								setRawErr("");
								onChange(parsed as JSONSchema);
							} catch (err) {
								setRawErr((err as Error).message);
							}
						}}
					/>
				</div>
			)}

			{customized && !rawMode && (
				<>
					<label className="check">
						<input
							type="checkbox"
							checked={schema.additionalProperties === false}
							onChange={(e) => {
								const next = cloneSchema(schema);
								if (e.target.checked) next.additionalProperties = false;
								else delete next.additionalProperties;
								commit(next);
							}}
						/>
						<span>禁止未声明参数 (additionalProperties: false)</span>
					</label>
					{propEntries.length === 0 ? (
						<p className="dim small">当前 Schema 没有声明 properties。</p>
					) : (
						<div className="schema-props">
							{propEntries.map(([key, prop]) => {
								const typ = String(prop.type ?? "string");
								const isNum = typ === "integer" || typ === "number";
								const isStr = typ === "string";
								return (
									<div key={key} className="card schema-prop-row">
										<div className="schema-prop-head">
											<span className="mono">{key}</span>
											<span className="dim small">{typ}</span>
											<label className="check">
												<input
													type="checkbox"
													checked={required.has(key)}
													onChange={(e) =>
														toggleRequired(key, e.target.checked)
													}
												/>
												<span>必填</span>
											</label>
										</div>
										<div className="form-grid-2">
											<label className="field wide">
												<span>参数描述</span>
												<input
													value={String(prop.description ?? "")}
													onChange={(e) =>
														updateProp(key, { description: e.target.value })
													}
												/>
											</label>
											{isNum && (
												<>
													<label className="field">
														<span>minimum</span>
														<input
															type="number"
															value={
																prop.minimum !== undefined
																	? String(prop.minimum)
																	: ""
															}
															onChange={(e) =>
																updateProp(key, {
																	minimum:
																		e.target.value === ""
																			? undefined
																			: Number(e.target.value),
																})
															}
														/>
													</label>
													<label className="field">
														<span>maximum</span>
														<input
															type="number"
															value={
																prop.maximum !== undefined
																	? String(prop.maximum)
																	: ""
															}
															onChange={(e) =>
																updateProp(key, {
																	maximum:
																		e.target.value === ""
																			? undefined
																			: Number(e.target.value),
																})
															}
														/>
													</label>
												</>
											)}
											{isStr && (
												<label className="field">
													<span>minLength</span>
													<input
														type="number"
														min={0}
														value={
															prop.minLength !== undefined
																? String(prop.minLength)
																: ""
														}
														onChange={(e) =>
															updateProp(key, {
																minLength:
																	e.target.value === ""
																		? undefined
																		: Number(e.target.value),
															})
														}
													/>
												</label>
											)}
										</div>
									</div>
								);
							})}
						</div>
					)}
				</>
			)}
		</div>
	);
}
