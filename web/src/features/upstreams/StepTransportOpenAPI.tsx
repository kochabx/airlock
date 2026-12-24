import { useState } from "react";
import type { UpstreamDraft } from "@/features/upstreams/upstreams.ts";
import { nextRowKey } from "@/features/upstreams/wizardSchema.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { FileDropzone } from "@/shared/ui/FileDropzone.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export function StepTransportOpenAPI({
	draft,
	set,
	operationKeys,
	setOperationKeys,
	readingSpec,
	setReadingSpec,
}: {
	draft: UpstreamDraft;
	set: <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) => void;
	operationKeys: string[];
	setOperationKeys: React.Dispatch<React.SetStateAction<string[]>>;
	readingSpec: boolean;
	setReadingSpec: (v: boolean) => void;
}) {
	const { fail } = useFeedback();
	const [specFileName, setSpecFileName] = useState("");

	const handleOpenAPIFile = async (file: File | undefined) => {
		if (!file) return;
		setReadingSpec(true);
		try {
			set("openapiSpecData", await file.text());
			set("openapiSha256", "");
			setSpecFileName(file.name);
		} catch {
			fail(new Error("无法读取 OpenAPI 文件，请重新选择文件或粘贴规范内容。"));
		} finally {
			setReadingSpec(false);
		}
	};

	return (
		<fieldset className="spec-import">
			<legend>OpenAPI 规范</legend>
			<FileDropzone
				label="上传 OpenAPI 文件"
				className="file-dropzone"
				dragClassName="dragging"
				accept=".json,.yaml,.yml"
				buttonLabel={specFileName ? "更换文件" : "选择 OpenAPI 文件"}
				status={
					readingSpec
						? "正在读取…"
						: specFileName || "支持 .json、.yaml、.yml，也可拖拽文件到此处"
				}
				disabled={readingSpec}
				onFile={(file) => void handleOpenAPIFile(file)}
			/>
			<div className="field">
				<span>规范内容</span>
				<CodeEditor
					language="yaml"
					label="OPENAPI"
					rows={6}
					ariaLabel="OpenAPI 规范内容"
					placeholder="可直接粘贴 JSON 或 YAML"
					value={draft.openapiSpecData}
					readOnly={readingSpec}
					onChange={(next) => set("openapiSpecData", next)}
				/>
			</div>
			<label className="field">
				<span>SHA-256 指纹 (sha256)</span>
				<input
					className="mono"
					placeholder="可选，64 位十六进制摘要"
					value={draft.openapiSha256}
					onChange={(e) => set("openapiSha256", e.target.value)}
				/>
			</label>
			<div className="subcard">
				<div className="card-head">
					<h2>暴露操作 (operations)</h2>
					<button
						type="button"
						className="secondary small"
						onClick={() => {
							const key = nextRowKey();
							setOperationKeys((keys) => [...keys, key]);
							set("openapiOperations", [
								...draft.openapiOperations,
								{ id: "", name: "", readOnly: true },
							]);
						}}
					>
						添加操作
					</button>
				</div>
				{draft.openapiOperations.length === 0 && (
					<p className="dim">至少添加一条操作（例如 GET /pets）</p>
				)}
				{draft.openapiOperations.map((op, i) => (
					<div className="rule-row" key={operationKeys[i]}>
						<input
							className="rule-tool"
							placeholder="操作 ID 或 METHOD /path"
							value={op.id}
							onChange={(e) => {
								const next = [...draft.openapiOperations];
								next[i] = { ...op, id: e.target.value };
								set("openapiOperations", next);
							}}
						/>
						<input
							className="rule-name"
							placeholder="工具名（可选）"
							value={op.name ?? ""}
							onChange={(e) => {
								const next = [...draft.openapiOperations];
								next[i] = { ...op, name: e.target.value };
								set("openapiOperations", next);
							}}
						/>
						<label className="choice toggle">
							<input
								type="checkbox"
								checked={Boolean(op.readOnly)}
								onChange={(e) => {
									const next = [...draft.openapiOperations];
									next[i] = { ...op, readOnly: e.target.checked };
									set("openapiOperations", next);
								}}
							/>
							只读
						</label>
						<button
							type="button"
							className="danger-outline small"
							onClick={() => {
								setOperationKeys((keys) =>
									keys.filter((_, index) => index !== i),
								);
								set(
									"openapiOperations",
									draft.openapiOperations.filter((_, index) => index !== i),
								);
							}}
						>
							删除
						</button>
					</div>
				))}
			</div>
		</fieldset>
	);
}
