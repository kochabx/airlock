import { useState } from "react";
import { exportConfigYAML } from "@/features/registry/exports.ts";
import { useImportConfigMutation } from "@/features/registry/queries.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { FileDropzone } from "@/shared/ui/FileDropzone.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { SegmentedSwitch } from "@/shared/ui/SegmentedSwitch.tsx";
import { Icon, icons, Modal } from "@/shared/ui/ui.tsx";

const sampleYAML = `tools:
  - name: k8s.pods_log
    upstream: k8s
    tool: pods_log
    description: 读取 Pod 容器日志（tail 最大 2000 行）
    access: read
    scope: namespace
    timeoutSeconds: 20
    retries: 1
    concurrency: 4
    maxBytes: 262144
    maxLines: 2000

rules:
  - name: k8s-read
    upstream: k8s
    match:
      - namespaces_list
      - pods_list
      - pods_get
    access: read
    scope: namespace
    timeoutSeconds: 20
    retries: 1
    maxBytes: 262144
    cacheSeconds: 5`;

export function ConfigImportExportModal({
	open,
	onClose,
}: {
	open: boolean;
	onClose: () => void;
}) {
	const { guard, notify, fail, askTOTP, copy } = useFeedback();
	const importMutation = useImportConfigMutation();
	const [exporting, setExporting] = useState(false);
	const busy = importMutation.isPending || exporting;
	const [fileName, setFileName] = useState("");
	const [yamlText, setYamlText] = useState("");
	const [mode, setMode] = useState<"create-only" | "replace">("create-only");

	const readFile = (file: File | undefined) => {
		if (!file) return;
		setFileName(file.name);
		void file.text().then(setYamlText);
	};

	const handleImport = async () => {
		if (!yamlText.trim()) {
			fail(new Error("请粘贴或上传 YAML 配置"));
			return;
		}
		const res = await askTOTP(
			"导入 YAML 配置",
			"请输入管理员 TOTP 验证码以导入配置",
			(code) =>
				importMutation.mutateAsync({ yaml: yamlText, mode, totp: code }),
			"导入",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (res === null) return;
		notify(
			res && typeof res === "object" && "imported" in res
				? `已导入 ${res.imported} 条配置（${res.mode}）`
				: "已导入配置",
		);
		onClose();
	};

	const handleExport = () => {
		if (exporting) return;
		setExporting(true);
		void guard(async () => {
			try {
				const raw = await exportConfigYAML();
				const blob = new Blob([raw], {
					type: "application/yaml;charset=utf-8",
				});
				const url = URL.createObjectURL(blob);
				const a = document.createElement("a");
				a.href = url;
				a.download = "airlock-exports.yaml";
				a.click();
				URL.revokeObjectURL(url);
				notify("已导出 YAML 配置快照");
			} finally {
				setExporting(false);
			}
		});
	};

	return (
		<Modal open={open} title="导入 / 导出 YAML 配置" onClose={onClose}>
			<div className="yaml-snapshot-bar">
				<span>导入业务配置快照 (tools / rules / resources / prompts)</span>
				<button
					type="button"
					className="secondary small btn-icon-label"
					disabled={busy}
					onClick={() => void handleExport()}
				>
					<Icon d={icons.download} />
					下载当前 YAML 快照
				</button>
			</div>

			<div className="field">
				<span>从本地 YAML 文件读取</span>
				<FileDropzone
					label="选择或拖拽 YAML 文件"
					className="spec-import-picker"
					dragClassName="drag-over"
					accept=".yaml,.yml,application/yaml,text/yaml"
					buttonLabel={fileName ? "更换文件" : "选择 YAML 文件"}
					status={fileName || "支持 .yaml、.yml，也可拖拽文件到此处"}
					disabled={busy}
					onFile={readFile}
				>
					{fileName && (
						<button
							type="button"
							className="ghost small"
							disabled={busy}
							onClick={() => {
								setFileName("");
								setYamlText("");
							}}
						>
							清除
						</button>
					)}
				</FileDropzone>
			</div>

			<div className="field">
				<div className="card-head">
					<span>YAML 内容</span>
					<ExamplePopover
						title="YAML 业务配置示例"
						fields={[
							{
								name: "upstreams",
								desc: "可选，批量定义动态上游地址与熔断参数",
							},
							{
								name: "tools",
								desc: "显式单工具配置（支持覆盖描述、Schema、限流）",
							},
							{
								name: "rules",
								desc: "按优先级从上到下匹配的批量暴露规则（支持 YAML 锚点）",
							},
							{
								name: "resources / prompts",
								desc: "可选，按白名单暴露下游只读资源与提示词",
							},
						]}
						code={sampleYAML}
						onApply={() => setYamlText(sampleYAML)}
						onCopy={() => void copy(sampleYAML)}
					/>
				</div>
				<CodeEditor
					language="yaml"
					rows={11}
					ariaLabel="YAML 内容"
					disabled={busy}
					placeholder={
						"tools:\n  - name: k8s.pods_log\n    ...\nrules:\n  - upstream: k8s\n    ..."
					}
					value={yamlText}
					onChange={setYamlText}
				/>
			</div>

			<div className="field">
				<span>导入模式</span>
				<SegmentedSwitch
					label="导入模式"
					value={mode}
					options={[
						{ value: "create-only", label: "仅增量创建 (create-only)" },
						{ value: "replace", label: "全量覆盖 (replace)" },
					]}
					onChange={setMode}
				/>
			</div>

			<div className="card-foot">
				<button
					type="button"
					className="secondary"
					disabled={busy}
					onClick={onClose}
				>
					关闭
				</button>
				<button
					type="button"
					className="primary"
					disabled={busy || !yamlText.trim()}
					onClick={() => void handleImport()}
				>
					{busy ? "导入中…" : "确认导入"}
				</button>
			</div>
		</Modal>
	);
}
