import { useState } from "react";
import {
	exportToolsSnapshot,
	useImportSnapshotMutation,
} from "@/features/tools/queries.ts";
import type { Snapshot } from "@/shared/lib/types.ts";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";
import { FileDropzone } from "@/shared/ui/FileDropzone.tsx";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { Icon, icons, Modal } from "@/shared/ui/ui.tsx";

export function ConfigImportExportModal({
	open,
	onClose,
}: {
	open: boolean;
	onClose: () => void;
}) {
	const { guard, notify, fail, copy } = useFeedback();
	const importMutation = useImportSnapshotMutation();
	const [exporting, setExporting] = useState(false);
	const busy = importMutation.isPending || exporting;
	const [fileName, setFileName] = useState("");
	const [jsonText, setJsonText] = useState("");
	const [approve, setApprove] = useState(false);

	const readFile = (file: File | undefined) => {
		if (!file) return;
		setFileName(file.name);
		void file.text().then(setJsonText);
	};

	const handleImport = async () => {
		if (!jsonText.trim()) {
			fail(new Error("请粘贴或上传 JSON 快照"));
			return;
		}
		let parsed: Snapshot;
		try {
			parsed = JSON.parse(jsonText) as Snapshot;
		} catch (err) {
			fail(err);
			return;
		}
		try {
			const res = await importMutation.mutateAsync({
				snapshot: parsed,
				approve,
			});
			if (res && typeof res === "object") {
				notify(
					`已导入快照（工具 ${res.tools ?? 0}，资源 ${res.resources ?? 0}，提示词 ${res.prompts ?? 0}）`,
				);
				onClose();
			}
		} catch {
			// Handled by useConsoleMutation.
		}
	};

	const handleExport = () => {
		if (exporting) return;
		setExporting(true);
		void guard(async () => {
			try {
				const snap = await exportToolsSnapshot();
				const raw = JSON.stringify(snap, null, 2);
				const blob = new Blob([raw], {
					type: "application/json;charset=utf-8",
				});
				const url = URL.createObjectURL(blob);
				const a = document.createElement("a");
				a.href = url;
				a.download = "airlock-tools-snapshot.json";
				a.click();
				URL.revokeObjectURL(url);
				notify("已导出目录快照");
			} finally {
				setExporting(false);
			}
		});
	};

	return (
		<Modal open={open} title="目录快照导入与导出" onClose={onClose}>
			<div className="form-stack">
				<div className="inline-row">
					<button
						type="button"
						className="secondary"
						disabled={busy}
						onClick={handleExport}
					>
						<Icon d={icons.download} />
						导出当前目录快照 (.json)
					</button>
					<button
						type="button"
						className="ghost small"
						disabled={!jsonText.trim()}
						onClick={() => void copy(jsonText)}
					>
						复制当前内容
					</button>
				</div>

				<FileDropzone
					accept=".json,application/json"
					label="拖拽快照 JSON 文件到此处，或点击选择"
					buttonLabel="选择文件"
					status={fileName || "未选择文件"}
					className="dropzone"
					dragClassName="dragging"
					onFile={readFile}
				/>

				<div className="field">
					<span>快照 JSON 内容</span>
					<CodeEditor
						language="json"
						value={jsonText}
						onChange={setJsonText}
						placeholder='{"tools": [...], "resources": [...], "prompts": [...]}'
					/>
				</div>

				<label className="check-line">
					<input
						type="checkbox"
						checked={approve}
						onChange={(e) => setApprove(e.target.checked)}
					/>
					<span>同时激活工具（需服务器端签名确认）</span>
				</label>

				<div className="card-foot">
					<button
						type="button"
						className="secondary"
						disabled={busy}
						onClick={onClose}
					>
						取消
					</button>
					<button
						type="button"
						className="primary"
						disabled={busy}
						onClick={() => void handleImport()}
					>
						导入快照
					</button>
				</div>
			</div>
		</Modal>
	);
}
