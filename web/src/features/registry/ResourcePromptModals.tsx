import type { PromptSpec, ResourceSpec } from "@/features/registry/exports.ts";
import { ExamplePopover } from "@/shared/ui/ExamplePopover.tsx";
import { TagInput } from "@/shared/ui/TagInput.tsx";
import { Modal, Select } from "@/shared/ui/ui.tsx";

export interface ResourceModalState {
	name: string;
	version: number;
	enabled: boolean;
	maxBytesText: string;
	spec: ResourceSpec;
}

export interface PromptModalState {
	name: string;
	version: number;
	enabled: boolean;
	spec: PromptSpec;
}

const sampleResource: ResourceSpec = {
	name: "runbooks",
	upstream: "docs",
	uriTemplate: "file:///docs/{name}.md",
	description: "查询平台运维 Runbook 只读文档",
	allow: ["file:///docs/*", "file:///runbooks/*.md"],
	maxBytes: 262144,
};

const samplePrompt: PromptSpec = {
	name: "k8s.diagnose",
	upstream: "k8s",
	prompt: "diagnose-pod",
	description: "引导排查 Pod CrashLoopBackOff 与启动异常的标准提示词",
};

function UpstreamField({
	value,
	options,
	onChange,
}: {
	value: string;
	options: string[];
	onChange: (v: string) => void;
}) {
	if (options.length === 0) {
		return (
			<label className="field">
				<span>上游</span>
				<input
					placeholder="例如 k8s 或 docs"
					value={value}
					onChange={(e) => onChange(e.target.value)}
				/>
			</label>
		);
	}
	const list =
		value && !options.includes(value) ? [value, ...options] : options;
	return (
		<div className="field">
			<span>上游</span>
			<Select
				label="上游"
				value={value}
				options={[
					{ value: "", label: "选择上游…" },
					...list.map((u) => ({ value: u, label: u })),
				]}
				onChange={onChange}
			/>
		</div>
	);
}

export function ResourcePromptModals({
	resModal,
	setResModal,
	promptModal,
	setPromptModal,
	upstreamOptions,
	busy,
	onSaveResource,
	onSavePrompt,
	onCopy,
}: {
	resModal: ResourceModalState | null;
	setResModal: (m: ResourceModalState | null) => void;
	promptModal: PromptModalState | null;
	setPromptModal: (m: PromptModalState | null) => void;
	upstreamOptions: string[];
	busy: boolean;
	onSaveResource: () => void;
	onSavePrompt: () => void;
	onCopy: (text: string) => void;
}) {
	return (
		<>
			<Modal
				open={resModal !== null}
				title={resModal?.version ? `编辑资源 ${resModal.name}` : "新增资源"}
				onClose={() => setResModal(null)}
			>
				{resModal && (
					<div className="form-stack">
						<div className="card-head">
							<span className="dim small">
								配置下游只读资源 URI 模板与白名单
							</span>
							<ExamplePopover
								title="暴露资源示例"
								fields={[
									{
										name: "uriTemplate",
										desc: "MCP 资源 URI 模板（如 file:///docs/{name}.md）",
									},
									{
										name: "allow",
										desc: "允许读取的 URI 模式白名单（至少一条）",
									},
									{
										name: "maxBytes",
										desc: "单次读取最大字节数（0..1048576）",
									},
								]}
								code={JSON.stringify(sampleResource, null, 2)}
								onApply={() =>
									setResModal({
										...resModal,
										name: resModal.name || sampleResource.name || "runbooks",
										maxBytesText: String(sampleResource.maxBytes),
										spec: {
											...sampleResource,
											upstream:
												resModal.spec.upstream ||
												upstreamOptions[0] ||
												sampleResource.upstream,
										},
									})
								}
								onCopy={() => onCopy(JSON.stringify(sampleResource, null, 2))}
							/>
						</div>
						<div className="form-grid-2">
							<label className="field">
								<span>暴露名称</span>
								<input
									disabled={resModal.version > 0}
									placeholder="例如 runbooks"
									value={resModal.name}
									onChange={(e) =>
										setResModal({ ...resModal, name: e.target.value })
									}
								/>
							</label>
							<UpstreamField
								value={resModal.spec.upstream}
								options={upstreamOptions}
								onChange={(upstream) =>
									setResModal({
										...resModal,
										spec: { ...resModal.spec, upstream },
									})
								}
							/>
							<label className="field wide">
								<span>URI 模板 (uriTemplate)</span>
								<input
									className="mono"
									placeholder="例如 file:///docs/{name}.md"
									value={resModal.spec.uriTemplate}
									onChange={(e) =>
										setResModal({
											...resModal,
											spec: { ...resModal.spec, uriTemplate: e.target.value },
										})
									}
								/>
							</label>
							<label className="field wide">
								<span>描述 (description)</span>
								<input
									placeholder="告诉 Agent 这个资源提供什么只读数据"
									value={resModal.spec.description}
									onChange={(e) =>
										setResModal({
											...resModal,
											spec: { ...resModal.spec, description: e.target.value },
										})
									}
								/>
							</label>
							<div className="field wide">
								<span>允许访问的 URI 白名单 (allow)</span>
								<TagInput
									ariaLabel="URI 白名单"
									mono
									placeholder="例如 file:///docs/*，回车添加"
									values={resModal.spec.allow}
									onChange={(allow) =>
										setResModal({
											...resModal,
											spec: { ...resModal.spec, allow },
										})
									}
								/>
							</div>
							<label className="field">
								<span>最大返回字节数 (maxBytes，可选)</span>
								<input
									type="number"
									min={0}
									max={1048576}
									placeholder="例如 262144"
									value={resModal.maxBytesText}
									onChange={(e) =>
										setResModal({ ...resModal, maxBytesText: e.target.value })
									}
								/>
							</label>
						</div>
						<label className="check">
							<input
								type="checkbox"
								checked={resModal.enabled}
								onChange={(e) =>
									setResModal({ ...resModal, enabled: e.target.checked })
								}
							/>
							<span>启用此资源暴露</span>
						</label>
						<div className="card-foot">
							<button
								type="button"
								className="secondary"
								onClick={() => setResModal(null)}
							>
								取消
							</button>
							<button
								type="button"
								className="primary"
								disabled={busy}
								onClick={onSaveResource}
							>
								保存
							</button>
						</div>
					</div>
				)}
			</Modal>

			<Modal
				open={promptModal !== null}
				title={
					promptModal?.version ? `编辑提示词 ${promptModal.name}` : "新增提示词"
				}
				onClose={() => setPromptModal(null)}
			>
				{promptModal && (
					<div className="form-stack">
						<div className="card-head">
							<span className="dim small">
								绑定下游 MCP Server 已注册的提示词模板
							</span>
							<ExamplePopover
								title="暴露提示词示例"
								fields={[
									{
										name: "prompt",
										desc: "下游 MCP Server 注册的 prompt 名称",
									},
									{ name: "description", desc: "说明该提示词模板的适用场景" },
								]}
								code={JSON.stringify(samplePrompt, null, 2)}
								onApply={() =>
									setPromptModal({
										...promptModal,
										name:
											promptModal.name || samplePrompt.name || "k8s.diagnose",
										spec: {
											...samplePrompt,
											upstream:
												promptModal.spec.upstream ||
												upstreamOptions[0] ||
												samplePrompt.upstream,
										},
									})
								}
								onCopy={() => onCopy(JSON.stringify(samplePrompt, null, 2))}
							/>
						</div>
						<div className="form-grid-2">
							<label className="field">
								<span>暴露名称</span>
								<input
									disabled={promptModal.version > 0}
									placeholder="例如 k8s.diagnose"
									value={promptModal.name}
									onChange={(e) =>
										setPromptModal({ ...promptModal, name: e.target.value })
									}
								/>
							</label>
							<UpstreamField
								value={promptModal.spec.upstream}
								options={upstreamOptions}
								onChange={(upstream) =>
									setPromptModal({
										...promptModal,
										spec: { ...promptModal.spec, upstream },
									})
								}
							/>
							<label className="field wide">
								<span>下游提示词名 (prompt)</span>
								<input
									className="mono"
									placeholder="下游 MCP Server 中注册的 prompt 名称"
									value={promptModal.spec.prompt}
									onChange={(e) =>
										setPromptModal({
											...promptModal,
											spec: { ...promptModal.spec, prompt: e.target.value },
										})
									}
								/>
							</label>
							<label className="field wide">
								<span>描述 (description)</span>
								<input
									placeholder="说明该提示词模板的用途"
									value={promptModal.spec.description}
									onChange={(e) =>
										setPromptModal({
											...promptModal,
											spec: {
												...promptModal.spec,
												description: e.target.value,
											},
										})
									}
								/>
							</label>
						</div>
						<label className="check">
							<input
								type="checkbox"
								checked={promptModal.enabled}
								onChange={(e) =>
									setPromptModal({ ...promptModal, enabled: e.target.checked })
								}
							/>
							<span>启用此提示词暴露</span>
						</label>
						<div className="card-foot">
							<button
								type="button"
								className="secondary"
								onClick={() => setPromptModal(null)}
							>
								取消
							</button>
							<button
								type="button"
								className="primary"
								disabled={busy}
								onClick={onSavePrompt}
							>
								保存
							</button>
						</div>
					</div>
				)}
			</Modal>
		</>
	);
}
