import type { ToolAccess } from "@/features/registry/exports.ts";
import { transportLabel } from "@/features/upstreams/upstreams.ts";
import type { RegistryTool, Snapshot } from "@/shared/lib/types.ts";
import { SuggestInput, type SuggestOption } from "@/shared/ui/SuggestInput.tsx";
import { Modal } from "@/shared/ui/ui.tsx";

const batchScopeSuggestions: SuggestOption[] = [
	{ value: "namespace", hint: "Kubernetes 命名空间" },
	{ value: "database", hint: "数据库实例 / 库名" },
	{ value: "cluster", hint: "集群维度" },
	{ value: "upstream", hint: "仅按上游粒度控制" },
];

export function RegistryBatchBar({
	count,
	busy,
	batchScope,
	setBatchScope,
	batchScopeArg,
	setBatchScopeArg,
	onClear,
	onBatchExpose,
}: {
	count: number;
	busy: boolean;
	batchScope: string;
	setBatchScope: (v: string) => void;
	batchScopeArg: string;
	setBatchScopeArg: (v: string) => void;
	onClear: () => void;
	onBatchExpose: (access: ToolAccess) => void;
}) {
	return (
		<div className="batch-bar">
			<div className="batch-bar-left">
				<span className="batch-bar-summary">
					已选 <strong>{count}</strong> 项
					<button
						type="button"
						className="ghost small"
						disabled={busy}
						onClick={onClear}
					>
						取消选择
					</button>
				</span>
				<span className="batch-bar-divider" aria-hidden="true" />
				<div className="batch-scope-fields">
					<span className="batch-scope-label">作用域</span>
					<SuggestInput
						ariaLabel="批量作用域"
						maxLength={64}
						placeholder="可选，如 namespace"
						value={batchScope}
						suggestions={batchScopeSuggestions}
						onChange={(next) => {
							setBatchScope(next);
							if (!next.trim()) setBatchScopeArg("");
						}}
					/>
					{batchScope.trim() && (
						<>
							<span className="batch-scope-label">参数名</span>
							<input
								aria-label="批量作用域参数名"
								maxLength={64}
								placeholder="默认同 scope"
								value={batchScopeArg}
								onChange={(e) => setBatchScopeArg(e.target.value)}
							/>
						</>
					)}
				</div>
			</div>
			<div className="batch-bar-actions">
				<button
					type="button"
					className="primary small"
					disabled={busy}
					onClick={() => onBatchExpose("read")}
				>
					批量暴露为只读 (read)
				</button>
				<button
					type="button"
					className="secondary small"
					disabled={busy}
					onClick={() => onBatchExpose("write")}
				>
					批量设为写操作 (write)
				</button>
				<button
					type="button"
					className="danger-outline small"
					disabled={busy}
					onClick={() => onBatchExpose("deny")}
				>
					批量禁止 (deny)
				</button>
			</div>
		</div>
	);
}

export function RegistryToolModal({
	selected,
	canViewLocks,
	locksError,
	exports,
	locks,
	onClose,
}: {
	selected: RegistryTool | null;
	canViewLocks: boolean;
	locksError: boolean;
	exports: Snapshot["exports"] | null;
	locks: [string, unknown][];
	onClose: () => void;
}) {
	return (
		<Modal
			open={selected !== null}
			title={selected?.name ?? ""}
			onClose={onClose}
		>
			{selected?.description && (
				<p className="detail-line">{selected.description}</p>
			)}
			{selected && (
				<p className="detail-line">
					{selected.upstream} · {transportLabel(selected.protocol)}
				</p>
			)}
			{canViewLocks && (
				<>
					<h3>参数锁</h3>
					{locksError && (
						<p role="alert">读取参数锁失败，请重新打开工具详情。</p>
					)}
					{!locksError && exports === null && (
						<p role="status">正在读取参数锁…</p>
					)}
					{exports !== null && locks.length === 0 && (
						<p className="detail-line">未配置参数锁</p>
					)}
					{locks.length > 0 &&
						locks.map(([key, value]) => (
							<p className="detail-line mono" key={key}>
								{key} = {JSON.stringify(value)}
							</p>
						))}
				</>
			)}
		</Modal>
	);
}
