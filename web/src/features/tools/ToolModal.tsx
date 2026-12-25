import { transportLabel } from "@/features/upstreams/upstreams.ts";
import type { ToolView } from "@/shared/lib/types.ts";
import { Modal } from "@/shared/ui/ui.tsx";

export function ToolModal({
	selected,
	onClose,
}: {
	selected: ToolView | null;
	onClose: () => void;
}) {
	const locks = Object.entries(selected?.paramLocks ?? {});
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
				<>
					<p className="detail-line">
						{selected.upstream} · {transportLabel(selected.protocol)}
						{selected.access ? ` · ${selected.access}` : ""}
						{selected.scope
							? ` · 作用域 ${selected.scope}${selected.scopeArg ? ` (${selected.scopeArg})` : ""}`
							: ""}
						{selected.approval ? " · 需审批" : ""}
					</p>
					{selected.impact && (
						<p className="detail-line">影响说明：{selected.impact}</p>
					)}
					{selected.aliases?.length ? (
						<p className="detail-line">别名：{selected.aliases.join("、")}</p>
					) : null}
					{selected.keywords?.length ? (
						<p className="detail-line mono">
							关键词：{selected.keywords.join(", ")}
						</p>
					) : null}
					{selected.roles.length > 0 && (
						<p className="detail-line">角色：{selected.roles.join("、")}</p>
					)}
					{(selected.timeoutSeconds ||
						selected.retries ||
						selected.concurrency ||
						selected.ratePerSecond ||
						selected.cacheSeconds ||
						selected.maxBytes ||
						selected.maxLines ||
						selected.maxTokens) && (
						<p className="detail-line mono">
							限流：
							{[
								selected.timeoutSeconds &&
									`timeout=${selected.timeoutSeconds}s`,
								selected.retries && `retries=${selected.retries}`,
								selected.concurrency && `concurrency=${selected.concurrency}`,
								selected.ratePerSecond && `rate=${selected.ratePerSecond}/s`,
								selected.cacheSeconds && `cache=${selected.cacheSeconds}s`,
								selected.maxBytes && `maxBytes=${selected.maxBytes}`,
								selected.maxLines && `maxLines=${selected.maxLines}`,
								selected.maxTokens && `maxTokens=${selected.maxTokens}`,
							]
								.filter(Boolean)
								.join(" · ")}
						</p>
					)}
					{selected.redactFields?.length ? (
						<p className="detail-line mono">
							脱敏字段：{selected.redactFields.join(", ")}
						</p>
					) : null}
					{selected.canonical?.kind && (
						<p className="detail-line mono">
							Canonical：{selected.canonical.kind}
							{selected.canonical.arg ? ` (${selected.canonical.arg})` : ""}
						</p>
					)}
					{selected.secretRef && (
						<p className="detail-line mono">凭据：{selected.secretRef}</p>
					)}
					{(selected.dryRunTool || selected.statusTool) && (
						<p className="detail-line mono">
							写操作安全：
							{[
								selected.dryRunTool && `dryRun=${selected.dryRunTool}`,
								selected.statusTool && `status=${selected.statusTool}`,
							]
								.filter(Boolean)
								.join(" · ")}
						</p>
					)}
					{selected.contextArgs &&
						Object.keys(selected.contextArgs).length > 0 && (
							<p className="detail-line mono">
								contextArgs：{JSON.stringify(selected.contextArgs)}
							</p>
						)}
					{locks.length > 0 && (
						<>
							<h3>参数锁</h3>
							{locks.map(([key, value]) => (
								<p className="detail-line mono" key={key}>
									{key} = {JSON.stringify(value)}
								</p>
							))}
						</>
					)}
				</>
			)}
		</Modal>
	);
}
