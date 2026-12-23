import { useEffect } from "react";
import { fmtMS, Result } from "@/features/audit/auditUtils.tsx";
import { fmtTime } from "@/shared/lib/format.ts";
import type { AuditEvent } from "@/shared/lib/types.ts";
import { Badge, Icon, icons, Tags } from "@/shared/ui/ui.tsx";

function compactEvent(e: AuditEvent): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(e)) {
		if (v === undefined || v === null || v === "" || v === 0 || v === false)
			continue;
		if (Array.isArray(v) && v.length === 0) continue;
		if (
			typeof v === "object" &&
			!Array.isArray(v) &&
			Object.keys(v).length === 0
		)
			continue;
		out[k] = v;
	}
	return out;
}

export function AuditDetailDrawer({
	event: e,
	onClose,
	onCopy,
}: {
	event: AuditEvent;
	onClose: () => void;
	onCopy: (text: string) => void;
}) {
	const compact = compactEvent(e);
	const rawJSON = JSON.stringify(compact, null, 2);
	const scopeTags = Object.entries(e.scopes ?? {}).flatMap(([k, vs]) =>
		vs.map((v) => `${k}:${v}`),
	);
	const dlpTags = Object.entries(e.dlpFindings ?? {})
		.filter(([, n]) => n > 0)
		.map(([k, n]) => `${k} × ${n}`);
	const injectionTags = (e.injection ?? []).filter(Boolean);
	const outcome = e.result;

	useEffect(() => {
		const onKey = (ev: KeyboardEvent) => {
			if (ev.key === "Escape") {
				ev.preventDefault();
				onClose();
			}
		};
		document.addEventListener("keydown", onKey);
		return () => document.removeEventListener("keydown", onKey);
	}, [onClose]);

	return (
		<>
			<button
				type="button"
				className="inspector-scrim"
				aria-label="关闭事件详情"
				tabIndex={-1}
				onClick={onClose}
			/>
			<aside className="inspector-sheet open" aria-label="事件详情">
				<div className="inspector-head">
					<div className="inspector-title">事件详情</div>
					<button
						type="button"
						className="close-btn"
						aria-label="关闭"
						onClick={onClose}
					>
						<Icon d={icons.close} />
					</button>
				</div>
				<div className="meta-grid">
					<span className="meta-k">时间</span>
					<span className="meta-v mono">{fmtTime(e.time)}</span>
					{e.trace_id && (
						<>
							<span className="meta-k">Trace ID</span>
							<span className="meta-v mono">{e.trace_id}</span>
						</>
					)}
					{e.principal && (
						<>
							<span className="meta-k">主体</span>
							<span className="meta-v">{e.principal}</span>
						</>
					)}
					{e.agent && (
						<>
							<span className="meta-k">Agent</span>
							<span className="meta-v mono">{e.agent}</span>
						</>
					)}
					{e.client_ip && (
						<>
							<span className="meta-k">来源 IP</span>
							<span className="meta-v mono">{e.client_ip}</span>
						</>
					)}
					{e.upstream && (
						<>
							<span className="meta-k">上游</span>
							<span className="meta-v mono">{e.upstream}</span>
						</>
					)}
					{e.tool && (
						<>
							<span className="meta-k">工具</span>
							<span className="meta-v mono">{e.tool}</span>
						</>
					)}
					{e.policy_version && (
						<>
							<span className="meta-k">策略版本</span>
							<span className="meta-v mono">{e.policy_version}</span>
						</>
					)}
					{e.decision && (
						<>
							<span className="meta-k">决策</span>
							<span className="meta-v">
								<Badge value={e.decision} />
							</span>
						</>
					)}
					{outcome && (
						<>
							<span className="meta-k">结果</span>
							<span className="meta-v">
								<Result result={outcome} />
							</span>
						</>
					)}
					{e.reason && (
						<>
							<span className="meta-k">原因</span>
							<span className="meta-v mono">{e.reason}</span>
						</>
					)}
					{e.error && (
						<>
							<span className="meta-k">错误信息</span>
							<span
								className="meta-v mono"
								style={{ color: "var(--accent-rose)" }}
							>
								{e.error}
							</span>
						</>
					)}
					{scopeTags.length > 0 && (
						<>
							<span className="meta-k">作用域</span>
							<span className="meta-v">
								<Tags values={scopeTags} />
							</span>
						</>
					)}
					{e.plan_id && (
						<>
							<span className="meta-k">审批单</span>
							<span className="meta-v mono">{e.plan_id}</span>
						</>
					)}
					{e.jit_grant && (
						<>
							<span className="meta-k">临时授权</span>
							<span className="meta-v mono">{e.jit_grant}</span>
						</>
					)}
					{e.execution_id && (
						<>
							<span className="meta-k">执行 ID</span>
							<span className="meta-v mono">{e.execution_id}</span>
						</>
					)}
					{dlpTags.length > 0 && (
						<>
							<span className="meta-k">脱敏命中</span>
							<span className="meta-v">
								<Tags values={dlpTags} />
							</span>
						</>
					)}
					{injectionTags.length > 0 && (
						<>
							<span className="meta-k">注入告警</span>
							<span className="meta-v audit-injection-tags">
								<Tags values={injectionTags} />
							</span>
						</>
					)}
					{Boolean(e.argument_count) && (
						<>
							<span className="meta-k">参数数</span>
							<span className="meta-v mono">{e.argument_count}</span>
						</>
					)}
					{Boolean(e.downstream_ms) && (
						<>
							<span className="meta-k">耗时</span>
							<span className="meta-v mono">{fmtMS(e.downstream_ms)}</span>
						</>
					)}
					{Boolean(e.estimated_tokens) && (
						<>
							<span className="meta-k">Token</span>
							<span className="meta-v mono">
								{e.estimated_tokens?.toLocaleString()}
							</span>
						</>
					)}
				</div>
				<details className="disclosure audit-raw-disclosure">
					<summary>原始字段</summary>
					<div className="code-wrap">
						<button
							type="button"
							className="code-copy-btn"
							aria-label="复制 JSON"
							onClick={() => onCopy(rawJSON)}
						>
							复制
						</button>
						<pre className="code-block">{rawJSON}</pre>
					</div>
				</details>
			</aside>
		</>
	);
}
