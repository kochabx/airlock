import type { UpstreamDraft } from "@/features/upstreams/upstreams.ts";

function optionalInt(raw: string): number | undefined {
	if (!raw.trim()) return undefined;
	const n = Number(raw);
	return Number.isFinite(n) ? n : undefined;
}

export function RuntimeLimitsSection({
	draft,
	set,
	includeTimeout = false,
}: {
	draft: UpstreamDraft;
	set: <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) => void;
	includeTimeout?: boolean;
}) {
	return (
		<details className="disclosure">
			<summary>运行时与熔断限制</summary>
			<div className="form-grid">
				{includeTimeout && (
					<label className="field">
						<span>请求超时 (timeoutSeconds)</span>
						<input
							type="number"
							min={0}
							max={300}
							placeholder="默认"
							value={draft.timeoutSeconds ?? ""}
							onChange={(e) =>
								set("timeoutSeconds", optionalInt(e.target.value))
							}
						/>
					</label>
				)}
				<label className="field">
					<span>最大并发 (maxConcurrency)</span>
					<input
						type="number"
						min={0}
						max={4096}
						placeholder="默认"
						value={draft.maxConcurrency ?? ""}
						onChange={(e) => set("maxConcurrency", optionalInt(e.target.value))}
					/>
				</label>
				<label className="field">
					<span>Schema 检查间隔 (schemaCheckSeconds)</span>
					<input
						type="number"
						min={-1}
						max={86400}
						placeholder="默认"
						value={draft.schemaCheckSeconds ?? ""}
						onChange={(e) =>
							set("schemaCheckSeconds", optionalInt(e.target.value))
						}
					/>
				</label>
				<label className="field">
					<span>响应字节上限 (maxDownstreamBytes)</span>
					<input
						type="number"
						min={0}
						placeholder="默认"
						value={draft.maxDownstreamBytes ?? ""}
						onChange={(e) =>
							set("maxDownstreamBytes", optionalInt(e.target.value))
						}
					/>
				</label>
				<label className="field">
					<span>熔断失败阈值 (failureThreshold)</span>
					<input
						type="number"
						min={0}
						max={100}
						placeholder="默认"
						value={draft.circuitBreakerFailureThreshold ?? ""}
						onChange={(e) =>
							set("circuitBreakerFailureThreshold", optionalInt(e.target.value))
						}
					/>
				</label>
				<label className="field">
					<span>熔断开启秒数 (openSeconds)</span>
					<input
						type="number"
						min={0}
						max={600}
						placeholder="默认"
						value={draft.circuitBreakerOpenSeconds ?? ""}
						onChange={(e) =>
							set("circuitBreakerOpenSeconds", optionalInt(e.target.value))
						}
					/>
				</label>
				<label className="field">
					<span>半开探测次数 (halfOpenMaxCalls)</span>
					<input
						type="number"
						min={0}
						max={20}
						placeholder="默认"
						value={draft.circuitBreakerHalfOpenMaxCalls ?? ""}
						onChange={(e) =>
							set("circuitBreakerHalfOpenMaxCalls", optionalInt(e.target.value))
						}
					/>
				</label>
			</div>
		</details>
	);
}
