import type { UpstreamDraft } from "../../lib/upstreams.ts";

export function StepTransportHTTP({
	draft,
	set,
}: {
	draft: UpstreamDraft;
	set: <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) => void;
}) {
	return (
		<>
			<div className="form-grid">
				<label className="field">
					Endpoint URL
					<input
						value={draft.endpoint}
						placeholder="https://k8s-mcp.prod.svc:8443/mcp"
						onChange={(e) => set("endpoint", e.target.value)}
					/>
				</label>
			</div>
			<details className="disclosure">
				<summary>连接选项</summary>
				<div className="form-stack">
					<label className="field">
						自定义鉴权 Header
						<input
							value={draft.header}
							placeholder="Authorization"
							onChange={(e) => set("header", e.target.value)}
						/>
					</label>
					<label className="choice toggle">
						<input
							type="checkbox"
							checked={draft.allowPrivateNetwork}
							onChange={(e) => set("allowPrivateNetwork", e.target.checked)}
						/>
						允许连接内网服务
					</label>
				</div>
			</details>
		</>
	);
}
