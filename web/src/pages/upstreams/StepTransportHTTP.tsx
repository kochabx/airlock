import { useId } from "react";
import type { UpstreamDraft } from "../../lib/upstreams.ts";

export function StepTransportHTTP({
	draft,
	set,
}: {
	draft: UpstreamDraft;
	set: <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) => void;
}) {
	const authHint = useId();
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
							aria-describedby={
								draft.transport === "http" ? authHint : undefined
							}
							onChange={(e) => set("header", e.target.value)}
						/>
					</label>
					{draft.transport === "http" && (
						<small id={authHint} className="dim">
							留空时，凭据只填 Token，Airlock 会自动加上 Bearer 前缀。填写
							Authorization 时，凭据需填完整的 Bearer Token。
						</small>
					)}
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
