import { Select } from "../../components/ui.tsx";
import type { UpstreamCapabilities } from "../../lib/types.ts";
import type { UpstreamDraft } from "../../lib/upstreams.ts";
import { nextRowKey, type EnvRow } from "./wizardSchema.ts";

export function StepTransportStdio({
	draft,
	set,
	caps,
	envRows,
	setEnvRows,
}: {
	draft: UpstreamDraft;
	set: <K extends keyof UpstreamDraft>(k: K, v: UpstreamDraft[K]) => void;
	caps: UpstreamCapabilities | null;
	envRows: EnvRow[];
	setEnvRows: React.Dispatch<React.SetStateAction<EnvRow[]>>;
}) {
	const networkOptions = [
		{ value: "none", label: "none（无网络，推荐）" },
		...(caps?.isolatedNetwork
			? [{ value: "isolated", label: "isolated（隔离网络）" }]
			: []),
		...(caps?.allowHostNetwork
			? [{ value: "host", label: "host（宿主机网络）" }]
			: []),
	];

	return (
		<div className="form-stack">
			{caps && !caps.containerEnabled && (
				<div className="callout warn">
					<p>
						容器型 MCP 需要启用 Airlock Runner（设置 AIRLOCK_RUNNER_ENDPOINT 或
						Helm runner.enabled=true）。
					</p>
				</div>
			)}
			<div className="form-pair">
				<label className="field">
					OCI 镜像
					<input
						value={draft.image}
						placeholder="ghcr.io/modelcontextprotocol/server-github:latest"
						onChange={(e) => set("image", e.target.value)}
					/>
				</label>
				<label className="field">
					启动参数
					<input
						value={draft.argsText}
						placeholder="--stdio"
						onChange={(e) => set("argsText", e.target.value)}
					/>
				</label>
			</div>
			<details className="disclosure">
				<summary>资源与网络</summary>
				<div className="form-grid">
					<div className="field">
						容器网络
						<Select
							label="容器网络"
							value={draft.network}
							options={networkOptions}
							onChange={(v) => set("network", v as UpstreamDraft["network"])}
						/>
					</div>
					<label className="field">
						内存上限 (MB)
						<input
							type="number"
							min={64}
							max={8192}
							value={draft.memoryMb}
							onChange={(e) => set("memoryMb", Number(e.target.value))}
						/>
					</label>
					<label className="field">
						CPU 核数
						<input
							type="number"
							step="0.25"
							min={0.1}
							max={16}
							value={draft.cpus}
							onChange={(e) => set("cpus", Number(e.target.value))}
						/>
					</label>
					<label className="field">
						PID 上限
						<input
							type="number"
							min={16}
							max={4096}
							value={draft.pidsLimit}
							onChange={(e) => set("pidsLimit", Number(e.target.value))}
						/>
					</label>
				</div>
			</details>
			<div className="subcard">
				<div className="card-head">
					<h2>环境变量</h2>
					<button
						type="button"
						className="secondary small"
						onClick={() =>
							setEnvRows((prev) => [
								...prev,
								{ id: nextRowKey(), key: "", value: "" },
							])
						}
					>
						添加变量
					</button>
				</div>
				{envRows.length === 0 ? (
					<p className="dim">暂无普通环境变量</p>
				) : (
					envRows.map((row) => (
						<div className="inline-row" key={row.id}>
							<input
								placeholder="变量名（如 LOG_LEVEL）"
								value={row.key}
								onChange={(e) =>
									setEnvRows((prev) =>
										prev.map((r) =>
											r.id === row.id ? { ...r, key: e.target.value } : r,
										),
									)
								}
							/>
							<input
								placeholder="变量值"
								value={row.value}
								onChange={(e) =>
									setEnvRows((prev) =>
										prev.map((r) =>
											r.id === row.id ? { ...r, value: e.target.value } : r,
										),
									)
								}
							/>
							<button
								type="button"
								className="ghost small"
								onClick={() =>
									setEnvRows((prev) => prev.filter((r) => r.id !== row.id))
								}
							>
								移除
							</button>
						</div>
					))
				)}
			</div>
		</div>
	);
}
