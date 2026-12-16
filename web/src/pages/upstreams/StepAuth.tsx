import { Badge, Select } from "../../components/ui.tsx";
import type { UpstreamCapabilities } from "../../lib/types.ts";
import { nextRowKey, type SecretEnvRow } from "./wizardSchema.ts";

export function StepAuth({
	transport,
	caps,
	secretEnvRows,
	setSecretEnvRows,
	httpAuthMode,
	setHttpAuthMode,
	httpHasSaved,
	httpSecretValue,
	setHttpSecretValue,
	httpExternalRef,
	setHttpExternalRef,
}: {
	transport: string;
	caps: UpstreamCapabilities | null;
	secretEnvRows: SecretEnvRow[];
	setSecretEnvRows: React.Dispatch<React.SetStateAction<SecretEnvRow[]>>;
	httpAuthMode: "none" | "store" | "ref";
	setHttpAuthMode: (v: "none" | "store" | "ref") => void;
	httpHasSaved: boolean;
	httpSecretValue: string;
	setHttpSecretValue: (v: string) => void;
	httpExternalRef: string;
	setHttpExternalRef: (v: string) => void;
}) {
	const addSecretEnv = () =>
		setSecretEnvRows((prev) => [
			...prev,
			{
				id: nextRowKey(),
				envName: "",
				mode: "store",
				hasSaved: false,
				value: "",
				externalRef: "",
			},
		]);

	if (transport === "stdio") {
		return (
			<div className="form-stack">
				<div className="subcard">
					<div className="card-head">
						<h2>环境变量凭据</h2>
						{caps && !caps.encryptionEnabled && (
							<Badge tone="warning">未配置 secretKey</Badge>
						)}
						<button
							type="button"
							className="secondary small"
							onClick={addSecretEnv}
						>
							添加变量
						</button>
					</div>
					{secretEnvRows.length === 0 ? (
						<p className="dim">暂无环境变量凭据</p>
					) : (
						secretEnvRows.map((row) => (
							<div className="inline-row" key={row.id}>
								<input
									aria-label="凭据环境变量名"
									placeholder="变量名（如 DATABASE_URI）"
									value={row.envName}
									onChange={(e) =>
										setSecretEnvRows((prev) =>
											prev.map((r) =>
												r.id === row.id
													? { ...r, envName: e.target.value }
													: r,
											),
										)
									}
								/>
								<Select
									label="凭据来源"
									value={row.mode}
									options={[
										{ value: "store", label: "加密存储" },
										{ value: "ref", label: "外部引用" },
									]}
									onChange={(v) =>
										setSecretEnvRows((prev) =>
											prev.map((r) =>
												r.id === row.id
													? { ...r, mode: v as "store" | "ref" }
													: r,
											),
										)
									}
								/>
								{row.mode === "store" ? (
									<input
										type="password"
										placeholder={
											row.hasSaved ? "已加密保存（留空保持不变）" : "输入凭据值"
										}
										value={row.value}
										onChange={(e) =>
											setSecretEnvRows((prev) =>
												prev.map((r) =>
													r.id === row.id
														? { ...r, value: e.target.value }
														: r,
												),
											)
										}
									/>
								) : (
									<input
										aria-label="外部凭据引用"
										placeholder="例如 env:PG_STDIO_TEST_DSN"
										value={row.externalRef}
										onChange={(e) =>
											setSecretEnvRows((prev) =>
												prev.map((r) =>
													r.id === row.id
														? { ...r, externalRef: e.target.value }
														: r,
												),
											)
										}
									/>
								)}
								<button
									type="button"
									className="ghost small"
									onClick={() =>
										setSecretEnvRows((prev) =>
											prev.filter((r) => r.id !== row.id),
										)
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

	return (
		<div className="form-stack">
			<div className="subcard">
				<div className="card-head">
					<h2>鉴权凭据</h2>
					{caps && !caps.encryptionEnabled && (
						<Badge tone="warning">未配置 secretKey</Badge>
					)}
				</div>
				<div className="field">
					凭据来源
					<Select
						label="凭据来源"
						value={httpAuthMode}
						options={[
							{ value: "none", label: "无鉴权" },
							{ value: "store", label: "加密存储" },
							{ value: "ref", label: "外部引用" },
						]}
						onChange={(v) => setHttpAuthMode(v as "none" | "store" | "ref")}
					/>
				</div>
				{httpAuthMode === "store" && (
					<label className="field">
						凭据值（Token / API Key）
						<input
							type="password"
							placeholder={
								httpHasSaved
									? "已加密保存（留空保持不变）"
									: "输入 Token 或 API Key"
							}
							value={httpSecretValue}
							onChange={(e) => setHttpSecretValue(e.target.value)}
						/>
					</label>
				)}
				{httpAuthMode === "ref" && (
					<label className="field">
						外部凭据引用
						<input
							placeholder="例如 env:API_TOKEN 或 oauth:github"
							value={httpExternalRef}
							onChange={(e) => setHttpExternalRef(e.target.value)}
						/>
					</label>
				)}
			</div>
		</div>
	);
}
