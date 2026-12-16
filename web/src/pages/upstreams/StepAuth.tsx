import { CodeEditor, type CodeLanguage } from "../../components/CodeEditor.tsx";
import { Badge, Select } from "../../components/ui.tsx";
import type { UpstreamCapabilities } from "../../lib/types.ts";
import { type ContainerSecretRow, nextRowKey } from "./wizardSchema.ts";

export function StepAuth({
	transport,
	caps,
	secretRows,
	setSecretRows,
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
	secretRows: ContainerSecretRow[];
	setSecretRows: React.Dispatch<React.SetStateAction<ContainerSecretRow[]>>;
	httpAuthMode: "none" | "store" | "ref";
	setHttpAuthMode: (v: "none" | "store" | "ref") => void;
	httpHasSaved: boolean;
	httpSecretValue: string;
	setHttpSecretValue: (v: string) => void;
	httpExternalRef: string;
	setHttpExternalRef: (v: string) => void;
}) {
	const addSecret = () =>
		setSecretRows((prev) => [
			...prev,
			{
				id: nextRowKey(),
				kind: "env",
				envName: "",
				mountPath: "",
				mode: "store",
				format: "text",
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
						<h2>凭据配置</h2>
						{caps && !caps.encryptionEnabled && (
							<Badge tone="warning">未配置 secretKey</Badge>
						)}
						<button
							type="button"
							className="secondary small"
							onClick={addSecret}
						>
							添加凭据
						</button>
					</div>
					{secretRows.length === 0 ? (
						<p className="dim">暂无凭据配置</p>
					) : (
						secretRows.map((row) => (
							<div className="secret-card" key={row.id}>
								<div className="secret-card-head">
									<div className="secret-card-toggles">
										<div className="secret-pill-group">
											<button
												type="button"
												className={`secret-pill-btn${row.kind === "env" ? " active" : ""}`}
												aria-pressed={row.kind === "env"}
												onClick={() =>
													setSecretRows((prev) =>
														prev.map((r) =>
															r.id === row.id ? { ...r, kind: "env" } : r,
														),
													)
												}
											>
												环境变量
											</button>
											<button
												type="button"
												className={`secret-pill-btn${row.kind === "file" ? " active" : ""}`}
												aria-pressed={row.kind === "file"}
												onClick={() =>
													setSecretRows((prev) =>
														prev.map((r) =>
															r.id === row.id ? { ...r, kind: "file" } : r,
														),
													)
												}
											>
												凭据文件
											</button>
										</div>
										<div className="secret-pill-group">
											<button
												type="button"
												className={`secret-pill-btn${row.mode === "store" ? " active" : ""}`}
												aria-pressed={row.mode === "store"}
												onClick={() =>
													setSecretRows((prev) =>
														prev.map((r) =>
															r.id === row.id ? { ...r, mode: "store" } : r,
														),
													)
												}
											>
												加密存储
											</button>
											<button
												type="button"
												className={`secret-pill-btn${row.mode === "ref" ? " active" : ""}`}
												aria-pressed={row.mode === "ref"}
												onClick={() =>
													setSecretRows((prev) =>
														prev.map((r) =>
															r.id === row.id ? { ...r, mode: "ref" } : r,
														),
													)
												}
											>
												外部引用
											</button>
										</div>
									</div>
									<button
										type="button"
										className="ghost small"
										onClick={() =>
											setSecretRows((prev) =>
												prev.filter((r) => r.id !== row.id),
											)
										}
									>
										移除
									</button>
								</div>
								<div className="secret-card-body">
									{row.kind === "env" ? (
										row.mode === "ref" ? (
											<div className="secret-card-grid">
												<label className="field">
													变量名
													<input
														aria-label="凭据环境变量名"
														placeholder="例如 DATABASE_URI"
														value={row.envName}
														onChange={(e) =>
															setSecretRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, envName: e.target.value }
																		: r,
																),
															)
														}
													/>
												</label>
												<label className="field">
													外部凭据引用
													<input
														aria-label="外部凭据引用"
														placeholder="例如 env:PG_STDIO_TEST_DSN"
														value={row.externalRef}
														onChange={(e) =>
															setSecretRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, externalRef: e.target.value }
																		: r,
																),
															)
														}
													/>
												</label>
											</div>
										) : (
											<>
												<label className="field">
													变量名
													<input
														aria-label="凭据环境变量名"
														placeholder="例如 DATABASE_URI"
														value={row.envName}
														onChange={(e) =>
															setSecretRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, envName: e.target.value }
																		: r,
																),
															)
														}
													/>
												</label>
												<CodeEditor
													value={row.value}
													onChange={(next) =>
														setSecretRows((prev) =>
															prev.map((r) =>
																r.id === row.id ? { ...r, value: next } : r,
															),
														)
													}
													language={row.format ?? "text"}
													languages={["text", "json", "yaml"]}
													onLanguageChange={(next: CodeLanguage) =>
														setSecretRows((prev) =>
															prev.map((r) =>
																r.id === row.id ? { ...r, format: next } : r,
															),
														)
													}
													rows={4}
													ariaLabel="凭据值"
													placeholder={
														row.hasSaved
															? "已加密保存（留空保持不变）"
															: "输入凭据值（支持纯文本、JSON、YAML 等）"
													}
												/>
											</>
										)
									) : (
										<>
											<div className="secret-card-grid">
												<label className="field">
													容器内路径
													<input
														aria-label="凭据挂载路径"
														placeholder="例如 /run/secrets/kubeconfig"
														value={row.mountPath}
														onChange={(e) =>
															setSecretRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, mountPath: e.target.value }
																		: r,
																),
															)
														}
													/>
												</label>
												<label className="field">
													关联环境变量（可选）
													<input
														aria-label="关联环境变量名"
														placeholder="例如 KUBECONFIG"
														value={row.envName}
														onChange={(e) =>
															setSecretRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, envName: e.target.value }
																		: r,
																),
															)
														}
													/>
												</label>
											</div>
											{row.mode === "store" ? (
												<CodeEditor
													value={row.value}
													onChange={(next) =>
														setSecretRows((prev) =>
															prev.map((r) =>
																r.id === row.id ? { ...r, value: next } : r,
															),
														)
													}
													language={row.format ?? "text"}
													languages={["text", "json", "yaml"]}
													onLanguageChange={(next: CodeLanguage) =>
														setSecretRows((prev) =>
															prev.map((r) =>
																r.id === row.id ? { ...r, format: next } : r,
															),
														)
													}
													rows={4}
													ariaLabel="凭据文件内容"
													placeholder={
														row.hasSaved
															? "已加密保存（留空保持不变）"
															: "输入文件内容（支持纯文本、JSON、YAML 等）"
													}
												/>
											) : (
												<label className="field">
													外部凭据引用
													<input
														aria-label="外部凭据引用"
														placeholder="例如 env:KUBECONFIG_CONTENT"
														value={row.externalRef}
														onChange={(e) =>
															setSecretRows((prev) =>
																prev.map((r) =>
																	r.id === row.id
																		? { ...r, externalRef: e.target.value }
																		: r,
																),
															)
														}
													/>
												</label>
											)}
										</>
									)}
								</div>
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
