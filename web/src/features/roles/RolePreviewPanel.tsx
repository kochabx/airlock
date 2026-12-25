import type { RoleMatchGroup, RolePreview } from "@/shared/lib/types.ts";

const groups: Record<RoleMatchGroup, string> = {
	tools: "工具",
	resources: "资源",
	prompts: "提示词",
	llmRoutes: "LLM 路由",
	a2aAgents: "A2A 代理",
};

interface Props {
	readOnly: boolean;
	enabled: boolean;
	preview: RolePreview | null;
	previewError: string;
}

export function RolePreviewPanel({
	readOnly,
	enabled,
	preview,
	previewError,
}: Props) {
	return (
		<aside
			className="role-preview"
			aria-label={readOnly ? "当前授权" : "授权预览"}
			aria-live="polite"
		>
			<h3>{readOnly ? "当前授权" : "授权预览"}</h3>
			{!enabled ? (
				<p>角色禁用时，所有能力均不授权。</p>
			) : previewError ? (
				<p className="callout warn">{previewError}</p>
			) : preview?.counts && preview?.matched ? (
				Object.entries(groups).map(([key, label]) => {
					const group = key as RoleMatchGroup;
					const matched = preview.matched?.[group] ?? [];
					return (
						<details key={key} open={!!preview.counts?.[group]}>
							<summary>
								{label} · {preview.counts?.[group] ?? 0}
							</summary>
							{matched.length > 0 && (
								<ul>
									{matched.map((match) => (
										<li key={match.name}>
											<strong className="mono">{match.name}</strong>
											<br />
											<span className="dim">
												{match.upstream} · {match.access}
											</span>
										</li>
									))}
								</ul>
							)}
						</details>
					);
				})
			) : (
				<p className="dim">正在匹配能力…</p>
			)}
		</aside>
	);
}
