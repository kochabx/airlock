import { useQuery } from "@tanstack/react-query";
import { API, get } from "@/shared/api/client.ts";
import { fmtTime } from "@/shared/lib/format.ts";
import { useTabNavigation } from "@/shared/lib/tabs.ts";
import type { GatewayStatus } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { Tooltip } from "@/shared/ui/Tooltip.tsx";

// GatewayCard summarizes upstream health in the sidebar (admins only).
// Refresh on synchronization events and when the console reconnects.
export function GatewayCard() {
	const go = useTabNavigation();
	const { data: status } = useQuery({
		queryKey: queryKeys.status,
		queryFn: ({ signal }) => get<GatewayStatus>(API.status, { signal }),
	});
	const ups = status?.upstreams ?? [];
	const ok = ups.filter((u) => u.healthy && !u.driftPaused).length;
	const [cls, text] = !status
		? ["unknown", "未连接"]
		: !ups.length || ok === ups.length
			? ["", "运行中"]
			: ok === 0
				? ["down", "异常"]
				: ["degraded", "降级"];
	const versions = status
		? "配置 " +
			(status.configVersion || "—") +
			"\n策略 " +
			(status.policyVersion || "—") +
			(status.loaded ? "\n加载于 " + fmtTime(status.loaded) : "")
		: "";
	const dotCls =
		cls === "down" ? " is-down" : cls === "degraded" ? " is-degraded" : "";
	return (
		<button
			className="cluster-pill"
			type="button"
			aria-label="查看运行观测"
			onClick={() => go("status")}
		>
			<span className="cluster-left">
				<span className={"pulse-dot" + dotCls} aria-hidden="true" />
				<span>{text}</span>
			</span>
			<Tooltip content={versions || "查看运行观测"}>
				<span className="tabular mono">
					{status ? status.configVersion || `${ok}/${ups.length}` : "—"}
				</span>
			</Tooltip>
		</button>
	);
}
