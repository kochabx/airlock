import { filters } from "@/features/approvals/filters.ts";
import { fmtDuration } from "@/shared/lib/format.ts";
import type { Plan } from "@/shared/lib/types.ts";
import { Icon, icons, Tooltip } from "@/shared/ui/ui.tsx";

export const day = 24 * 3600 * 1000;

export function startOfDay(t: number): number {
	const d = new Date(t);
	d.setHours(0, 0, 0, 0);
	return d.getTime();
}

// decidedAt is when the plan reached its quorum: the last approval.
export function decidedAt(p: Plan): number {
	const at = (p.approvals ?? [])
		.map((a) => Date.parse(a.at))
		.filter((t) => !Number.isNaN(t));
	return at.length ? Math.max(...at) : NaN;
}

// series buckets values over the last 7 days (oldest first).
export function series(
	items: Plan[],
	when: (p: Plan) => number,
	value?: (p: Plan) => number,
): number[][] {
	const today = startOfDay(Date.now());
	const out: number[][] = Array.from({ length: 7 }, () => []);
	for (const it of items) {
		const t = when(it);
		if (Number.isNaN(t)) continue;
		const i = 6 - Math.floor((today - startOfDay(t)) / day);
		if (i >= 0 && i < 7) out[i].push(value ? value(it) : 1);
	}
	return out;
}

export const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);

export function Spark({ values }: { values: number[] }) {
	const max = Math.max(...values, 1);
	const pts = values.map((v, i) => [
		Math.round((i / (values.length - 1)) * 920) / 10,
		Math.round((30 - (v / max) * 26) * 10) / 10,
	]);
	const line = "M" + pts.map((p) => p.join(" ")).join(" L");
	const last = pts[pts.length - 1];
	return (
		<svg
			className="spark"
			viewBox="0 0 92 34"
			preserveAspectRatio="none"
			aria-hidden="true"
		>
			<path className="spark-area" d={line + " L92 34 L0 34Z"} />
			<path className="spark-line" d={line} />
			<circle className="spark-dot" cx={last[0]} cy={last[1]} r="3" />
		</svg>
	);
}

export function Stat({
	kind,
	title,
	value,
	hint,
	spark,
	icon,
	hot,
}: {
	kind: string;
	title: string;
	value: string;
	hint: string;
	spark: number[];
	icon: string;
	hot?: boolean;
}) {
	return (
		<div className={"stat stat-" + kind + (hot ? " hot" : "")}>
			<Tooltip content={hint}>
				<div className="stat-label">
					<span className="stat-icon">
						<Icon d={icon} />
					</span>
					{title}
				</div>
			</Tooltip>
			<div className="stat-value">
				<span>{value}</span>
			</div>
			<Spark values={spark} />
		</div>
	);
}

export function Stats({ plans }: { plans: Plan[] }) {
	const now = Date.now();
	const today = startOfDay(now);
	const pending = plans.filter(filters.planned);
	const soonest = Math.min(
		...pending
			.map((p) => Date.parse(p.expires))
			.filter((t) => !Number.isNaN(t)),
	);
	const decided = plans.filter((p) => !Number.isNaN(decidedAt(p)));
	const approvedDays = series(decided, decidedAt).map((d) => d.length);
	const delta = approvedDays[5]
		? Math.round(((approvedDays[6] - approvedDays[5]) / approvedDays[5]) * 100)
		: null;
	const latency = series(
		decided,
		decidedAt,
		(p) => decidedAt(p) - Date.parse(p.created),
	);
	const todayLatency = latency[6].filter((v) => v >= 0);
	const todayAvg = todayLatency.length
		? sum(todayLatency) / todayLatency.length
		: 0;
	const closed = plans.filter(filters.closed);
	const closedDays = series(closed, (p) => Date.parse(p.created));
	const todayClosed = closedDays[6].length;
	const rejected = closed.filter(
		(p) => p.state === "rejected" && Date.parse(p.created) >= today,
	).length;
	return (
		<div className="stats">
			<Stat
				kind="warning"
				hot={pending.length > 0}
				title="待审批"
				icon="M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 7v5l3 2"
				value={String(pending.length)}
				hint={
					pending.length
						? Number.isFinite(soonest)
							? "最早 " + fmtDuration(soonest - now) + "后过期"
							: ""
						: "队列已清空"
				}
				spark={series(plans, (p) => Date.parse(p.created)).map((d) => d.length)}
			/>
			<Stat
				kind="success"
				title="今日已批准"
				icon={icons.check}
				value={String(approvedDays[6])}
				hint={
					delta === null
						? "昨日 0"
						: (delta >= 0 ? "↑ " : "↓ ") + Math.abs(delta) + "% 较昨日"
				}
				spark={approvedDays}
			/>
			<Stat
				kind="info"
				title="今日审批耗时"
				icon="M3 12h4l3-8 4 16 3-8h4"
				value={todayAvg > 0 ? fmtDuration(todayAvg) : "0"}
				hint={
					todayLatency.length
						? "今日 " + todayLatency.length + " 个计划"
						: "今日没有审批"
				}
				spark={latency.map((d) => (d.length ? sum(d) / d.length : 0))}
			/>
			<Stat
				kind="danger"
				title="今日拒绝 / 过期"
				icon="M12 3 2 20h20L12 3ZM12 10v4M12 17h0"
				value={String(todayClosed)}
				hint={
					todayClosed
						? "拒绝 " + rejected + " · 过期 " + (todayClosed - rejected)
						: "今日无"
				}
				spark={closedDays.map((d) => d.length)}
			/>
		</div>
	);
}
