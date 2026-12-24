import type { AuditSummary, UpstreamStatus } from "@/shared/lib/types.ts";

export interface SparklineGeometry {
	line: string;
	area: string;
	endX: number;
	endY: number;
	hasData: boolean;
}

const LEFT = 2;
const RIGHT = 72;
const TOP = 4;
const BOTTOM = 20;
const AREA_BOTTOM = 24;

function round2(n: number): number {
	return Math.round(n * 100) / 100;
}

function clampY(y: number): number {
	return Math.min(BOTTOM, Math.max(TOP, y));
}

/**
 * Builds SVG path geometry in `viewBox="0 0 76 24"` from a numeric series.
 */
export function buildSparkline(
	values: number[],
	options?: { zeroBase?: boolean },
): SparklineGeometry {
	const clean = values.filter((v) => Number.isFinite(v));
	if (clean.length === 0) {
		return {
			line: `M${LEFT} ${BOTTOM} L${RIGHT} ${BOTTOM}`,
			area: "",
			endX: RIGHT,
			endY: BOTTOM,
			hasData: false,
		};
	}

	const max = Math.max(...clean);
	if (max <= 0) {
		return {
			line: `M${LEFT} ${BOTTOM} L${RIGHT} ${BOTTOM}`,
			area: "",
			endX: RIGHT,
			endY: BOTTOM,
			hasData: false,
		};
	}

	const min = Math.min(...clean);
	if (clean.length === 1 || max === min) {
		const midY = (TOP + BOTTOM) / 2;
		return {
			line: `M${LEFT} ${midY} L${RIGHT} ${midY}`,
			area: `M${LEFT} ${midY} L${RIGHT} ${midY} L${RIGHT} ${AREA_BOTTOM} L${LEFT} ${AREA_BOTTOM} Z`,
			endX: RIGHT,
			endY: midY,
			hasData: true,
		};
	}

	const baseMin = options?.zeroBase ? Math.min(0, min) : min;
	const span = max - baseMin;
	const points = clean.map((v, i) => ({
		x: round2(LEFT + (i / (clean.length - 1)) * (RIGHT - LEFT)),
		y: round2(BOTTOM - ((v - baseMin) / span) * (BOTTOM - TOP)),
	}));

	const tension = 1 / 6;
	let line = `M${points[0].x} ${points[0].y}`;
	for (let i = 0; i < points.length - 1; i++) {
		const p0 = points[Math.max(0, i - 1)];
		const p1 = points[i];
		const p2 = points[i + 1];
		const p3 = points[Math.min(points.length - 1, i + 2)];

		const cp1x = round2(p1.x + (p2.x - p0.x) * tension);
		const cp1y = round2(clampY(p1.y + (p2.y - p0.y) * tension));
		const cp2x = round2(p2.x - (p3.x - p1.x) * tension);
		const cp2y = round2(clampY(p2.y - (p3.y - p1.y) * tension));

		line += ` C${cp1x} ${cp1y}, ${cp2x} ${cp2y}, ${p2.x} ${p2.y}`;
	}

	const first = points[0];
	const last = points[points.length - 1];
	const area = `${line} L${last.x} ${AREA_BOTTOM} L${first.x} ${AREA_BOTTOM} Z`;

	return {
		line,
		area,
		endX: last.x,
		endY: last.y,
		hasData: true,
	};
}

export interface StatusKpiSeries {
	requestsSeries: number[];
	dlpSeries: number[];
	tokensSeries: number[];
	latencySeries: number[];
}

/**
 * Derives KPI sparkline series from aggregated audit summary and gateway state.
 */
export function deriveStatusKpiSeries(
	summary: AuditSummary | undefined,
	upstreams: UpstreamStatus[],
	canAudit: boolean,
): StatusKpiSeries {
	const requestsSeries = canAudit
		? (summary?.buckets.map((b) => b.requests) ?? [])
		: upstreams.map((u) => (u.healthy && !u.driftPaused ? 1 : 0));

	const dlpSeries = summary?.buckets.map((b) => b.dlpFindings) ?? [];
	const tokensSeries = summary?.buckets.map((b) => b.estimatedTokens) ?? [];

	const latencySeries = (summary?.buckets ?? [])
		.map((b) => b.avgLatencyMs)
		.filter(
			(ms): ms is number => typeof ms === "number" && Number.isFinite(ms),
		);

	return {
		requestsSeries,
		dlpSeries,
		tokensSeries,
		latencySeries,
	};
}
