import { describe, expect, it } from "vitest";
import {
	buildSparkline,
	deriveStatusKpiSeries,
} from "@/features/status/sparkline.ts";
import type { AuditSummary, UpstreamStatus } from "@/shared/lib/types.ts";

describe("buildSparkline", () => {
	it("returns flat baseline with empty area when empty or all-zero", () => {
		for (const input of [[], [0, 0, 0], [Number.NaN, -1]]) {
			const res = buildSparkline(input);
			expect(res.hasData).toBe(false);
			expect(res.line).toBe("M2 20 L72 20");
			expect(res.area).toBe("");
			expect(res.endX).toBe(72);
			expect(res.endY).toBe(20);
		}
	});

	it("returns flat mid-line when single positive point or constant series", () => {
		for (const input of [[5], [3, 3, 3]]) {
			const res = buildSparkline(input);
			expect(res.hasData).toBe(true);
			expect(res.line).toBe("M2 12 L72 12");
			expect(res.area).toBe("M2 12 L72 12 L72 24 L2 24 Z");
			expect(res.endX).toBe(72);
			expect(res.endY).toBe(12);
		}
	});

	it("builds clamped cubic Bezier curve for zero-based counts", () => {
		const res = buildSparkline([0, 4, 2, 8], { zeroBase: true });
		expect(res.hasData).toBe(true);
		expect(res.line.startsWith("M2 20 C")).toBe(true);
		expect(res.endX).toBe(72);
		expect(res.endY).toBe(4);
		expect(res.area).toContain("L72 24 L2 24 Z");

		// Ensure all y coordinates in C commands stay within [4, 20]
		const coords = [...res.line.matchAll(/([0-9.]+)\s+([0-9.]+)/g)].map((m) =>
			Number(m[2]),
		);
		for (const y of coords) {
			expect(Number.isFinite(y)).toBe(true);
			expect(y).toBeGreaterThanOrEqual(4);
			expect(y).toBeLessThanOrEqual(20);
		}
	});

	it("scales latency series between min and max when zeroBase is false", () => {
		const res = buildSparkline([100, 150, 200], { zeroBase: false });
		expect(res.hasData).toBe(true);
		// min=100 -> y=20, max=200 -> y=4
		expect(res.line.startsWith("M2 20 C")).toBe(true);
		expect(res.endY).toBe(4);
	});
});

describe("deriveStatusKpiSeries", () => {
	it("extracts bucketed series from AuditSummary", () => {
		const summary: AuditSummary = {
			window: "24h",
			since: "2026-12-23T10:00:00Z",
			until: "2026-12-24T10:00:00Z",
			requests: 10,
			dlpFindings: 5,
			estimatedTokens: 1500,
			avgLatencyMs: 150,
			buckets: [
				{
					requests: 2,
					dlpFindings: 1,
					estimatedTokens: 300,
					avgLatencyMs: 100,
				},
				{
					requests: 0,
					dlpFindings: 0,
					estimatedTokens: 0,
					avgLatencyMs: null,
				},
				{
					requests: 8,
					dlpFindings: 4,
					estimatedTokens: 1200,
					avgLatencyMs: 200,
				},
			],
		};

		const series = deriveStatusKpiSeries(summary, [], true);
		expect(series.requestsSeries).toEqual([2, 0, 8]);
		expect(series.dlpSeries).toEqual([1, 0, 4]);
		expect(series.tokensSeries).toEqual([300, 0, 1200]);
		expect(series.latencySeries).toEqual([100, 200]);
	});

	it("uses upstream health states when user cannot audit", () => {
		const upstreams: UpstreamStatus[] = [
			{
				name: "a",
				transport: "stdio",
				circuit: "closed",
				pins: 0,
				healthy: true,
				driftPaused: false,
			},
			{
				name: "b",
				transport: "stdio",
				circuit: "closed",
				pins: 0,
				healthy: true,
				driftPaused: true,
			},
			{
				name: "c",
				transport: "stdio",
				circuit: "open",
				pins: 0,
				healthy: false,
				driftPaused: false,
			},
		];
		const series = deriveStatusKpiSeries(undefined, upstreams, false);
		expect(series.requestsSeries).toEqual([1, 0, 0]);
		expect(series.dlpSeries).toEqual([]);
		expect(series.tokensSeries).toEqual([]);
		expect(series.latencySeries).toEqual([]);
	});
});
