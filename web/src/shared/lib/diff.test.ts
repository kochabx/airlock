import assert from "node:assert/strict";
import { test } from "vitest";
import {
	type DiffLine,
	diffLines,
	maxDiffCells,
	maxRenderedLines,
	summarize,
} from "@/shared/lib/diff.ts";

test("diffLines finds the minimal edit", () => {
	assert.deepEqual(diffLines(["a", "b", "c"], ["a", "x", "c"]), [
		[" ", "a"],
		["-", "b"],
		["+", "x"],
		[" ", "c"],
	]);
	assert.deepEqual(diffLines([], ["a"]), [["+", "a"]]);
});

test("diffLines degrades to blocks past the cell budget", () => {
	const n = Math.ceil(Math.sqrt(maxDiffCells)) + 10;
	const a = Array.from({ length: n }, (_, i) => "a" + i);
	const b = Array.from({ length: n }, (_, i) => "b" + i);
	const started = Date.now();
	const out = diffLines(["same", ...a, "end"], ["same", ...b, "end"]);
	assert.ok(Date.now() - started < 1000, "block fallback must be fast");
	assert.equal(out.length, 2 * n + 2);
	assert.deepEqual(out[0], [" ", "same"]);
	assert.deepEqual(out[1], ["-", "a0"]);
	assert.deepEqual(out[n + 1], ["+", "b0"]);
});

test("summarize collapses unchanged runs and caps output", () => {
	const lines: DiffLine[] = Array.from(
		{ length: 50 },
		(_, i): DiffLine => [" ", "l" + i],
	);
	lines[25] = ["+", "new"];
	const out = summarize(lines, 2);
	assert.deepEqual(out[0], { skipped: 23 });
	assert.equal(out.length, 7);
	const huge = Array.from(
		{ length: maxRenderedLines * 2 },
		(_, i) => ["+", "x" + i] as ["+", string],
	);
	const capped = summarize(huge);
	assert.equal(capped.length, maxRenderedLines + 1);
});
