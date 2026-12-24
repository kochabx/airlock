import assert from "node:assert/strict";
import { test } from "vitest";
import {
	byNewest,
	fmtSeconds,
	label,
	list,
	shortID,
	tone,
	ttlChoices,
	yamlScalar,
} from "@/shared/lib/format.ts";

test("role audit outcomes show the completed action", () => {
	assert.equal(label("role.create"), "已创建");
	assert.equal(label("role.update"), "已更新");
	assert.equal(label("role.delete"), "已删除");
	assert.equal(tone("role.create"), "success");
	assert.equal(tone("role.update"), "info");
	assert.equal(tone("role.delete"), "danger");
});

test("applied configuration shows a localized success label", () => {
	assert.equal(label("applied"), "已应用");
	assert.equal(tone("applied"), "success");
});

test("byNewest sorts newest first without mutating input", () => {
	const input = [
		{ id: "missing", time: "" },
		{ id: "old", time: "2026-12-07T03:19:42.7Z" },
		{ id: "same-1", time: "2026-12-07T03:32:00Z" },
		{ id: "same-2", time: "2026-12-07T03:32:00.000Z" },
		{ id: "invalid", time: "not-a-date" },
		{ id: "newest", time: "2026-12-07T03:35:40.123456Z" },
	];
	const snapshot = [...input];
	const sorted = byNewest(input, (item) => item.time);
	assert.deepEqual(input, snapshot);
	assert.deepEqual(
		sorted.map((item) => item.id),
		["newest", "same-1", "same-2", "old", "missing", "invalid"],
	);
});

test("ttlChoices follows the server maximum", () => {
	assert.deepEqual(ttlChoices(14400), [900, 3600, 7200, 14400]);
	assert.deepEqual(ttlChoices(600), [600]);
	assert.deepEqual(ttlChoices(5400), [900, 3600, 5400]);
	assert.deepEqual(ttlChoices(0), [900, 3600, 7200, 14400]);
	assert.equal(fmtSeconds(600), "10 分钟");
	assert.equal(fmtSeconds(7200), "2 小时");
});

test("yamlScalar quotes ambiguous values", () => {
	assert.equal(yamlScalar("k8s"), "k8s");
	assert.equal(yamlScalar("yes"), '"yes"');
	assert.equal(yamlScalar("a: b"), '"a: b"');
	assert.equal(yamlScalar("42"), '"42"');
	assert.equal(
		shortID("0190c8e2-7b3a-7c1d-9e4f-0123456789ab"),
		"0190c8e2…89ab",
	);
});

test("list splits and trims non-empty comma-separated entries", () => {
	assert.deepEqual(list(" a, b , ,c "), ["a", "b", "c"]);
	assert.deepEqual(list(""), []);
});

test("renamed status labels and management/plan/grant outcomes resolve cleanly", () => {
	assert.equal(label("error"), "网关错误");
	assert.equal(label("downstream_error"), "下游错误");
	assert.equal(label("schema_paused"), "Schema 变更暂停");
	assert.equal(label("dlp_withheld"), "敏感数据拦截");
	assert.equal(label("hook_rejected"), "Hook 拦截");
	assert.equal(label("write"), "写入");
	assert.equal(label("unknown"), "状态未知");
	assert.equal(label("closed"), "正常");
	assert.equal(label("open"), "已熔断");
	assert.equal(label("half_open"), "半开探测");
	assert.equal(label("ok"), "成功");

	assert.equal(label("role.upsert"), "已保存角色");
	assert.equal(tone("role.upsert"), "info");
	assert.equal(label("upstream.upsert"), "已保存上游");
	assert.equal(tone("upstream.upsert"), "info");

	assert.equal(label("plan.create"), "创建计划");
	assert.equal(tone("plan.create"), "info");
	assert.equal(label("plan.approve"), "批准计划");
	assert.equal(tone("plan.approve"), "success");
	assert.equal(label("plan.reject"), "拒绝计划");
	assert.equal(tone("plan.reject"), "danger");
	assert.equal(label("plan.break_glass"), "紧急破窗");
	assert.equal(tone("plan.break_glass"), "danger");
	assert.equal(label("plan.resolve"), "核销计划");
	assert.equal(tone("plan.resolve"), "info");

	assert.equal(label("grant.request"), "申请窗口");
	assert.equal(tone("grant.request"), "info");
	assert.equal(label("grant.approve"), "批准窗口");
	assert.equal(tone("grant.approve"), "success");
	assert.equal(label("grant.revoke"), "吊销窗口");
	assert.equal(tone("grant.revoke"), "danger");
});
