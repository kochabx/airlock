import assert from "node:assert/strict";
import { test } from "vitest";
import { planFromSearch, searchWithoutPlan } from "@/shared/lib/deeplink.ts";

const id = "0190c8e2-7b3a-7c1d-9e4f-0123456789ab";

test("planFromSearch accepts only UUIDs", () => {
	assert.equal(planFromSearch("?plan=" + id), id);
	assert.equal(planFromSearch("?plan=" + id.toUpperCase()), id);
	assert.equal(planFromSearch("?plan=%20" + id + "%20"), id);
	for (const bad of [
		"",
		"?plan=",
		"?plan=../admin",
		"?plan=" + id + "x",
		"?plan=javascript:alert(1)",
		"?other=" + id,
	]) {
		assert.equal(planFromSearch(bad), "", bad);
	}
});

test("searchWithoutPlan keeps other parameters", () => {
	assert.equal(searchWithoutPlan("?plan=" + id), "");
	assert.equal(searchWithoutPlan("?a=1&plan=" + id + "&b=2"), "?a=1&b=2");
	assert.equal(searchWithoutPlan(""), "");
});
