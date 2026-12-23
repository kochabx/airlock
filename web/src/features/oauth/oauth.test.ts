import assert from "node:assert/strict";
import { test } from "vitest";
import {
	isConsentHash,
	parseAuthorize,
	safeRedirect,
} from "@/features/oauth/oauth.ts";

test("parseAuthorize reads the request from the console hash", () => {
	const hash =
		"#/oauth?response_type=code&client_id=alc_1&redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcb&code_challenge=abc&code_challenge_method=S256&state=s%26x&evil=1";
	const parsed = parseAuthorize(hash);
	assert.ok(parsed);
	assert.equal(parsed.request.redirectUri, "http://127.0.0.1:3000/cb");
	assert.equal(parsed.request.state, "s&x");
	assert.ok(!parsed.query.includes("evil"));
	assert.equal(parseAuthorize("#/approvals"), null);
	assert.equal(parseAuthorize("#/oauth?client_id=x"), null);
	assert.ok(isConsentHash("#/oauth?a=b"));
});

test("safeRedirect refuses script URLs", () => {
	assert.ok(safeRedirect("http://127.0.0.1:5000/callback?code=1"));
	assert.ok(safeRedirect("cursor://anysphere.cursor-retrieval/oauth/callback"));
	assert.ok(!safeRedirect("javascript:alert(1)"));
	assert.ok(!safeRedirect("not a url"));
});
