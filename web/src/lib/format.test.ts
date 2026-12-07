import { test } from "node:test";
import assert from "node:assert/strict";
import { fmtSeconds, ttlChoices, yamlScalar, shortID } from "./format.ts";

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
  assert.equal(shortID("0190c8e2-7b3a-7c1d-9e4f-0123456789ab"), "0190c8e2…89ab");
});
