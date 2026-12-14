import assert from "node:assert/strict";
import { test } from "vitest";
import { categories, emptyFilter, filterTools, toolRisk } from "./registry.ts";
import type { RegistryTool } from "./types.ts";

const tool = (over: Partial<RegistryTool>): RegistryTool => ({
	name: "k8s.pods_list",
	description: "List pods",
	upstream: "k8s",
	protocol: "http",
	access: "read",
	scope: "namespace",
	approval: false,
	roles: [],
	available: true,
	...over,
});

test("tools filter by text, protocol and derived risk", () => {
	const tools = [
		tool({}),
		tool({
			name: "billing.create",
			upstream: "billing",
			protocol: "openapi",
			access: "write",
			approval: true,
			category: "api",
		}),
	];
	assert.equal(filterTools(tools, emptyFilter).length, 2);
	assert.deepEqual(
		filterTools(tools, { ...emptyFilter, text: "BILL" }).map((t) => t.name),
		["billing.create"],
	);
	assert.deepEqual(
		filterTools(tools, {
			...emptyFilter,
			protocol: "openapi",
			risk: "high",
		}).map((t) => t.name),
		["billing.create"],
	);
	assert.equal(
		filterTools(tools, { ...emptyFilter, risk: "critical" }).length,
		0,
	);
	assert.equal(toolRisk(tool({ access: "write" })), "critical");
	assert.deepEqual(categories(tools), ["api"]);
});
