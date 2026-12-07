import { test } from "node:test";
import assert from "node:assert/strict";
import { categories, emptyFilter, filterTemplates, filterTools, toolRisk } from "./registry.ts";
import type { RegistryTemplate, RegistryTool } from "./types.ts";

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

const template = (over: Partial<RegistryTemplate>): RegistryTemplate => ({
  id: "grafana",
  title: "Grafana",
  protocol: "http",
  risk: "medium",
  credentials: [],
  upstreamSnippet: "upstreams: {}",
  ...over,
});

test("tools filter by text, protocol and derived risk", () => {
  const tools = [
    tool({}),
    tool({ name: "billing.create", upstream: "billing", protocol: "openapi", access: "write", approval: true, category: "api" }),
  ];
  assert.equal(filterTools(tools, emptyFilter).length, 2);
  assert.deepEqual(
    filterTools(tools, { ...emptyFilter, text: "BILL" }).map((t) => t.name),
    ["billing.create"],
  );
  assert.deepEqual(
    filterTools(tools, { ...emptyFilter, protocol: "openapi", risk: "high" }).map((t) => t.name),
    ["billing.create"],
  );
  assert.equal(filterTools(tools, { ...emptyFilter, risk: "critical" }).length, 0);
  assert.equal(toolRisk(tool({ access: "write" })), "critical");
});

test("templates filter by risk and category", () => {
  const templates = [template({}), template({ id: "postgres", title: "PostgreSQL", protocol: "stdio", risk: "high", category: "database" })];
  assert.deepEqual(
    filterTemplates(templates, { ...emptyFilter, risk: "high" }).map((t) => t.id),
    ["postgres"],
  );
  assert.deepEqual(categories([tool({ category: "infra" })], templates), ["database", "infra"]);
});
