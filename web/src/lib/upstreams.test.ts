import { expect, test } from "vitest";
import {
	buildUpstreamConfig,
	emptyDraft,
	formatKVLines,
	parseArgsLine,
	parseKVLines,
	validateUpstreamName,
} from "./upstreams.ts";

test("validateUpstreamName accepts valid slugs and rejects invalid ones", () => {
	expect(validateUpstreamName("ops-k8s-1")).toBeNull();
	expect(validateUpstreamName("bad_underscore")).toBeTruthy();
	expect(validateUpstreamName("")).toBeTruthy();
	expect(validateUpstreamName("BadName")).toBeTruthy();
	expect(validateUpstreamName("-leading-dash")).toBeTruthy();
});

test("parseArgsLine and KV helpers round-trip cleanly", () => {
	expect(parseArgsLine("  --port   8080  --verbose ")).toEqual([
		"--port",
		"8080",
		"--verbose",
	]);
	const kv = parseKVLines("FOO=bar\n# comment\nBAZ=qux=1\n");
	expect(kv).toEqual({ BAZ: "qux=1", FOO: "bar" });
	expect(formatKVLines(kv)).toBe("BAZ=qux=1\nFOO=bar");
});

test("buildUpstreamConfig builds containerized stdio config", () => {
	const d = emptyDraft();
	d.name = "github";
	d.image = "ghcr.io/github/mcp-server:v1";
	d.argsText = "stdio";
	d.network = "isolated";
	d.secretEnvText = "GITHUB_TOKEN=store:github#token\nDATABASE_URI=env:PG_STDIO_TEST_DSN";
	const cfg = buildUpstreamConfig(d);
	expect(cfg.transport).toBe("stdio");
	expect(cfg.container?.image).toBe("ghcr.io/github/mcp-server:v1");
	expect(cfg.container?.args).toEqual(["stdio"]);
	expect(cfg.container?.network).toBe("isolated");
	expect(cfg.container?.secretEnv).toEqual({
		GITHUB_TOKEN: "store:github#token",
		DATABASE_URI: "env:PG_STDIO_TEST_DSN",
	});
});
