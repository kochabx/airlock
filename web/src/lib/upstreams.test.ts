import { expect, test } from "vitest";
import {
	buildUpstreamConfig,
	draftFromRecord,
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
	d.containerSecrets = [
		{ env: "GITHUB_TOKEN", ref: "store:github#token" },
		{
			file: "/run/secrets/kubeconfig",
			env: "KUBECONFIG",
			ref: "store:github#file:/run/secrets/kubeconfig",
		},
		{ env: "DATABASE_URI", ref: "env:PG_STDIO_TEST_DSN" },
	];
	const cfg = buildUpstreamConfig(d);
	expect(cfg.transport).toBe("stdio");
	expect(cfg.container?.image).toBe("ghcr.io/github/mcp-server:v1");
	expect(cfg.container?.args).toEqual(["stdio"]);
	expect(cfg.container?.network).toBe("isolated");
	expect(cfg.container?.secrets).toEqual([
		{ env: "GITHUB_TOKEN", ref: "store:github#token" },
		{
			file: "/run/secrets/kubeconfig",
			env: "KUBECONFIG",
			ref: "store:github#file:/run/secrets/kubeconfig",
		},
		{ env: "DATABASE_URI", ref: "env:PG_STDIO_TEST_DSN" },
	]);
});

test("draftFromRecord migrates legacy secretEnv into containerSecrets", () => {
	const d = draftFromRecord({
		name: "legacy",
		enabled: true,
		version: 1,
		upstream: {
			transport: "stdio",
			container: {
				image: "ghcr.io/example/mcp:v1",
				secretEnv: { API_TOKEN: "store:legacy#API_TOKEN" },
			},
		},
		rules: [],
		hasSecret: true,
		secretVersion: 1,
		createdBy: "admin",
		updatedBy: "admin",
		createdAt: "2026-12-16T00:00:00Z",
		updatedAt: "2026-12-16T00:00:00Z",
	});
	expect(d.containerSecrets).toEqual([
		{ env: "API_TOKEN", ref: "store:legacy#API_TOKEN" },
	]);
});

test("buildUpstreamConfig includes egressAllow only when network is isolated and round-trips", () => {
	const d = emptyDraft();
	d.name = "mongo";
	d.image = "mongodb/mongodb-mcp-server:latest";
	d.network = "isolated";
	d.egressAllowText = "# primary\n10.10.1.20:27017\n\n10.10.2.0/24:27017\n";

	const isolatedCfg = buildUpstreamConfig(d);
	expect(isolatedCfg.container?.egressAllow).toEqual([
		"10.10.1.20:27017",
		"10.10.2.0/24:27017",
	]);

	d.network = "none";
	const noneCfg = buildUpstreamConfig(d);
	expect(noneCfg.container?.egressAllow).toBeUndefined();

	const roundTripped = draftFromRecord({
		name: "mongo",
		enabled: true,
		version: 1,
		upstream: isolatedCfg,
		rules: [],
		hasSecret: false,
		secretVersion: 0,
		createdBy: "admin",
		updatedBy: "admin",
		createdAt: "2026-12-16T00:00:00Z",
		updatedAt: "2026-12-16T00:00:00Z",
	});
	expect(roundTripped.egressAllowText).toBe(
		"10.10.1.20:27017\n10.10.2.0/24:27017",
	);
});
