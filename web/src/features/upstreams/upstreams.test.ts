import { expect, test } from "vitest";
import {
	buildUpstreamConfig,
	draftFromRecord,
	emptyDraft,
	formatKVLines,
	parseArgsLine,
	parseKVLines,
	validateUpstreamName,
} from "@/features/upstreams/upstreams.ts";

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
	d.secretEnvText =
		"GITHUB_TOKEN=store:github#token\nDATABASE_URI=env:PG_STDIO_TEST_DSN";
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

test("buildUpstreamConfig and draftFromRecord round-trip mounts", () => {
	const d = emptyDraft();
	d.name = "k8s-ops";
	d.image = "ghcr.io/example/k8s-mcp:v1";
	d.mounts = [
		{
			kind: "secret",
			name: "prod-kube",
			mountPath: "/etc/mcp/kubeconfig",
			key: "config",
		},
		{
			kind: "configMap",
			name: "app-cfg",
			mountPath: "/etc/mcp/conf",
		},
	];
	const cfg = buildUpstreamConfig(d);
	expect(cfg.container?.mounts).toEqual(d.mounts);

	const roundTripped = draftFromRecord({
		name: "k8s-ops",
		enabled: true,
		version: 1,
		upstream: cfg,
		rules: [],
		hasSecret: false,
		secretVersion: 0,
		createdBy: "admin",
		updatedBy: "admin",
		createdAt: "2026-12-16T00:00:00Z",
		updatedAt: "2026-12-16T00:00:00Z",
	});
	expect(roundTripped.mounts).toEqual(d.mounts);
});
