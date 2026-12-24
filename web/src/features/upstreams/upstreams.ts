import { API, del, get, post, put, resourcePath } from "@/shared/api/client.ts";
import type {
	DynamicUpstream,
	UpstreamCapabilities,
	UpstreamConfig,
	UpstreamHistoryEntry,
	UpstreamProbeResult,
	UpstreamRule,
} from "@/shared/lib/types.ts";

export const transportOptions: {
	value: "stdio" | "http" | "openapi";
	label: string;
}[] = [
	{ value: "stdio", label: "Stdio" },
	{ value: "http", label: "Streamable HTTP" },
	{ value: "openapi", label: "OpenAPI" },
];

export function transportLabel(transport?: string): string {
	if (!transport) return "—";
	return (
		transportOptions.find((o) => o.value === transport)?.label ?? transport
	);
}

export interface UpstreamMount {
	kind: "secret" | "configMap";
	name: string;
	mountPath: string;
	key?: string;
}

export interface UpstreamDraft {
	name: string;
	enabled: boolean;
	transport: "stdio" | "http" | "openapi";
	image: string;
	argsText: string;
	network: "none" | "isolated" | "host";
	egressAllowText: string;
	memoryMb: number;
	cpus: number;
	pidsLimit: number;
	containerPort?: number;
	containerPath: string;
	envText: string;
	secretEnvText: string;
	mounts: UpstreamMount[];
	endpoint: string;
	secretRef: string;
	header: string;

	timeoutSeconds?: number;
	maxConcurrency?: number;
	schemaCheckSeconds?: number;
	maxDownstreamBytes?: number;
	circuitBreakerFailureThreshold?: number;
	circuitBreakerOpenSeconds?: number;
	circuitBreakerHalfOpenMaxCalls?: number;

	openapiSpecData: string;
	openapiSha256: string;
	openapiOperations: { id: string; name?: string; readOnly?: boolean }[];
	rules: UpstreamRule[];
	secrets: Record<string, string>;
}

export function emptyDraft(): UpstreamDraft {
	return {
		name: "",
		enabled: true,
		transport: "stdio",
		image: "",
		argsText: "",
		network: "none",
		egressAllowText: "",
		memoryMb: 512,
		cpus: 1,
		pidsLimit: 128,
		containerPort: undefined,
		containerPath: "",
		envText: "",
		secretEnvText: "",
		mounts: [],
		endpoint: "",
		secretRef: "",
		header: "",

		timeoutSeconds: undefined,
		maxConcurrency: undefined,
		schemaCheckSeconds: undefined,
		maxDownstreamBytes: undefined,
		circuitBreakerFailureThreshold: undefined,
		circuitBreakerOpenSeconds: undefined,
		circuitBreakerHalfOpenMaxCalls: undefined,

		openapiSpecData: "",
		openapiSha256: "",
		openapiOperations: [],
		rules: [],
		secrets: {},
	};
}

export function draftFromRecord(rec: DynamicUpstream): UpstreamDraft {
	const u = rec.upstream;
	return {
		name: rec.name,
		enabled: rec.enabled,
		transport: u.transport,
		image: u.container?.image ?? "",
		argsText: (u.container?.args ?? []).join(" "),
		network: (u.container?.network || "none") as "none" | "isolated" | "host",
		egressAllowText: (u.container?.egressAllow ?? []).join("\n"),
		memoryMb: u.container?.memoryMb || 512,
		cpus: u.container?.cpus || 1,
		pidsLimit: u.container?.pidsLimit || 128,
		containerPort: u.container?.port,
		containerPath: u.container?.path ?? "",
		envText: formatKVLines(u.container?.env),
		secretEnvText: formatKVLines(u.container?.secretEnv),
		mounts: (u.container?.mounts ?? []).map((m) => ({
			kind: m.kind,
			name: m.name,
			mountPath: m.mountPath,
			...(m.key ? { key: m.key } : {}),
		})),
		endpoint: u.endpoint ?? "",
		secretRef: u.secretRef ?? "",
		header: u.header ?? "",
		timeoutSeconds: u.timeoutSeconds,
		maxConcurrency: u.maxConcurrency,
		schemaCheckSeconds: u.schemaCheckSeconds,
		maxDownstreamBytes: u.maxDownstreamBytes,
		circuitBreakerFailureThreshold: u.circuitBreaker?.failureThreshold,
		circuitBreakerOpenSeconds: u.circuitBreaker?.openSeconds,
		circuitBreakerHalfOpenMaxCalls: u.circuitBreaker?.halfOpenMaxCalls,
		openapiSpecData: u.openapi?.specData ?? "",
		openapiSha256: u.openapi?.sha256 ?? "",
		openapiOperations: u.openapi?.operations ?? [],
		rules: rec.rules ?? [],
		secrets: {},
	};
}

const upstreamNameRe = /^[a-z0-9][a-z0-9-]{0,63}$/;

export function validateUpstreamName(name: string): string | null {
	if (!name) return "请输入上游名称";
	if (!upstreamNameRe.test(name))
		return "名称只能包含小写字母、数字和 -，且以字母或数字开头";
	return null;
}

export function parseArgsLine(text: string): string[] {
	return text
		.split(/\s+/)
		.map((s) => s.trim())
		.filter(Boolean);
}

export function parseKVLines(text: string): Record<string, string> {
	const out: Record<string, string> = {};
	for (const raw of text.split(/\r?\n/)) {
		const line = raw.trim();
		if (!line || line.startsWith("#")) continue;
		const eq = line.indexOf("=");
		if (eq <= 0) continue;
		const k = line.slice(0, eq).trim();
		const v = line.slice(eq + 1).trim();
		if (k) out[k] = v;
	}
	return out;
}

export function parseLines(text: string): string[] {
	return text
		.split(/\r?\n/)
		.map((s) => s.trim())
		.filter((s) => s.length > 0 && !s.startsWith("#"));
}

export function formatKVLines(kv?: Record<string, string>): string {
	if (!kv) return "";
	return Object.entries(kv)
		.sort(([a], [b]) => a.localeCompare(b))
		.map(([k, v]) => `${k}=${v}`)
		.join("\n");
}

export function buildUpstreamConfig(
	d: UpstreamDraft,
	original?: UpstreamConfig,
): UpstreamConfig {
	const hasCircuitBreaker =
		d.circuitBreakerFailureThreshold !== undefined ||
		d.circuitBreakerOpenSeconds !== undefined ||
		d.circuitBreakerHalfOpenMaxCalls !== undefined;
	const base: UpstreamConfig = {
		...original,
		transport: d.transport,
		container: undefined,
		openapi: undefined,
		endpoint: undefined,
		secretRef: undefined,
		header: undefined,
		timeoutSeconds:
			d.transport === "stdio" ? undefined : d.timeoutSeconds || undefined,
		maxConcurrency: d.maxConcurrency,
		schemaCheckSeconds: d.schemaCheckSeconds,
		maxDownstreamBytes: d.maxDownstreamBytes,
		circuitBreaker: hasCircuitBreaker
			? {
					failureThreshold: d.circuitBreakerFailureThreshold,
					openSeconds: d.circuitBreakerOpenSeconds,
					halfOpenMaxCalls: d.circuitBreakerHalfOpenMaxCalls,
				}
			: undefined,
	};
	if (d.transport === "stdio") {
		const egressAllow =
			d.network === "isolated" ? parseLines(d.egressAllowText) : [];
		const args = original?.container?.args;
		base.container = {
			...original?.container,
			image: d.image.trim(),
			args: args?.join(" ") === d.argsText ? args : parseArgsLine(d.argsText),
			network: d.network,
			egressAllow: egressAllow.length > 0 ? egressAllow : undefined,
			memoryMb: d.memoryMb,
			cpus: d.cpus,
			pidsLimit: d.pidsLimit,
			port: d.containerPort || undefined,
			path: d.containerPath.trim() || undefined,
			env: parseKVLines(d.envText),
			secretEnv: parseKVLines(d.secretEnvText),
			mounts: d.mounts.length > 0 ? d.mounts : undefined,
		};
	} else {
		base.endpoint = d.endpoint.trim();
		base.secretRef = d.secretRef.trim() || undefined;
		base.header = d.header.trim() || undefined;
		if (d.transport === "openapi") {
			base.openapi = {
				...original?.openapi,
				specData: d.openapiSpecData || undefined,
				sha256: d.openapiSha256.trim() || undefined,
				operations: d.openapiOperations,
			};
		}
	}
	return base;
}

export const getCapabilities = () =>
	get<UpstreamCapabilities>(API.upstreamCapabilities);
export const listUpstreams = () =>
	get<{ upstreams: DynamicUpstream[] }>(API.upstreams).then(
		(r) => r.upstreams ?? [],
	);
export const getUpstream = (name: string) =>
	get<DynamicUpstream>(resourcePath(API.upstreams, name));
export const createUpstream = (
	payload: {
		name: string;
		enabled: boolean;
		upstream: UpstreamConfig;
		rules: UpstreamRule[];
		secrets?: Record<string, string>;
	},
	totp?: string,
) => post<DynamicUpstream>(API.upstreams, payload, { totp });
export const updateUpstream = (
	name: string,
	payload: {
		enabled: boolean;
		version: number;
		upstream: UpstreamConfig;
		rules: UpstreamRule[];
		secretAction: "keep" | "set" | "clear";
		secrets?: Record<string, string>;
		secretDeletes?: string[];
	},
	totp?: string,
) => put<DynamicUpstream>(resourcePath(API.upstreams, name), payload, { totp });
export const deleteUpstream = (name: string, totp?: string) =>
	del<void>(resourcePath(API.upstreams, name), { totp });
export const probeUpstream = (name: string) =>
	post<UpstreamProbeResult>(`${resourcePath(API.upstreams, name)}/probe`);
export const listUpstreamHistory = (name: string) =>
	get<{ history: UpstreamHistoryEntry[] }>(
		`${resourcePath(API.upstreams, name)}/history`,
	).then((r) => r.history ?? []);
export const rollbackUpstream = (
	name: string,
	version: number,
	totp?: string,
) =>
	post<DynamicUpstream>(
		`${resourcePath(API.upstreams, name)}/rollback`,
		{ version },
		{ totp },
	);
