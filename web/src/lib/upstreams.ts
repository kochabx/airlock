import { API, del, get, post, put } from "./api.ts";
import type {
	DynamicUpstream,
	UpstreamCapabilities,
	UpstreamConfig,
	UpstreamContainerSecret,
	UpstreamHistoryEntry,
	UpstreamProbeResult,
	UpstreamRule,
} from "./types.ts";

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
	envText: string;
	containerSecrets: UpstreamContainerSecret[];
	endpoint: string;
	secretRef: string;
	header: string;
	allowPrivateNetwork: boolean;
	openapiSpecData: string;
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
		envText: "",
		containerSecrets: [],
		endpoint: "",
		secretRef: "",
		header: "",
		allowPrivateNetwork: false,
		openapiSpecData: "",
		openapiOperations: [],
		rules: [],
		secrets: {},
	};
}

export function draftFromRecord(rec: DynamicUpstream): UpstreamDraft {
	const u = rec.upstream;
	const secrets: UpstreamContainerSecret[] = [...(u.container?.secrets ?? [])];
	const existingEnvs = new Set(
		secrets.map((s) => s.env).filter((v): v is string => Boolean(v)),
	);
	for (const [env, ref] of Object.entries(u.container?.secretEnv ?? {})) {
		if (!existingEnvs.has(env)) {
			secrets.push({ env, ref });
		}
	}
	return {
		name: rec.name,
		enabled: rec.enabled,
		transport: u.transport,
		image: u.container?.image ?? "",
		argsText: (u.container?.args ?? []).join(" "),
		network: u.container?.network ?? "none",
		egressAllowText: (u.container?.egressAllow ?? []).join("\n"),
		memoryMb: u.container?.memoryMb || 512,
		cpus: u.container?.cpus || 1,
		pidsLimit: u.container?.pidsLimit || 128,
		envText: formatKVLines(u.container?.env),
		containerSecrets: secrets,
		endpoint: u.endpoint ?? "",
		secretRef: u.secretRef ?? "",
		header: u.header ?? "",
		allowPrivateNetwork: Boolean(
			u.allowPrivateNetwork || u.openapi?.allowPrivateNetwork,
		),
		openapiSpecData: u.openapi?.specData ?? "",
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

export function buildUpstreamConfig(d: UpstreamDraft): UpstreamConfig {
	const base: UpstreamConfig = {
		transport: d.transport,
	};
	if (d.transport === "stdio") {
		const egressAllow =
			d.network === "isolated" ? parseLines(d.egressAllowText) : [];
		base.container = {
			image: d.image.trim(),
			args: parseArgsLine(d.argsText),
			network: d.network,
			...(egressAllow.length > 0 ? { egressAllow } : {}),
			memoryMb: d.memoryMb,
			cpus: d.cpus,
			pidsLimit: d.pidsLimit,
			env: parseKVLines(d.envText),
			...(d.containerSecrets.length > 0 ? { secrets: d.containerSecrets } : {}),
		};
	} else if (d.transport === "http") {
		base.endpoint = d.endpoint.trim();
		if (d.secretRef.trim()) base.secretRef = d.secretRef.trim();
		if (d.header.trim()) base.header = d.header.trim();
		if (d.allowPrivateNetwork) base.allowPrivateNetwork = true;
	} else {
		base.endpoint = d.endpoint.trim();
		if (d.secretRef.trim()) base.secretRef = d.secretRef.trim();
		if (d.header.trim()) base.header = d.header.trim();
		base.openapi = {
			specData: d.openapiSpecData || undefined,
			allowPrivateNetwork: d.allowPrivateNetwork,
			operations: d.openapiOperations,
		};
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
	get<DynamicUpstream>(`${API.upstreams}/${encodeURIComponent(name)}`);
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
) =>
	put<DynamicUpstream>(
		`${API.upstreams}/${encodeURIComponent(name)}`,
		payload,
		{ totp },
	);
export const deleteUpstream = (name: string, totp?: string) =>
	del<void>(`${API.upstreams}/${encodeURIComponent(name)}`, { totp });
export const probeUpstream = (name: string) =>
	post<UpstreamProbeResult>(
		`${API.upstreams}/${encodeURIComponent(name)}/probe`,
	);
export const listUpstreamHistory = (name: string) =>
	get<{ history: UpstreamHistoryEntry[] }>(
		`${API.upstreams}/${encodeURIComponent(name)}/history`,
	).then((r) => r.history ?? []);
export const rollbackUpstream = (
	name: string,
	version: number,
	totp?: string,
) =>
	post<DynamicUpstream>(
		`${API.upstreams}/${encodeURIComponent(name)}/rollback`,
		{ version },
		{ totp },
	);
