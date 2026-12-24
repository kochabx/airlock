import type {
	UpstreamDraft,
	UpstreamMount,
} from "@/features/upstreams/upstreams.ts";
import {
	formatKVLines,
	parseKVLines,
	validateUpstreamName,
} from "@/features/upstreams/upstreams.ts";
import type { CodeLanguage } from "@/shared/ui/CodeEditor.tsx";

export type WizardTab = "basic" | "auth";

let rowSeq = 1;
export const nextRowKey = () => `row-${rowSeq++}`;

export interface EnvRow {
	id: string;
	key: string;
	value: string;
}

export interface MountRow {
	id: string;
	kind: "secret" | "configMap";
	name: string;
	mountPath: string;
	key: string;
}

export function initMountRows(mounts: UpstreamMount[]): MountRow[] {
	return mounts.map((m) => ({
		id: nextRowKey(),
		kind: m.kind,
		name: m.name,
		mountPath: m.mountPath,
		key: m.key ?? "",
	}));
}

export interface SecretEnvRow {
	id: string;
	envName: string;
	mode: "store" | "ref";
	format?: CodeLanguage;
	storeKey?: string;
	hasSaved: boolean;
	value: string;
	externalRef: string;
}

export function initSecretEnvRows(
	secretEnvText: string,
	upstreamName: string,
	savedKeys?: string[],
): SecretEnvRow[] {
	const storePrefix = upstreamName ? `store:${upstreamName}#` : "";
	return Object.entries(parseKVLines(secretEnvText)).map(
		([envName, refVal]) => {
			if (storePrefix && refVal.startsWith(storePrefix)) {
				const storeKey = refVal.slice(storePrefix.length);
				return {
					id: nextRowKey(),
					envName,
					mode: "store",
					storeKey,
					hasSaved: Boolean(savedKeys?.includes(storeKey)),
					value: "",
					externalRef: "",
				};
			}
			return {
				id: nextRowKey(),
				envName,
				mode: "ref",
				hasSaved: false,
				value: "",
				externalRef: refVal,
			};
		},
	);
}

export function initHttpAuth(
	secretRef: string,
	upstreamName: string,
	savedKeys?: string[],
	hasSecret?: boolean,
) {
	const trimmed = secretRef.trim();
	const storePrefix = upstreamName ? `store:${upstreamName}#` : "";
	if (!trimmed) {
		if (hasSecret) {
			return {
				mode: "store" as const,
				storeKey: savedKeys?.[0] || "token",
				hasSaved: true,
				externalRef: "",
			};
		}
		return {
			mode: "none" as const,
			storeKey: "token",
			hasSaved: false,
			externalRef: "",
		};
	}
	if (
		storePrefix &&
		(trimmed === `store:${upstreamName}` || trimmed.startsWith(storePrefix))
	) {
		const storeKey = trimmed.slice(storePrefix.length) || "token";
		return {
			mode: "store" as const,
			storeKey,
			hasSaved: Boolean(savedKeys?.includes(storeKey)),
			externalRef: "",
		};
	}
	return {
		mode: "ref" as const,
		storeKey: "token",
		hasSaved: false,
		externalRef: trimmed,
	};
}

function validateStdio(draft: UpstreamDraft): string | null {
	if (!draft.image.trim()) return "请输入 OCI 镜像地址";
	if (
		!Number.isFinite(draft.memoryMb) ||
		draft.memoryMb < 64 ||
		draft.memoryMb > 8192
	) {
		return "内存上限须在 64 ~ 8192 MB 之间";
	}
	if (!Number.isFinite(draft.cpus) || draft.cpus < 0.1 || draft.cpus > 16) {
		return "CPU 核数须在 0.1 ~ 16 之间";
	}
	if (
		!Number.isFinite(draft.pidsLimit) ||
		draft.pidsLimit < 16 ||
		draft.pidsLimit > 4096
	) {
		return "PID 上限须在 16 ~ 4096 之间";
	}
	return null;
}

export function validateWizardDraft(
	draft: UpstreamDraft,
	isEditing: boolean,
	hasHTTPAuth = false,
): { tab: WizardTab; message: string } | null {
	if (!isEditing) {
		const nameErr = validateUpstreamName(draft.name.trim());
		if (nameErr) return { tab: "basic", message: nameErr };
	}
	if (draft.transport === "stdio") {
		const msg = validateStdio(draft);
		if (msg) {
			return { tab: "basic", message: msg };
		}
	} else {
		if (!draft.endpoint.trim()) {
			return { tab: "basic", message: "请输入 Endpoint URL" };
		}
		if (hasHTTPAuth && /^http:\/\//i.test(draft.endpoint.trim())) {
			return {
				tab: "basic",
				message:
					"上游使用 Token 或 API Key 时，Endpoint URL 必须使用 HTTPS。允许连接内网服务仅开启内网访问权限。",
			};
		}
		if (draft.transport === "openapi") {
			if (!draft.openapiSpecData.trim()) {
				return { tab: "basic", message: "请提供 OpenAPI 规范内容" };
			}
			if (
				draft.openapiOperations.length === 0 ||
				draft.openapiOperations.some((op) => !op.id.trim())
			) {
				return {
					tab: "basic",
					message: "请至少配置一条有效的 OpenAPI 操作（如 GET /pets）",
				};
			}
		}
	}
	return null;
}

export type WizardSubmissionResult =
	| {
			ok: true;
			upstreamName: string;
			submitDraft: UpstreamDraft;
			secretsMap: Record<string, string>;
			secretDeletes: string[];
	  }
	| {
			ok: false;
			tab: WizardTab;
			message: string;
			toast?: boolean;
	  };

export function buildWizardSubmission(params: {
	draft: UpstreamDraft;
	envRows: EnvRow[];
	mountRows: MountRow[];
	secretEnvRows: SecretEnvRow[];
	initialStoreKeys: string[];
	httpAuthMode: "none" | "store" | "ref";
	httpStoreKey: string;
	httpSecretValue: string;
	httpExternalRef: string;
	httpHasSaved: boolean;
}): WizardSubmissionResult {
	const {
		draft,
		envRows,
		mountRows,
		secretEnvRows,
		initialStoreKeys,
		httpAuthMode,
		httpStoreKey,
		httpSecretValue,
		httpExternalRef,
		httpHasSaved,
	} = params;
	const upstreamName = draft.name.trim();
	const secretsMap: Record<string, string> = {};
	const secretDeletes: string[] = [];
	const submitDraft: UpstreamDraft = { ...draft };

	if (draft.transport === "stdio") {
		const envMap: Record<string, string> = {};
		for (const row of envRows) {
			const k = row.key.trim();
			if (k) envMap[k] = row.value;
		}
		submitDraft.envText = formatKVLines(envMap);
		const mounts: UpstreamMount[] = [];
		const seenMountPaths = new Set<string>();
		for (const row of mountRows) {
			const name = row.name.trim();
			const mountPath = row.mountPath.trim();
			const key = row.key.trim();
			if (!name && !mountPath && !key) continue;
			if (!name || !mountPath) {
				return {
					ok: false,
					tab: "basic",
					message: "请填写卷挂载的资源名称和容器挂载路径",
				};
			}
			if (name.startsWith("airlock-")) {
				return {
					ok: false,
					tab: "basic",
					message: `挂载资源名称 ${name} 不能使用保留前缀 airlock-`,
				};
			}
			if (!mountPath.startsWith("/")) {
				return {
					ok: false,
					tab: "basic",
					message: `容器挂载路径 ${mountPath} 必须以 / 开头`,
				};
			}
			if (seenMountPaths.has(mountPath)) {
				return {
					ok: false,
					tab: "basic",
					message: `容器挂载路径 ${mountPath} 重复`,
				};
			}
			seenMountPaths.add(mountPath);
			mounts.push({
				kind: row.kind,
				name,
				mountPath,
				...(key ? { key } : {}),
			});
		}
		submitDraft.mounts = mounts;
		const secretEnvMap: Record<string, string> = {};
		const activeStoreKeys = new Set<string>();
		for (const row of secretEnvRows) {
			const envName = row.envName.trim();
			if (!envName) continue;
			if (row.mode === "store") {
				if (!row.hasSaved && !row.value) {
					return {
						ok: false,
						tab: "auth",
						toast: true,
						message: `请输入加密环境变量 ${envName} 的凭据值`,
					};
				}
				const key = row.storeKey || envName;
				secretEnvMap[envName] = `store:${upstreamName}#${key}`;
				activeStoreKeys.add(key);
				if (row.value) secretsMap[key] = row.value;
			} else {
				if (!row.externalRef.trim()) {
					return {
						ok: false,
						tab: "auth",
						toast: true,
						message: `请输入环境变量 ${envName} 的外部凭据引用`,
					};
				}
				secretEnvMap[envName] = row.externalRef.trim();
			}
		}
		submitDraft.secretEnvText = formatKVLines(secretEnvMap);
		for (const oldKey of initialStoreKeys) {
			if (!activeStoreKeys.has(oldKey)) secretDeletes.push(oldKey);
		}
		if (httpHasSaved && httpStoreKey && !activeStoreKeys.has(httpStoreKey)) {
			secretDeletes.push(httpStoreKey);
		}
	} else {
		if (httpAuthMode === "store") {
			if (!httpHasSaved && !httpSecretValue) {
				return {
					ok: false,
					tab: "auth",
					toast: true,
					message: "请输入鉴权凭据值",
				};
			}
			const key = httpStoreKey || "token";
			submitDraft.secretRef = `store:${upstreamName}#${key}`;
			if (httpSecretValue) secretsMap[key] = httpSecretValue;
			for (const oldKey of initialStoreKeys) {
				if (oldKey !== key) secretDeletes.push(oldKey);
			}
		} else if (httpAuthMode === "ref") {
			if (!httpExternalRef.trim()) {
				return {
					ok: false,
					tab: "auth",
					toast: true,
					message: "请输入外部凭据引用",
				};
			}
			submitDraft.secretRef = httpExternalRef.trim();
			if (httpHasSaved && httpStoreKey) secretDeletes.push(httpStoreKey);
			for (const oldKey of initialStoreKeys) secretDeletes.push(oldKey);
		} else {
			submitDraft.secretRef = "";
			if (httpHasSaved && httpStoreKey) secretDeletes.push(httpStoreKey);
			for (const oldKey of initialStoreKeys) secretDeletes.push(oldKey);
		}
	}
	return {
		ok: true,
		upstreamName,
		submitDraft,
		secretsMap,
		secretDeletes,
	};
}
