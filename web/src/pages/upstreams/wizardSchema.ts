import { z } from "zod";
import type { UpstreamDraft } from "../../lib/upstreams.ts";
import { parseKVLines, validateUpstreamName } from "../../lib/upstreams.ts";

export type WizardTab = "basic" | "auth" | "rules";

let rowSeq = 1;
export const nextRowKey = () => `row-${rowSeq++}`;

export interface EnvRow {
	id: string;
	key: string;
	value: string;
}

export interface SecretEnvRow {
	id: string;
	envName: string;
	mode: "store" | "ref";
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
) {
	const trimmed = secretRef.trim();
	const storePrefix = upstreamName ? `store:${upstreamName}#` : "";
	if (!trimmed) {
		return {
			mode: "none" as const,
			storeKey: "token",
			hasSaved: false,
			externalRef: "",
		};
	}
	if (storePrefix && trimmed.startsWith(storePrefix)) {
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

const stdioSchema = z.object({
	image: z.string().trim().min(1, "请输入 OCI 镜像地址"),
	memoryMb: z
		.number()
		.finite()
		.min(64, "内存上限须在 64 ~ 8192 MB 之间")
		.max(8192, "内存上限须在 64 ~ 8192 MB 之间"),
	cpus: z
		.number()
		.finite()
		.min(0.1, "CPU 核数须在 0.1 ~ 16 之间")
		.max(16, "CPU 核数须在 0.1 ~ 16 之间"),
	pidsLimit: z
		.number()
		.finite()
		.min(16, "PID 上限须在 16 ~ 4096 之间")
		.max(4096, "PID 上限须在 16 ~ 4096 之间"),
});

export function validateWizardDraft(
	draft: UpstreamDraft,
	isEditing: boolean,
): { tab: WizardTab; message: string } | null {
	if (!isEditing) {
		const nameErr = validateUpstreamName(draft.name.trim());
		if (nameErr) return { tab: "basic", message: nameErr };
	}
	if (draft.transport === "stdio") {
		const res = stdioSchema.safeParse(draft);
		if (!res.success) {
			return {
				tab: "basic",
				message: res.error.issues[0]?.message ?? "基础配置无效",
			};
		}
	} else {
		if (!draft.endpoint.trim()) {
			return { tab: "basic", message: "请输入 Endpoint URL" };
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
	for (let i = 0; i < draft.rules.length; i++) {
		const r = draft.rules[i];
		if (!r.name.trim()) {
			return { tab: "rules", message: `第 ${i + 1} 条规则缺少名称` };
		}
		if (r.match.length === 0) {
			return { tab: "rules", message: `规则「${r.name}」至少需要匹配一个工具` };
		}
		if (r.access === "write" && !r.impact?.trim()) {
			return {
				tab: "rules",
				message: `写规则「${r.name}」必须填写影响说明（impact）`,
			};
		}
		const scopeVal = r.scope?.trim() ?? "";
		if (scopeVal && !/^[a-z][a-z0-9_-]{0,63}$/.test(scopeVal)) {
			return {
				tab: "rules",
				message: `规则「${r.name}」的 scope 只能包含小写字母、数字、_、-，且以字母开头`,
			};
		}
	}
	return null;
}
