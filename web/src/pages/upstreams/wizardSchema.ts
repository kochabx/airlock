import type { CodeLanguage } from "../../components/CodeEditor.tsx";
import type { UpstreamContainerSecret } from "../../lib/types.ts";
import type { UpstreamDraft } from "../../lib/upstreams.ts";
import { validateUpstreamName } from "../../lib/upstreams.ts";

export type WizardTab = "basic" | "auth";

let rowSeq = 1;
export const nextRowKey = () => `row-${rowSeq++}`;

export interface EnvRow {
	id: string;
	key: string;
	value: string;
}

export interface ContainerSecretRow {
	id: string;
	kind: "env" | "file";
	envName: string;
	mountPath: string;
	mode: "store" | "ref";
	format?: CodeLanguage;
	storeKey?: string;
	hasSaved: boolean;
	value: string;
	externalRef: string;
}

export function initContainerSecretRows(
	secrets: UpstreamContainerSecret[],
	upstreamName: string,
	savedKeys?: string[],
): ContainerSecretRow[] {
	const storePrefix = upstreamName ? `store:${upstreamName}#` : "";
	return secrets.map((item) => {
		const kind: "env" | "file" = item.file ? "file" : "env";
		if (storePrefix && item.ref.startsWith(storePrefix)) {
			const storeKey = item.ref.slice(storePrefix.length);
			return {
				id: nextRowKey(),
				kind,
				envName: item.env ?? "",
				mountPath: item.file ?? "",
				mode: "store",
				storeKey,
				hasSaved: Boolean(savedKeys?.includes(storeKey)),
				value: "",
				externalRef: "",
			};
		}
		return {
			id: nextRowKey(),
			kind,
			envName: item.env ?? "",
			mountPath: item.file ?? "",
			mode: "ref",
			hasSaved: false,
			value: "",
			externalRef: item.ref,
		};
	});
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
