import { API, ApiError, del, get, post, put, resourcePath } from "./api.ts";

import type { ApiSchemas, ExportKind, ExportPreviewResult } from "./types.ts";
export type ToolAccess = "read" | "write" | "destructive" | "deny";

export interface CanonicalSpec {
	kind: string;
	arg?: string;
}

export interface ToolSpec {
	name?: string;
	upstream?: string;
	tool?: string;
	description?: string;
	access?: ToolAccess;
	approval?: boolean;
	scope?: string;
	scopeArg?: string;
	aliases?: string[];
	keywords?: string[];
	timeoutSeconds?: number;
	retries?: number;
	concurrency?: number;
	ratePerSecond?: number;
	cacheSeconds?: number;
	maxBytes?: number;
	maxLines?: number;
	maxTokens?: number;
	paramLocks?: Record<string, unknown>;
	contextArgs?: Record<string, string>;
	secretRef?: string;
	redactFields?: string[];
	canonical?: CanonicalSpec;
	dryRunTool?: string;
	dryRunArgs?: Record<string, unknown>;
	statusTool?: string;
	inputSchema?: Record<string, unknown>;
}

export interface RuleSpec extends ToolSpec {
	match?: string[];
	exclude?: string[];
	prefix?: string;
}

export interface ResourceSpec {
	name?: string;
	description: string;
	upstream: string;
	uriTemplate: string;
	allow: string[];
	maxBytes?: number;
}

export interface PromptSpec {
	name?: string;
	description: string;
	upstream: string;
	prompt: string;
}

export type ExportRecord<T = ApiSchemas["ExportRecord"]["spec"]> = Omit<
	ApiSchemas["ExportRecord"],
	"spec"
> & { spec: T };

export interface ConfigImportResult {
	imported: number;
	mode: string;
}

export const READ_LIMITS_PRESET: Partial<ToolSpec> = {
	access: "read",
	timeoutSeconds: 20,
	retries: 1,
	maxBytes: 262144,
	cacheSeconds: 5,
};

export const listExportTools = (signal?: AbortSignal) =>
	get<{ items?: ExportRecord<ToolSpec>[] }>(API.exportTools, { signal }).then(
		(r) => r.items ?? [],
	);

export const putExportTool = (
	name: string,
	spec: ToolSpec,
	enabled = true,
	version = 0,
	totp?: string,
) =>
	put<ExportRecord<ToolSpec>>(
		resourcePath(API.exportTools, name),
		{ spec, enabled, version },
		{ totp },
	);

export const deleteExportTool = (name: string, totp?: string) =>
	del(resourcePath(API.exportTools, name), { totp });

export interface ExportToolBatchItem {
	name: string;
	spec: ToolSpec;
	enabled?: boolean;
	version?: number;
}

export const batchPutExportTools = (
	items: ExportToolBatchItem[],
	totp?: string,
) =>
	post<{ items?: ExportRecord<ToolSpec>[] }>(
		API.exportToolsBatch,
		{
			items,
		},
		{ totp },
	).then((r) => r.items ?? []);

export const listExportRules = (signal?: AbortSignal) =>
	get<{ items?: ExportRecord<RuleSpec>[] }>(API.exportRules, { signal }).then(
		(r) => r.items ?? [],
	);

export const createExportRule = (
	spec: RuleSpec,
	enabled = true,
	totp?: string,
) => post<ExportRecord<RuleSpec>>(API.exportRules, { spec, enabled }, { totp });

export const updateExportRule = (
	id: string,
	spec: RuleSpec,
	enabled: boolean,
	priority: number,
	version: number,
	totp?: string,
) =>
	put<ExportRecord<RuleSpec>>(
		resourcePath(API.exportRules, id),
		{
			spec,
			enabled,
			priority,
			version,
		},
		{ totp },
	);

export const deleteExportRule = (id: string, totp?: string) =>
	del(resourcePath(API.exportRules, id), { totp });

export const reorderExportRules = (ids: string[], totp?: string) =>
	post<void>(API.exportRulesReorder, { ids }, { totp });

export const listExportResources = (signal?: AbortSignal) =>
	get<{ items?: ExportRecord<ResourceSpec>[] }>(API.exportResources, {
		signal,
	}).then((r) => r.items ?? []);

export const putExportResource = (
	name: string,
	spec: ResourceSpec,
	enabled = true,
	version = 0,
	totp?: string,
) =>
	put<ExportRecord<ResourceSpec>>(
		resourcePath(API.exportResources, name),
		{ spec, enabled, version },
		{ totp },
	);

export const deleteExportResource = (name: string, totp?: string) =>
	del(resourcePath(API.exportResources, name), { totp });

export const listExportPrompts = (signal?: AbortSignal) =>
	get<{ items?: ExportRecord<PromptSpec>[] }>(API.exportPrompts, {
		signal,
	}).then((r) => r.items ?? []);

export const putExportPrompt = (
	name: string,
	spec: PromptSpec,
	enabled = true,
	version = 0,
	totp?: string,
) =>
	put<ExportRecord<PromptSpec>>(
		resourcePath(API.exportPrompts, name),
		{ spec, enabled, version },
		{ totp },
	);

export const deleteExportPrompt = (name: string, totp?: string) =>
	del(resourcePath(API.exportPrompts, name), { totp });

export const previewExport = (
	kind: ExportKind,
	spec: ToolSpec | RuleSpec,
	signal?: AbortSignal,
) => post<ExportPreviewResult>(API.exportPreview, { kind, spec }, { signal });

export async function importConfigYAML(
	raw: string,
	mode: "create-only" | "replace",
	totp?: string,
): Promise<ConfigImportResult> {
	const headers: Record<string, string> = {
		"Content-Type": "application/yaml",
	};
	if (totp) headers["X-Airlock-TOTP"] = totp;
	const res = await fetch(
		`${API.configImport}?mode=${encodeURIComponent(mode)}`,
		{
			method: "POST",
			headers,
			credentials: "same-origin",
			body: raw,
		},
	);
	const data = (await res.json().catch(() => null)) as
		| (ConfigImportResult & {
				message?: string;
				error?: string;
				code?: string;
		  })
		| null;
	if (!res.ok) {
		throw new ApiError(
			data?.message || data?.error || `${res.status} 导入失败`,
			res.status,
			data?.code ?? "",
			data,
		);
	}
	return data as ConfigImportResult;
}

export async function exportConfigYAML(): Promise<string> {
	const res = await fetch(API.configExport, {
		method: "GET",
		credentials: "same-origin",
		cache: "no-store",
	});
	if (!res.ok) {
		throw new Error(`${res.status} 导出失败`);
	}
	return res.text();
}
