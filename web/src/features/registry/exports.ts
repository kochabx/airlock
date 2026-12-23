import { API, del, get, post, put, resourcePath } from "@/shared/api/client.ts";

import type {
	ApiSchemas,
	ExportKind,
	ExportPreviewResult,
} from "@/shared/lib/types.ts";
export type ToolAccess = "read" | "write" | "destructive" | "deny";

export type CanonicalSpec = ApiSchemas["DynamicUpstreamCanonical"];
export type ToolSpec = ApiSchemas["ExportToolSpec"];
export type RuleSpec = ApiSchemas["ExportRuleSpec"];

export type ResourceSpec = ApiSchemas["ExportResourceSpec"];
export type PromptSpec = ApiSchemas["ExportPromptSpec"];

export type ExportRecord<T = ApiSchemas["ExportRecord"]["spec"]> = Omit<
	ApiSchemas["ExportRecord"],
	"spec"
> & { spec: T };

export type ConfigImportResult = ApiSchemas["ImportConfigBundleResponse"];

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

export type ExportToolBatchItem = ApiSchemas["ExportToolBatchItem"];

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

export function importConfigYAML(
	raw: string,
	mode: "create-only" | "replace",
	totp?: string,
): Promise<ConfigImportResult> {
	return post<ConfigImportResult>(
		`${API.configImport}?mode=${encodeURIComponent(mode)}`,
		raw,
		{
			totp,
			contentType: "application/yaml",
		},
	);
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
