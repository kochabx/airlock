// Response shapes of the management API (camelCase DTOs).
import type { components } from "@/shared/api/openapi.gen.ts";

export type ApiSchemas = components["schemas"];
export type ReplicaSyncStatus = ApiSchemas["ReplicaSyncStatus"];
export type SyncStatus = ApiSchemas["SyncStatus"];
export type SyncState = ApiSchemas["SyncState"];

export type Me = ApiSchemas["MeResponse"];
export type SystemRole = NonNullable<Me["systemRoles"]>[number];

export type Plan = ApiSchemas["Plan"];
export type PlanState = ApiSchemas["PlanState"];
export type Grant = ApiSchemas["Grant"];
export type GrantOptions = ApiSchemas["GrantOptions"];
export type ScopeGrantOptions = NonNullable<GrantOptions["scopes"]>[string];

export type GatewayStatus = ApiSchemas["GatewayStatus"];
export type UpstreamStatus = NonNullable<GatewayStatus["upstreams"]>[number];
export type StderrLine = NonNullable<
	NonNullable<UpstreamStatus["stderr"]>["lines"]
>[number];

export type AuditEvent = ApiSchemas["AuditEvent"];
export type AuditSummary = ApiSchemas["AuditSummary"];
export type AuditSummaryBucket = ApiSchemas["AuditSummaryBucket"];

export type Account = ApiSchemas["Account"];
export type User = ApiSchemas["Account"];
export type UserOptions = ApiSchemas["UserOptionsResponse"];
export type APIToken = ApiSchemas["APIToken"];

export type CanonicalSpec = NonNullable<ApiSchemas["ToolView"]["canonical"]>;

export type ToolState =
	| "discovered"
	| "active"
	| "disabled"
	| "rejected"
	| "drifted";

export interface DownstreamDescriptor {
	name: string;
	description?: string;
	annotations?: Record<string, unknown>;
	inputSchema?: Record<string, unknown>;
	outputSchema?: Record<string, unknown>;
}

export interface ToolSpec {
	exposedName?: string;
	access?: string;
	scope?: string;
	scopeArg?: string;
	impact?: string;
	approval?: boolean;
	dryRunTool?: string;
	dryRunArgs?: Record<string, unknown>;
	statusTool?: string;
	canonical?: CanonicalSpec;
	paramLocks?: Record<string, unknown>;
	contextArgs?: Record<string, string>;
	secretRef?: string;
	aliases?: string[];
	keywords?: string[];
	timeoutSeconds?: number;
	retries?: number;
	concurrency?: number;
	ratePerSecond?: number;
	maxBytes?: number;
	maxLines?: number;
	cacheSeconds?: number;
	maxTokens?: number;
	redactFields?: string[];
}

export interface ToolRecord {
	upstream: string;
	downstream: string;
	exposedName: string;
	state: ToolState;
	approvedSha256?: string;
	approvedDescriptor?: DownstreamDescriptor;
	pendingSha256?: string;
	pendingDescriptor?: DownstreamDescriptor;
	injectionSignals?: string[];
	approvedBy?: string;
	approvedAt?: string;
	discoveredAt: string;
	spec: ToolSpec;
	version: number;
	updatedBy?: string;
	updatedAt?: string;
}

export interface VariantSpec {
	exposedName?: string;
	paramLocks?: Record<string, unknown>;
	contextArgs?: Record<string, string>;
	secretRef?: string;
	aliases?: string[];
	keywords?: string[];
	timeoutSeconds?: number;
	retries?: number;
	concurrency?: number;
	ratePerSecond?: number;
	maxBytes?: number;
	maxLines?: number;
	cacheSeconds?: number;
	maxTokens?: number;
	redactFields?: string[];
}

export interface ToolVariant {
	name: string;
	upstream: string;
	downstream: string;
	enabled: boolean;
	spec: VariantSpec;
	version: number;
	updatedBy?: string;
	updatedAt?: string;
}

export interface ResourceSpec {
	name?: string;
	description: string;
	upstream: string;
	uriTemplate: string;
	allow: string[];
	maxBytes?: number;
}

export interface ResourceRecord {
	name: string;
	upstream: string;
	enabled: boolean;
	spec: ResourceSpec;
	version: number;
	updatedBy?: string;
	updatedAt?: string;
}

export interface PromptSpec {
	name?: string;
	description: string;
	upstream: string;
	prompt: string;
}

export interface PromptRecord {
	name: string;
	upstream: string;
	enabled: boolean;
	spec: PromptSpec;
	version: number;
	updatedBy?: string;
	updatedAt?: string;
}

export interface Snapshot {
	upstreams?: {
		name: string;
		transport: string;
		source?: string;
		endpoint?: string;
		image?: string;
	}[];
	plugins?: { name: string; kind: string; enabled: boolean }[];
	tools?: unknown[];
	resources?: unknown[];
	prompts?: unknown[];
}

export type UpstreamRuntimeState = ApiSchemas["UpstreamRuntimeState"];
export type UpstreamContainerConfig = ApiSchemas["DynamicUpstreamContainer"];
export type UpstreamConfig = ApiSchemas["DynamicUpstreamConfig"];
export type DynamicUpstream = ApiSchemas["DynamicUpstreamRecord"];
export type UpstreamCapabilities = ApiSchemas["DynamicUpstreamCapabilities"];
export type UpstreamProbeResult = ApiSchemas["DynamicUpstreamProbe"];
export type UpstreamHistoryEntry = ApiSchemas["DynamicUpstreamHistoryEntry"];

export type ToolView = Omit<ApiSchemas["ToolView"], "protocol" | "access"> & {
	protocol: ApiSchemas["ToolView"]["protocol"] | "";
	access: ApiSchemas["ToolView"]["access"];
	downstream?: string;
	state?: ToolState;
	approvedSha256?: string;
	pendingSha256?: string;
	injectionSignals?: string[];
	approvedBy?: string;
	approvedAt?: string;
	version?: number;
};
export type ToolProtocol = ToolView["protocol"];
export type ToolsView = ApiSchemas["ToolsView"];

export type RolePermission = ApiSchemas["RolePermission"];
export type RolePermissionKind = RolePermission["kind"];
export type Role = ApiSchemas["Role"];
export type RoleMatchGroup =
	| "tools"
	| "resources"
	| "prompts"
	| "llmRoutes"
	| "a2aAgents";
export type RolePreview = ApiSchemas["RolePreview"];
export type RoleView = ApiSchemas["RoleView"];
