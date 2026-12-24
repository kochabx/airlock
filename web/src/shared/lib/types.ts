// Response shapes of the management API (camelCase DTOs).
import type { components } from "@/shared/api/openapi.gen.ts";

export type ApiSchemas = components["schemas"];
export type ExportKind = ApiSchemas["ExportRecord"]["kind"];
export type ExportRecord = ApiSchemas["ExportRecord"];
export type ExportPreviewItem = ApiSchemas["ExportPreviewItem"];
export type ExportPreviewResult = ApiSchemas["ExportPreviewResult"];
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

export type ToolReview = ApiSchemas["ToolReview"];
export type ReviewBatch = ApiSchemas["BulkReviewResult"];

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

export interface Snapshot {
	upstreams?: {
		name: string;
		transport: string;
		source?: string;
		endpoint?: string;
		image?: string;
	}[];
	exports?: {
		name: string;
		upstream: string;
		access: string;
		roles?: string[];
		paramLocks?: Record<string, unknown>;
	}[];
	plugins?: { name: string; kind: string; enabled: boolean }[];
}

export type UpstreamRuntimeState = ApiSchemas["UpstreamRuntimeState"];
export type UpstreamContainerConfig = ApiSchemas["DynamicUpstreamContainer"];
export type UpstreamConfig = ApiSchemas["DynamicUpstreamConfig"];
export type UpstreamRule = ApiSchemas["DynamicUpstreamRule"];
export type DynamicUpstream = ApiSchemas["DynamicUpstreamRecord"];
export type UpstreamCapabilities = ApiSchemas["DynamicUpstreamCapabilities"];
export type UpstreamProbeResult = ApiSchemas["DynamicUpstreamProbe"];
export type UpstreamHistoryEntry = ApiSchemas["DynamicUpstreamHistoryEntry"];

export type RegistryTool = ApiSchemas["RegistryTool"];
export type RegistryProtocol = RegistryTool["protocol"];
export type RegistryView = ApiSchemas["RegistryView"];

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
