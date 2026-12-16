// Response shapes of the management API (camelCase DTOs).
import type { components } from "./openapi.gen.ts";

export type ApiSchemas = components["schemas"];
export type ExportKind = ApiSchemas["ExportRecord"]["kind"];
export type ExportRecord = ApiSchemas["ExportRecord"];
export type ExportPreviewItem = ApiSchemas["ExportPreviewItem"];
export type ExportPreviewResult = ApiSchemas["ExportPreviewResult"];
export type ReplicaSyncStatus = ApiSchemas["ReplicaSyncStatus"];
export type SyncStatus = ApiSchemas["SyncStatus"];

export type SystemRole = "admin" | "approver" | "auditor" | "break-glass";

export interface Me {
	username: string;
	subject: string;
	source: string;
	method?: string;
	stage: "active" | "pending";
	systemRoles?: SystemRole[];
	roles?: string[];
	next?: "change_password" | "enroll_totp" | "totp";
}

export interface Approval {
	subject: string;
	at: string;
}

export interface Plan {
	id: string;
	state: PlanState;
	tool: string;
	owner?: string;
	impact?: string;
	traceId?: string;
	created: string;
	expires: string;
	quorum?: number;
	approverRoles?: string[];
	approvals?: Approval[];
	dryRun?: string;
	breakGlass?: boolean;
	breakGlassReason?: string;
	executionId?: string;
	policyVersion?: string;
	[key: string]: unknown;
}

export type PlanState =
	| "planned"
	| "approved"
	| "executing"
	| "unknown"
	| "succeeded"
	| "failed"
	| "rejected"
	| "expired";

export interface Grant {
	id: string;
	state: "pending" | "active" | "revoked" | "expired";
	subject: string;
	environment: string;
	scopes?: Record<string, string[]>;
	upstreams?: string[];
	ttlSeconds: number;
	reason: string;
	requestedBy: string;
	approvedBy?: string;
	revokedBy?: string;
	created: string;
	expires: string;
}

export interface ScopeGrantOptions {
	values: string[];
	open: boolean;
}

export interface GrantOptions {
	subject: string;
	environments: string[];
	upstreams: string[];
	scopes?: Record<string, ScopeGrantOptions>;
	maxTtlSeconds: number;
}

export interface ReviewRule {
	index: number;
	name?: string;
	access: "read" | "write" | "deny";
	approval?: boolean;
	exposed: string;
}

export interface ToolReview {
	id: string;
	upstream: string;
	tool: string;
	sha256: string;
	state: "pending" | "approved" | "rejected" | "superseded";
	descriptor: Record<string, unknown>;
	signals?: string[];
	rule?: ReviewRule;
	discovered: string;
	decided?: string;
	decidedBy?: string;
}

export interface ReviewBatch {
	approved: ToolReview[];
	failed?: Record<string, string>;
	live?: boolean;
	sync?: "pending";
}

export interface StderrLine {
	time: string;
	line: string;
	seq?: number;
}

export interface UpstreamStatus {
	name: string;
	transport: string;
	source?: string;
	healthy: boolean;
	error?: string;
	detail?: string;
	circuit?: "closed" | "open" | "half_open";
	driftPaused?: boolean;
	pins?: number;
	fingerprint?: string;
	runtime?: UpstreamRuntimeState;
	stderr?: { lines?: StderrLine[]; dropped?: number; truncated?: number };
}

export type SyncState = "synced" | "pending" | "syncing" | "failed";

export interface GatewayStatus {
	configVersion?: string;
	policyVersion?: string;
	loaded?: string;
	toolReviews?: Record<string, number>;
	sync?: SyncStatus;
	upstreams?: UpstreamStatus[];
}

export interface AuditEvent {
	time: string;
	trace_id?: string;
	principal?: string;
	agent?: string;
	tool?: string;
	decision?: string;
	result?: string;
	reason?: string;
	error?: string;
	environment?: string;
	upstream?: string;
	scopes?: Record<string, string[]>;
	client_ip?: string;
	plan_id?: string;
	execution_id?: string;
	approved?: boolean;
	jit_grant?: string;
	policy_version?: string;
	argument_count?: number;
	downstream_ms?: number;
	estimated_tokens?: number;
	injection?: string[];
	[key: string]: unknown;
}

export interface Account {
	systemRoles?: SystemRole[];
	username: string;
	source: string;
	roles?: string[];
	environments?: string[];
	scopes?: Record<string, string[]>;
	larkOpenId?: string;
}

export interface User extends Account {
	kind: "user" | "service";
	disabled?: boolean;
	totpEnrolled?: boolean;
}

export interface UserOptions {
	roles?: string[];
	environments?: string[];
	scopes?: Record<string, string[]>;
	roleScopes?: Record<string, string[]>;
	systemRoles?: string[];
}

export interface APIToken {
	id: string;
	name: string;
	owner?: string;
	created: string;
	expires?: string;
	lastUsed?: string;
	revoked?: string;
}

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

export type RegistryProtocol = "http" | "stdio" | "openapi";

export interface UpstreamContainerSecret {
	env?: string;
	file?: string;
	ref: string;
}

export interface UpstreamContainerConfig {
	image: string;
	args?: string[];
	network?: "none" | "isolated" | "host";
	egressAllow?: string[];
	memoryMb?: number;
	cpus?: number;
	pidsLimit?: number;
	env?: Record<string, string>;
	secretEnv?: Record<string, string>;
	secrets?: UpstreamContainerSecret[];
}

export interface UpstreamConfig {
	transport: "stdio" | "http" | "openapi";
	endpoint?: string;
	secretRef?: string;
	header?: string;
	allowPrivateNetwork?: boolean;
	timeoutSeconds?: number;
	maxConcurrency?: number;
	container?: UpstreamContainerConfig;
	openapi?: {
		specData?: string;
		sha256?: string;
		allowPrivateNetwork?: boolean;
		operations?: { id: string; name?: string; readOnly?: boolean }[];
	};
}

export interface UpstreamRule {
	name: string;
	upstream: string;
	match: string[];
	access: "read" | "write" | "deny";
	scope?: string;
	scopeArg?: string;
	impact?: string;
	approval?: boolean;
	prefix?: string;
}

export interface DynamicUpstream {
	name: string;
	enabled: boolean;
	shadowed?: boolean;
	imageDigest?: string;
	upstream: UpstreamConfig;
	rules: UpstreamRule[];
	hasSecret: boolean;
	secretKeys?: string[];
	secretVersion: number;
	secretUpdatedAt?: string;
	version: number;
	createdBy: string;
	updatedBy: string;
	createdAt: string;
	updatedAt: string;
}

export interface UpstreamCapabilities {
	enabled: boolean;
	containerEnabled: boolean;
	runnerDriver?: string;
	isolatedNetwork: boolean;
	allowHostNetwork?: boolean;
	encryptionEnabled: boolean;
	maxUpstreams: number;
}

export interface UpstreamProbeResult {
	healthy: boolean;
	latencyMs: number;
	imageDigest?: string;
	tools: { name: string; description?: string; readOnly?: boolean }[];
	error?: string;
}

export interface UpstreamHistoryEntry {
	version: number;
	imageDigest?: string;
	upstream: UpstreamConfig;
	rules: UpstreamRule[];
	updatedBy: string;
	updatedAt: string;
}

export interface UpstreamRuntimeState {
	phase: string;
	pullProgress?: number;
	lastExitCode?: number;
	consecutiveFailures?: number;
	nextRetryAt?: string;
	lastError?: string;
}

export interface RegistryTool {
	name: string;
	description: string;
	upstream: string;
	protocol: RegistryProtocol;
	access: "read" | "write";
	scope: string;
	impact?: string;
	approval: boolean;
	roles: string[];
	team?: string;
	category?: string;
	inputSchema?: Record<string, unknown>;
	available: boolean;
	status?: "available" | "restricted" | "pending" | "rejected" | "unexported";
}

export interface RegistryView {
	tools: RegistryTool[];
}

export type RolePermissionKind = "tool" | "resource" | "prompt" | "llm" | "a2a";
export interface RolePermission {
	kind: RolePermissionKind;
	upstreams?: string[];
	access?: string[];
	match: string[];
	exclude?: string[];
}
export interface Role {
	name: string;
	description?: string;
	enabled: boolean;
	permissions: RolePermission[];
	source?: "yaml" | "db";
	version?: number;
}
export type RoleMatchGroup =
	| "tools"
	| "resources"
	| "prompts"
	| "llmRoutes"
	| "a2aAgents";
export interface RolePreview {
	matched: Record<
		RoleMatchGroup,
		{ name: string; upstream: string; access: string }[]
	>;
	counts: Record<RoleMatchGroup, number>;
}
export interface RoleView extends Role, RolePreview {
	shadowed?: boolean;
	boundAccounts: number;
}
