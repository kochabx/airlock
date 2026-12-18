// Code generated from api/openapi.yaml by scripts/gen-openapi-types.mjs. DO NOT EDIT.

export interface components {
	schemas: {
		Problem: {
			error: "invalid_request" | "invalid_role" | "role_conflict" | "role_not_found" | "role_operation_failed" | "unauthorized" | "forbidden" | "not_found" | "method_not_allowed" | "conflict" | "rate_limited" | "cross_origin_rejected" | "totp_invalid" | "totp_unavailable" | "iam_signature_invalid" | "iam_signature_unavailable" | "invalid_credentials" | "setup_token_invalid" | "sso_failed" | "sso_unavailable" | "self_delete" | "review_changed" | "sync_rejected" | "sync_unavailable" | "audit_unavailable" | "audit_unsearchable" | "registry_unavailable" | "console_not_built" | "internal_error" | "unavailable";
			message: string;
		};
		TOTPCode: string;
		Plan: {
			id: string;
			traceId: string;
			owner: string;
			tool: string;
			impact?: string;
			args?: Record<string, unknown>;
			policyVersion: string;
			created: string;
			expires: string;
			needsApproval: boolean;
			quorum: number;
			approverRoles?: (string)[];
			dryRun?: string;
			state: components["schemas"]["PlanState"];
			approvals: ({
				subject: string;
				at: string;
			})[];
			breakGlass?: boolean;
			breakGlassReason?: string;
			executionId?: string;
			result?: unknown;
			connector: string;
			environment?: string;
		};
		PlanState: "planned" | "approved" | "rejected" | "expired" | "executing" | "succeeded" | "failed" | "unknown";
		ReviewAction: {
			reason?: string;
			totp?: components["schemas"]["TOTPCode"];
		};
		TOTPOnly: {
			totp?: components["schemas"]["TOTPCode"];
		};
		OAuthError: {
			error: "invalid_request" | "invalid_client" | "invalid_grant" | "unsupported_grant_type" | "invalid_scope" | "invalid_target" | "invalid_client_metadata" | "invalid_redirect_uri" | "temporarily_unavailable" | "slow_down" | "server_error";
			error_description?: string;
		};
		OAuthClientRegistration: {
			client_name?: string;
			redirect_uris: (string)[];
			grant_types?: ("authorization_code" | "refresh_token")[];
			response_types?: ("code")[];
			token_endpoint_auth_method?: "none";
		};
		OAuthClient: {
			client_id: string;
			client_id_issued_at: number;
			client_name: string;
			redirect_uris: (string)[];
			grant_types: (string)[];
			response_types: (string)[];
			token_endpoint_auth_method: "none";
		};
		OAuthTokenRequest: {
			grant_type: "authorization_code" | "refresh_token";
			client_id: string;
			code?: string;
			redirect_uri?: string;
			code_verifier?: string;
			refresh_token?: string;
			resource?: string;
			scope?: "mcp";
		};
		OAuthTokens: {
			access_token: string;
			token_type: "Bearer";
			expires_in: number;
			refresh_token: string;
			scope: string;
		};
		AuthorizeRequest: {
			responseType: "code";
			clientId: string;
			redirectUri: string;
			codeChallenge: string;
			codeChallengeMethod: "S256";
			state?: string;
			resource?: string;
			scope?: string;
		};
		OAuthConsent: {
			clientId: string;
			clientName: string;
			clientKind: "dcr" | "cimd";
			redirectHost: string;
			resource: string;
			scope: string;
		};
		OAuthSession: {
			id: string;
			clientId: string;
			clientName: string;
			subject: string;
			resource: string;
			scope: string;
			created: string;
			lastUsed: string;
			expires: string;
		};
		UpstreamRuntimeState: {
			phase: "pulling" | "starting" | "ready" | "backoff" | "failed";
			pullProgress?: number;
			lastExitCode?: number;
			consecutiveFailures?: number;
			nextRetryAt?: string;
			lastError?: string;
		};
		DLPAllowlist: {
			keys?: (string)[];
			paths?: (string)[];
			patterns?: (string)[];
			stopwords?: (string)[];
		};
		DLPEntropy: {
			minLength?: number;
			minEffectiveBits?: number;
			hexThreshold?: number;
			base64Threshold?: number;
		};
		DLPActionKind: "redact" | "mask" | "pseudonymize" | "hash" | "withhold" | "audit";
		DLPAction: {
			kind: components["schemas"]["DLPActionKind"];
			tag?: string;
			keepHead?: number;
			keepTail?: number;
			maskChar?: number;
		};
		DLPProfile: {
			minConfidence: number;
			actions: Record<string, components["schemas"]["DLPAction"]>;
			pathActions?: Record<string, components["schemas"]["DLPAction"]>;
		};
		DLPRuleStatus: {
			id: string;
			infoType: string;
			source: "builtin" | "custom";
			enabled: boolean;
			pattern?: string;
			confidence?: number;
			keywords?: (string)[];
			validator?: string;
			capture?: number;
			minDigits?: number;
		};
		GovernanceEgressRule: {
			id: string;
			infoType: string;
			pattern: string;
			keywords?: (string)[];
			confidence: number;
			allowlist?: components["schemas"]["DLPAllowlist"];
		};
		GovernanceEgress: {
			pseudonymTtlSeconds?: number;
			defaultProfile?: string;
			maxDecodeDepth?: number;
			entropy?: components["schemas"]["DLPEntropy"];
			disabledRules?: (string)[];
			customRules?: (components["schemas"]["GovernanceEgressRule"])[];
			allowlist?: components["schemas"]["DLPAllowlist"];
			profiles?: Record<string, components["schemas"]["DLPProfile"]>;
		};
		GovernanceEgressSettings: {
			config: components["schemas"]["GovernanceEgress"];
			version: number;
		};
		GovernancePreviewRequest: {
			text: string;
			profile?: string;
			draft?: components["schemas"]["GovernanceEgress"];
		};
		DLPFinding: {
			start: number;
			end: number;
			path?: string;
			ruleId: string;
			infoType: string;
			confidence: number;
			action: components["schemas"]["DLPActionKind"];
		};
		DLPReport: {
			findings?: (components["schemas"]["DLPFinding"])[];
			redactions: number;
			audited: number;
			withheld: boolean;
			ruleCounts?: Record<string, number>;
		};
		GovernancePreviewResult: {
			scrubbed: string;
			changed: boolean;
			report: components["schemas"]["DLPReport"];
		};
		GovernanceEnvironment: {
			environment: string;
		};
		GovernanceAssetInput: {
			version?: number;
			name?: string;
			environment: string;
			ownerTeam?: string;
			criticality?: string;
			labels?: Record<string, string>;
		};
		GovernanceAsset: {
			version?: number;
			name: string;
			environment: string;
			ownerTeam?: string;
			criticality?: string;
			labels?: Record<string, string>;
			updatedBy?: string;
			updatedAt?: string;
		};
		GovernanceAssets: {
			assets: (components["schemas"]["GovernanceAsset"])[];
		};
		GovernanceLimits: {
			perPrincipal?: number;
			global?: number;
			maxCallsPerSession?: number;
			repeatFailureLimit?: number;
			loopGuard?: boolean;
		};
		GovernanceNotifyTarget: {
			id?: string;
			type: "webhook" | "feishu" | "lark" | "dingtalk" | "wecom" | "slack" | "telegram";
			urlEnv?: string;
			url?: string;
			hasUrl?: boolean;
			secretEnv?: string;
			secret?: string;
			hasSecret?: boolean;
			chatId?: string;
			events?: (string)[];
		};
		GovernanceNotifyTestRequest: {
			message?: string;
		};
		GovernanceNotifyTestResult: {
			sent: number;
			errors?: (string)[];
		};
		GovernancePolicyInput: {
			name?: string;
			rego: string;
			testRego?: string;
			mode: "enforce" | "shadow";
			enabled: boolean;
			version?: number;
		};
		GovernancePolicy: {
			name: string;
			rego: string;
			testRego?: string;
			mode: "enforce" | "shadow";
			enabled: boolean;
			version: number;
			updatedBy?: string;
			updatedAt?: string;
		};
		GovernancePolicies: {
			policies: (components["schemas"]["GovernancePolicy"])[];
		};
		GovernanceLLMTarget: {
			provider: string;
			model: string;
			weight?: number;
			priority?: number;
		};
		GovernanceLLMRoute: {
			targets: (components["schemas"]["GovernanceLLMTarget"])[];
		};
		GovernanceA2AAgent: {
			endpoint: string;
			secretRef?: string;
			tls?: Record<string, unknown> | null;
			access?: "read" | "write" | "destructive";
			approval?: boolean;
			impact?: string;
			pinnedCardHash?: string;
			timeoutSeconds?: number;
		};
		GovernanceCompositeStep: {
			id: string;
			tool: string;
			dependsOn?: (string)[];
			arguments?: Record<string, unknown>;
		};
		GovernanceComposite: {
			name?: string;
			description: string;
			inputSchema: Record<string, unknown>;
			steps: (components["schemas"]["GovernanceCompositeStep"])[];
			output?: unknown;
		};
		GovernanceLLMRouteRecord: {
			version?: number;
			name: string;
			spec: components["schemas"]["GovernanceLLMRoute"];
			updatedBy?: string;
			updatedAt?: string;
		};
		GovernanceLLMRouteList: {
			items: (components["schemas"]["GovernanceLLMRouteRecord"])[];
		};
		GovernanceA2AAgentRecord: {
			version?: number;
			name: string;
			spec: components["schemas"]["GovernanceA2AAgent"];
			updatedBy?: string;
			updatedAt?: string;
		};
		GovernanceA2AAgentList: {
			items: (components["schemas"]["GovernanceA2AAgentRecord"])[];
		};
		GovernanceCompositeRecord: {
			version?: number;
			name: string;
			spec: components["schemas"]["GovernanceComposite"];
			updatedBy?: string;
			updatedAt?: string;
		};
		GovernanceCompositeList: {
			items: (components["schemas"]["GovernanceCompositeRecord"])[];
		};
		RegistryTool: {
			name: string;
			description: string;
			upstream: string;
			protocol: "http" | "stdio" | "openapi";
			access: "read" | "write";
			scope: string;
			impact?: string;
			approval: boolean;
			roles: (string)[];
			team?: string;
			category?: string;
			inputSchema?: Record<string, unknown>;
			available: boolean;
			status?: string;
		};
		RegistryView: {
			tools: (components["schemas"]["RegistryTool"])[];
		};
		Grant: {
			id: string;
			state: "pending" | "active" | "revoked" | "expired";
			subject: string;
			environment: string;
			namespaces?: (string)[];
			upstreams?: (string)[];
			ttlSeconds: number;
			reason: string;
			requestedBy: string;
			approvedBy?: string;
			revokedBy?: string;
			created: string;
			expires: string;
		};
		GrantOptions: {
			subject: string;
			environments: (string)[];
			upstreams: (string)[];
			kubernetes?: {
				namespaces?: (string)[];
				open?: boolean;
			};
			maxTtlSeconds: number;
		};
		ToolReview: {
			id: string;
			upstream: string;
			tool: string;
			sha256: string;
			state: "pending" | "approved" | "rejected" | "superseded";
			descriptor: components["schemas"]["Descriptor"];
			signals: (string)[];
			discovered: string;
			decided?: string;
			decidedBy?: string;
			rule: null | {
				index: number;
				name?: string;
				access: "deny" | "read" | "write";
				approval: boolean;
				exposed: string;
			};
		};
		Descriptor: {
			name: string;
			description: string;
			annotations?: Record<string, unknown>;
			inputSchema?: Record<string, unknown>;
			outputSchema?: Record<string, unknown>;
		};
		Account: {
			username: string;
			kind: "user" | "service";
			source: string;
			systemRoles?: ("admin" | "approver" | "auditor" | "break-glass")[];
			roles?: (string)[];
			environments?: (string)[];
			namespaces?: (string)[];
			larkOpenId?: string;
			disabled: boolean;
			mustChangePassword: boolean;
			totpEnrolled: boolean;
			created: string;
			updated: string;
		};
		UserRequest: {
			username?: string;
			kind?: "user" | "service";
			systemRoles?: ("admin" | "approver" | "auditor" | "break-glass")[];
			roles?: (string)[];
			environments?: (string)[];
			namespaces?: (string)[];
			larkOpenId?: string;
			disabled?: boolean;
		};
		APIToken: {
			id: string;
			owner: string;
			name: string;
			expires?: string;
			lastUsed?: string;
			revoked?: string;
			created: string;
		};
		TokenList: {
			tokens: (components["schemas"]["APIToken"])[];
		};
		ReviewResult: {
			review: components["schemas"]["ToolReview"];
			live: boolean;
			sync: string;
		};
		BulkReviewResult: {
			approved: (components["schemas"]["ToolReview"])[];
			failed?: Record<string, string>;
			live: boolean;
			sync: string;
		};
		TokenCreateRequest: {
			name: string;
			ttlDays?: number;
		};
		IssuedToken: {
			token: components["schemas"]["APIToken"];
			secret: string;
		};
		ResetRequest: {
			totp: components["schemas"]["TOTPCode"];
		};
		AuditEvent: {
			time?: string;
			trace_id?: string;
			principal?: string;
			agent?: string;
			tool?: string;
			policy_version?: string;
			argument_count?: number;
			decision?: string;
			reason?: string;
			result?: string;
			error?: string;
			downstream_ms?: number;
			plan_id?: string;
			execution_id?: string;
			approved?: boolean;
			injection?: (string)[];
			estimated_tokens?: number;
			jit_grant?: string;
		};
		DynamicUpstreamTLS: {
			caFile?: string;
			certFile?: string;
			keyFile?: string;
		};
		DynamicUpstreamCircuitBreaker: {
			failureThreshold?: number;
			openSeconds?: number;
			halfOpenMaxCalls?: number;
		};
		DynamicUpstreamContainer: {
			image: string;
			args?: (string)[];
			network?: "" | "none" | "isolated" | "host";
			egressAllow?: (string)[];
			memoryMb?: number;
			cpus?: number;
			pidsLimit?: number;
			port?: number;
			path?: string;
			env?: Record<string, string>;
			secretEnv?: Record<string, string>;
		};
		DynamicUpstreamOperation: {
			id: string;
			name?: string;
			readOnly?: boolean;
		};
		DynamicUpstreamOpenAPI: {
			specFile?: string;
			specData?: string;
			sha256?: string;
			allowPrivateNetwork?: boolean;
			operations: (components["schemas"]["DynamicUpstreamOperation"])[];
		};
		DynamicUpstreamConfig: {
			transport: "http" | "stdio" | "openapi";
			endpoint?: string;
			secretRef?: string;
			header?: string;
			tls?: components["schemas"]["DynamicUpstreamTLS"] | null;
			timeoutSeconds?: number;
			allowPrivateNetwork?: boolean;
			container?: components["schemas"]["DynamicUpstreamContainer"] | null;
			openapi?: components["schemas"]["DynamicUpstreamOpenAPI"] | null;
			maxConcurrency?: number;
			schemaCheckSeconds?: number;
			maxDownstreamBytes?: number;
			circuitBreaker?: components["schemas"]["DynamicUpstreamCircuitBreaker"] | null;
		};
		DynamicUpstreamCanonical: {
			kind: "shell" | "sql" | "k8s" | "k8s_manifest" | "promql" | "logql" | "redis";
			arg?: string;
			dialect?: string;
			assetArg?: string;
			namespaceArg?: string;
			nameArg?: string;
			group?: string;
			version?: string;
			resource?: string;
			verb?: string;
			requiredLabels?: (string)[];
			readOnlyCommands?: (string)[];
		};
		DynamicUpstreamRule: {
			name?: string;
			upstream?: string;
			prefix?: string;
			match: (string)[];
			exclude?: (string)[];
			access: "deny" | "read" | "write";
			impact?: string;
			scope?: "" | "namespace" | "upstream";
			scopeArg?: string;
			aliases?: (string)[];
			keywords?: (string)[];
			redactFields?: (string)[];
			contextArgs?: Record<string, string>;
			approval?: boolean;
			timeoutSeconds?: number;
			retries?: number;
			concurrency?: number;
			ratePerSecond?: number;
			maxBytes?: number;
			maxLines?: number;
			cacheSeconds?: number;
			maxTokens?: number;
			canonical?: components["schemas"]["DynamicUpstreamCanonical"] | null;
			secretRef?: string;
			dryRunTool?: string;
			statusTool?: string;
			dryRunArgs?: Record<string, unknown>;
			paramLocks?: Record<string, unknown>;
		};
		DynamicUpstreamCreate: {
			name: string;
			enabled?: boolean;
			upstream: components["schemas"]["DynamicUpstreamConfig"];
			rules: (components["schemas"]["DynamicUpstreamRule"])[];
			secrets?: Record<string, string>;
		};
		DynamicUpstreamUpdate: {
			enabled?: boolean;
			upstream: components["schemas"]["DynamicUpstreamConfig"];
			rules: (components["schemas"]["DynamicUpstreamRule"])[];
			version: number;
			secretAction?: "keep" | "set" | "clear";
			secrets?: Record<string, string>;
			secretDeletes?: (string)[];
		};
		DynamicUpstreamRecord: {
			name: string;
			enabled: boolean;
			upstream: components["schemas"]["DynamicUpstreamConfig"];
			rules: (components["schemas"]["DynamicUpstreamRule"])[];
			shadowed?: boolean;
			imageDigest?: string;
			hasSecret: boolean;
			secretKeys?: (string)[];
			secretVersion: number;
			secretUpdatedAt?: string;
			version: number;
			createdBy: string;
			updatedBy: string;
			createdAt: string;
			updatedAt: string;
		};
		DynamicUpstreamList: {
			upstreams: (components["schemas"]["DynamicUpstreamRecord"])[];
		};
		DynamicUpstreamCapabilities: {
			enabled?: boolean;
			containerEnabled?: boolean;
			runnerDriver?: "docker" | "kubernetes";
			isolatedNetwork?: boolean;
			allowHostNetwork?: boolean;
			encryptionEnabled?: boolean;
			maxUpstreams?: number;
		};
		DynamicUpstreamProbeTool: {
			name: string;
			description?: string;
			readOnly: boolean;
		};
		DynamicUpstreamProbe: {
			healthy: boolean;
			latencyMs: number;
			imageDigest?: string;
			tools: (components["schemas"]["DynamicUpstreamProbeTool"])[];
			error?: string;
		};
		DynamicUpstreamUpgrade: {
			image?: string;
		};
		DynamicUpstreamRollback: {
			version: number;
		};
		DynamicUpstreamHistoryEntry: {
			version: number;
			imageDigest?: string;
			upstream: components["schemas"]["DynamicUpstreamConfig"];
			rules: (components["schemas"]["DynamicUpstreamRule"])[];
			updatedBy: string;
			updatedAt: string;
		};
		DynamicUpstreamHistory: {
			history: (components["schemas"]["DynamicUpstreamHistoryEntry"])[];
		};
		SyncState: "synced" | "pending" | "syncing" | "failed";
		RolePermission: {
			kind: "tool" | "resource" | "prompt" | "llm" | "a2a";
			upstreams?: (string)[];
			access?: ("read" | "write" | "destructive")[];
			match: (string)[];
			exclude?: (string)[];
		};
		RoleWrite: {
			name?: string;
			description?: string;
			enabled?: boolean;
			permissions?: (components["schemas"]["RolePermission"])[];
			version?: number;
		};
		Role: {
			name: string;
			description?: string;
			enabled: boolean;
			permissions: (components["schemas"]["RolePermission"])[];
			source: "yaml" | "db";
			version?: number;
			createdBy?: string;
			updatedBy?: string;
			created?: string;
			updated?: string;
		};
		RolePreview: {
			matched: Record<string, ({
				name: string;
				upstream: string;
				access: string;
			})[]>;
			counts: Record<string, number>;
		};
		RoleView: components["schemas"]["Role"] & components["schemas"]["RolePreview"] & {
			shadowed?: boolean;
			boundAccounts: number;
		};
		RevisionVector: {
			roles?: string;
			upstreams?: string;
			exports?: string;
			governance?: string;
		};
		ReplicaSyncStatus: {
			replicaId: string;
			state: components["schemas"]["SyncState"];
			configVersion?: string;
			appliedRevisions?: components["schemas"]["RevisionVector"];
			appliedEpoch?: number;
			reason?: string;
			startedAt?: string;
			finishedAt?: string;
			updatedAt: string;
			lastError?: string;
		};
		SyncStatus: {
			state: components["schemas"]["SyncState"];
			totalReplicas: number;
			syncedReplicas: number;
			failedReplicas: number;
			desiredRevisions?: components["schemas"]["RevisionVector"];
			desiredEpoch?: number;
			lastError?: string;
			replicas?: (components["schemas"]["ReplicaSyncStatus"])[];
		};
		ExportRecord: {
			kind: "tool" | "rule" | "resource" | "prompt";
			id: string;
			priority: number;
			enabled: boolean;
			spec: Record<string, unknown>;
			version: number;
			createdBy?: string;
			updatedBy?: string;
			createdAt: string;
			updatedAt: string;
		};
		ExportListResponse: {
			items: (components["schemas"]["ExportRecord"])[];
		};
		ExportMutationRequest: {
			enabled?: boolean;
			priority?: number;
			version?: number;
			spec: Record<string, unknown>;
		};
		ExportToolBatchItem: {
			name: string;
			enabled?: boolean;
			version?: number;
			spec: Record<string, unknown>;
		};
		ExportToolsBatchRequest: {
			items: (components["schemas"]["ExportToolBatchItem"])[];
		};
		ExportRuleReorderRequest: {
			ids: (string)[];
		};
		ExportPreviewRequest: {
			kind: "tool" | "rule" | "resource" | "prompt";
			spec: Record<string, unknown>;
		};
		ExportPreviewItem: {
			exposedName: string;
			upstream: string;
			downstream: string;
			access: string;
			source: string;
			reviewState: string;
			shadowedBy?: string;
		};
		ExportPreviewResult: {
			matched: (components["schemas"]["ExportPreviewItem"])[];
			warnings?: (string)[];
		};
		GatewayStatus: {
			sync?: components["schemas"]["SyncStatus"];
			configVersion?: string;
			loaded?: string;
			policyVersion?: string;
			toolReviews?: Record<string, number>;
			upstreams?: ({
				name: string;
				transport: string;
				healthy: boolean;
				error?: string;
				detail?: string;
				circuit: "closed" | "open" | "half_open";
				driftPaused: boolean;
				pins: number;
				source?: "yaml" | "db";
				fingerprint?: string;
				runtime?: components["schemas"]["UpstreamRuntimeState"];
				stderr?: {
					lines?: ({
						time?: string;
						line?: string;
						seq?: number;
					})[];
					dropped?: number;
					truncated?: number;
				};
			})[];
		};
		SignInStep: {
			next?: "change_password" | "enroll_totp" | "totp";
		};
		ProtectedResource: {
			resource: string;
			authorization_servers: (string)[];
			scopes_supported?: (string)[];
			bearer_methods_supported: (string)[];
			resource_name?: string;
		};
		ToolError: {
			error?: "denied" | "unknown_tool" | "schema_validation_failed" | "plan_unavailable" | "plan_invalidated" | "command_rejected" | "change_window_closed" | "namespace_not_allowed" | "not_authorized" | "plugin_denied" | "command_not_granted" | "dry_run_unavailable" | "credentials_unavailable" | "backend_misconfigured" | "forensics_unavailable" | "policy_error" | "platform_guardrail" | "requires_approval" | "rate_limited" | "backend_unavailable" | "downstream_error" | "tool_paused" | "audit_unavailable" | "response_withheld" | "execution_status_unknown" | "query_too_expensive" | "repeated_failure" | "session_budget_exceeded" | "loop_guard_unavailable" | "param_locked";
			message?: string;
			hint?: string;
			retryable?: boolean;
		};
	};
}
