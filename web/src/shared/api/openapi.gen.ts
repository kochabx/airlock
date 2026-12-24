// Code generated from api/openapi.yaml by scripts/gen-openapi-types.mjs. DO NOT EDIT.

export interface components {
	schemas: {
		Problem: {
			error: "invalid_request" | "invalid_role" | "role_conflict" | "role_not_found" | "role_operation_failed" | "unauthorized" | "forbidden" | "not_found" | "method_not_allowed" | "conflict" | "rate_limited" | "cross_origin_rejected" | "totp_invalid" | "totp_not_enrolled" | "totp_replayed" | "totp_verification_unavailable" | "totp_unavailable" | "iam_signature_required" | "role_referenced" | "iam_signature_invalid" | "iam_signature_unavailable" | "invalid_credentials" | "setup_token_invalid" | "sso_failed" | "sso_unavailable" | "self_delete" | "review_changed" | "sync_rejected" | "sync_unavailable" | "audit_unavailable" | "audit_unsearchable" | "registry_unavailable" | "console_not_built" | "internal_error" | "unavailable";
			message: string;
			accounts?: (string)[];
		};
		IAMSignChallenge: (components["schemas"]["Problem"]) & ({
			error: "iam_signature_required";
			changeId: string;
			command: string;
			summary: string;
			expiresAt: string;
		});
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
		GovernanceAssetInput: {
			version?: number;
			name?: string;
			ownerTeam?: string;
			criticality?: string;
			labels?: Record<string, string>;
		};
		GovernanceAsset: {
			version?: number;
			name: string;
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
			source?: "static" | "dynamic";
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
			tls?: components["schemas"]["DynamicUpstreamTLS"] | null;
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
			source?: "static" | "dynamic";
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
			source?: "static" | "dynamic";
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
			source?: "static" | "dynamic";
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
			access: "" | "read" | "write" | "destructive" | "deny";
			scope: string;
			scopeArg?: string;
			impact?: string;
			approval: boolean;
			aliases?: (string)[];
			keywords?: (string)[];
			contextArgs?: Record<string, string>;
			timeoutSeconds?: number;
			retries?: number;
			concurrency?: number;
			ratePerSecond?: number;
			maxBytes?: number;
			maxLines?: number;
			cacheSeconds?: number;
			maxTokens?: number;
			redactFields?: (string)[];
			canonical?: components["schemas"]["DynamicUpstreamCanonical"] | null;
			secretRef?: string;
			dryRunTool?: string;
			dryRunArgs?: Record<string, unknown>;
			statusTool?: string;
			paramLocks?: Record<string, unknown>;
			roles: (string)[];
			inputSchema?: Record<string, unknown>;
			available: boolean;
			status?: "available" | "restricted" | "pending" | "rejected" | "unexported";
		};
		RegistryView: {
			tools: (components["schemas"]["RegistryTool"])[];
		};
		Grant: {
			id: string;
			state: "pending" | "active" | "revoked" | "expired";
			subject: string;
			scopes?: components["schemas"]["ResourceScopes"];
			upstreams?: (string)[];
			ttlSeconds: number;
			reason: string;
			requestedBy: string;
			approvedBy?: string;
			revokedBy?: string;
			created: string;
			expires: string;
		};
		ResourceScopes: Record<string, (string)[]>;
		GrantOptions: {
			subject: string;
			upstreams: (string)[];
			scopes?: Record<string, {
				open: boolean;
				values: (string)[];
			}>;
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
			scopes?: components["schemas"]["ResourceScopes"];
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
			scopes?: components["schemas"]["ResourceScopes"];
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
			live: false;
			sync: "pending";
		};
		BulkReviewResult: {
			approved: (components["schemas"]["ToolReview"])[];
			failed?: Record<string, string>;
			live: false;
			sync: "pending";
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
			upstream?: string;
			scopes?: Record<string, (string)[]>;
			client_ip?: string;
			dlpFindings?: Record<string, number>;
			config_details?: Record<string, unknown>;
			time: string;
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
		DynamicUpstreamMount: {
			kind: "secret" | "configMap";
			name: string;
			mountPath: string;
			key?: string;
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
			mounts?: (components["schemas"]["DynamicUpstreamMount"])[];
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
			operations: (components["schemas"]["DynamicUpstreamOperation"])[];
		};
		DynamicUpstreamConfig: {
			transport: "http" | "stdio" | "openapi";
			endpoint?: string;
			secretRef?: string;
			header?: string;
			tls?: components["schemas"]["DynamicUpstreamTLS"] | null;
			timeoutSeconds?: number;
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
			enabled: boolean;
			containerEnabled: boolean;
			runnerDriver?: "docker" | "kubernetes";
			isolatedNetwork: boolean;
			encryptionEnabled: boolean;
			maxUpstreams: number;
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
		RoleView: (components["schemas"]["Role"]) & (components["schemas"]["RolePreview"]) & ({
			shadowed?: boolean;
			boundAccounts: number;
		});
		RevisionVector: Record<string, string>;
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
			generationCount?: number;
			desiredRevisions?: components["schemas"]["RevisionVector"];
			desiredEpoch?: number;
			lastError?: string;
			replicas?: (components["schemas"]["ReplicaSyncStatus"])[];
		};
		ExportToolSpec: (components["schemas"]["ExportToolOptions"]) & ({
			name?: string;
			description?: string;
			upstream?: string;
			tool?: string;
			access?: "" | "read" | "write" | "destructive" | "deny";
			impact?: string;
			schemaSha256?: string;
			inputSchema?: Record<string, unknown>;
		});
		ExportToolOptions: {
			aliases?: (string)[];
			keywords?: (string)[];
			contextArgs?: Record<string, string>;
			approval?: boolean;
			scope?: string;
			scopeArg?: string;
			timeoutSeconds?: number;
			retries?: number;
			concurrency?: number;
			ratePerSecond?: number;
			maxBytes?: number;
			maxLines?: number;
			cacheSeconds?: number;
			maxTokens?: number;
			redactFields?: (string)[];
			canonical?: components["schemas"]["DynamicUpstreamCanonical"] | null;
			secretRef?: string;
			dryRunTool?: string;
			dryRunArgs?: Record<string, unknown>;
			statusTool?: string;
			paramLocks?: Record<string, unknown>;
		};
		ExportRuleSpec: (components["schemas"]["ExportToolOptions"]) & ({
			name?: string;
			upstream?: string;
			match?: (string)[];
			exclude?: (string)[];
			prefix?: string;
			impact?: string;
			access?: "read" | "write" | "deny";
		});
		ExportResourceSpec: {
			name?: string;
			description: string;
			upstream: string;
			uriTemplate: string;
			allow: (string)[];
			maxBytes?: number;
		};
		ExportPromptSpec: {
			name?: string;
			description: string;
			upstream: string;
			prompt: string;
		};
		ExportSpec: components["schemas"]["ExportToolSpec"] | components["schemas"]["ExportRuleSpec"] | components["schemas"]["ExportResourceSpec"] | components["schemas"]["ExportPromptSpec"];
		ExportRecord: {
			kind: "tool" | "rule" | "resource" | "prompt";
			id: string;
			priority: number;
			enabled: boolean;
			spec: components["schemas"]["ExportSpec"];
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
			spec: components["schemas"]["ExportSpec"];
		};
		ExportToolBatchItem: {
			name: string;
			enabled?: boolean;
			version?: number;
			spec: components["schemas"]["ExportToolSpec"];
		};
		ExportToolsBatchRequest: {
			items: (components["schemas"]["ExportToolBatchItem"])[];
		};
		ExportRuleReorderRequest: {
			ids: (string)[];
		};
		ExportPreviewRequest: {
			kind: "tool" | "rule" | "resource" | "prompt";
			spec: components["schemas"]["ExportSpec"];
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
			securityFields?: Record<string, unknown>;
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
		RevokeOAuthTokenRequest: {
			token: string;
			token_type_hint?: string;
			client_id: string;
		};
		ConsentInfoResponse: {
			consent: components["schemas"]["OAuthConsent"];
			error?: components["schemas"]["OAuthError"];
			redirectTo?: string;
		};
		ConsentDecisionRequest: {
			request: components["schemas"]["AuthorizeRequest"];
			approve: boolean;
		};
		ConsentDecisionResponse: {
			redirectTo: string;
		};
		MyOAuthSessionsResponse: {
			sessions: (components["schemas"]["OAuthSession"])[];
		};
		ListPlansResponse: {
			plans: (components["schemas"]["Plan"])[];
		};
		BreakGlassPlanRequest: {
			reason: string;
			totp?: components["schemas"]["TOTPCode"];
		};
		ResolvePlanRequest: {
			state: "succeeded" | "failed";
			executionId?: string;
		};
		ListGrantsResponse: {
			grants: (components["schemas"]["Grant"])[];
		};
		MyGrantsResponse: {
			grants: (components["schemas"]["Grant"])[];
		};
		RequestGrantRequest: {
			scopes?: components["schemas"]["ResourceScopes"];
			upstreams?: (string)[];
			ttlSeconds: number;
			reason: string;
		};
		RequestGrantResponse: {
			id: string;
		};
		ListExportsResponse: {
			reviews: (components["schemas"]["ToolReview"])[];
		};
		ApproveExportsRequest: {
			ids: (string)[];
			totp: components["schemas"]["TOTPCode"];
		};
		EffectiveConfigurationResponse: {
			version: string;
			config: Record<string, unknown>;
			sources: Record<string, "file" | "db">;
		};
		SnapshotResponse: {
			upstreams?: (Record<string, unknown>)[];
			exports?: (Record<string, unknown>)[];
			plugins?: (Record<string, unknown>)[];
		};
		ListGovernanceEgressRulesResponse: {
			rules: (components["schemas"]["DLPRuleStatus"])[];
			builtinProfiles?: Record<string, components["schemas"]["DLPProfile"]>;
			appliedVersion: number;
			syncState: "synced" | "pending" | "syncing" | "failed";
			syncError?: string;
		};
		GetGovernanceNotifyResponse: (components["schemas"]["GovernanceNotifyTarget"])[];
		UpdateGovernanceNotifyRequest: (components["schemas"]["GovernanceNotifyTarget"])[];
		UpdateGovernanceNotifyResponse: (components["schemas"]["GovernanceNotifyTarget"])[];
		ListRolesResponse: {
			roles: (components["schemas"]["RoleView"])[];
		};
		CreateRoleRequest: (components["schemas"]["RoleWrite"]) & (unknown);
		PreviewRoleRequest: {
			permissions?: (components["schemas"]["RolePermission"])[];
		};
		UpdateRoleRequest: (components["schemas"]["RoleWrite"]) & (unknown);
		DeleteRoleResponse409: {
			error?: string;
			message?: string;
			accounts?: (string)[];
		};
		SyncConfigurationResponse: {
			version: string;
		};
		SyncConfigurationResponse202: {
			sync: components["schemas"]["SyncStatus"];
		};
		SearchAuditResponse: {
			events: (components["schemas"]["AuditEvent"])[];
			total: number;
			limit: number;
			offset: number;
		};
		AuditSummaryBucket: {
			requests: number;
			dlpFindings: number;
			estimatedTokens: number;
			avgLatencyMs?: number | null;
		};
		AuditSummary: {
			window?: string;
			since: string;
			until: string;
			requests: number;
			dlpFindings: number;
			estimatedTokens: number;
			avgLatencyMs?: number | null;
			buckets: (components["schemas"]["AuditSummaryBucket"])[];
		};
		ListUsersResponse: {
			users: (components["schemas"]["Account"])[];
		};
		CreateUserResponse: {
			user: components["schemas"]["Account"];
			password?: string;
		};
		UserOptionsResponse: {
			roles?: (string)[];
			systemRoles?: (string)[];
			scopes?: components["schemas"]["ResourceScopes"];
			roleScopes?: components["schemas"]["ResourceScopes"];
		};
		ResetPasswordResponse: {
			password: string;
		};
		SignInMethodsResponse: {
			password: boolean;
			sso: boolean;
			setup: boolean;
		};
		MeResponse: {
			username: string;
			subject: string;
			source: string;
			method?: "password" | "sso";
			stage: "pending" | "active";
			systemRoles?: ("admin" | "approver" | "auditor" | "break-glass")[];
			roles?: (string)[];
			next?: "change_password" | "enroll_totp" | "totp";
		};
		SetupRequest: {
			token: string;
			username: string;
			password: string;
		};
		PasswordSignInRequest: {
			username: string;
			password: string;
		};
		ChangePasswordRequest: {
			current?: string;
			password: string;
		};
		EnrollTOTPResponse: {
			secret: string;
			uri: string;
			qr: string;
			account: string;
		};
		VerifyTOTPRequest: {
			code: string;
		};
		VerifyTOTPResponse: {
			username: string;
			systemRoles?: ("admin" | "approver" | "auditor" | "break-glass")[];
			roles?: (string)[];
		};
		ImportConfigBundleResponse: {
			imported: number;
			mode: string;
		};
	};
}
