# 架构与代码重构蓝图

本文档记录 `airlock` 全仓架构评估结论与分阶段重构方案。在允许破坏性变更的前提下，目标是在不削弱网关安全不变量的前提下，消除组装根膨胀、平行控制面叠加逻辑、接入层混杂、多协议治理重复及前端巨型组件等技术债，提升长期可维护性与多副本一致性。

---

## 1. 背景与代码现状基线

基于当前仓库代码统计（不含测试文件）：

- **后端 Go**：约 `56,035` 行，覆盖 `cmd/` 与 `internal/` 下 29 个包。
- **前端 TS/TSX**：约 `13,041` 行（`web/src`），基于 React 19 + TypeScript + Vite。

### 核心痛点量化

| 模块 / 文件 | 现状规模 | 主要结构性问题 |
|---|---|---|
| `internal/app` | `9,685` 行 / `31` 个文件 | 组装根严重膨胀：`Gateway` 结构体承载 `45+` 字段，因 `TestDependencyRule` 禁止其他业务包跨包依赖，大量业务编排全堆在 `app`（`governance.go` 940 行、`check.go` 838 行、`serve.go` 801 行、`gateway.go` 655 行、`runtime.go` 624 行、`upstreams.go` 606 行、`exports.go` 489 行）。 |
| `internal/ingress` | `7,958` 行 / `38` 个文件 | 职责混杂：`ingress.HTTP` 结构体包含 `40` 个字段，MCP 协议/Artifact 索引/ToolSearch（`artifact.go` 693 行）、管理面 REST API（`http_admin.go` 503 行、`http_accounts.go` 475 行、`http_governance.go` 332 行）、控制台登录与 SSO（`ui_auth.go` 393 行、`ui_sso.go` 344 行、`ui_login.go` 343 行）全在一个包内。 |
| `internal/broker` | `2,910` 行 / `24` 个文件 | 除 `plans` 与 `netguard` 外，24 个文件全平铺在根包，领域类型、端口接口、限流熔断、账户、OAuth、治理、多协议、TLS 辅助全部混居。 |
| `internal/a2a` 与 `internal/llm` | `a2a` `1,629` 行（`gateway.go` 984 行）<br>`llm` `1,557` 行（`proxy.go` 752 行） | 各自独立拼装主体校验、策略决策、凭据租约、Fail-Closed 审计、取证记录与流式脱敏，未能复用统一的请求治理骨架。 |
| `internal/runner` | `3,865` 行 / `9` 个文件 | `driver_docker.go`（925 行）、`bridge.go`（811 行）、`driver_k8s.go`（795 行）体量过大，容器生命周期、健康检查、环境变量注入与日志脱敏采集存在重复逻辑。 |
| `internal/storage/*` | `12` 个子包 | 存在重复 SQL / Revision / CAS 版本控制与落盘加密包装样板；`internal/app/stores.go` 中的 `Stores` 直接暴露多个具体 `*Store` struct 指针而非领域端口接口。 |
| `internal/connector` | `3,256` 行 / `13` 个文件 | `openapi.go`（802 行）与 `mcp.go`（583 行）单文件过长，协议适配与连接管理耦合。 |
| `web/src` | `13,041` 行 | 存在 `web/src/pages/Governance.tsx`（1,456 行，目前仅拆出 `LimitsPanel.tsx`）和 `web/src/pages/upstreams/UpstreamWizard.tsx`（1,241 行）两大巨型组件；同时存在手写 hash 路由（`web/src/lib/router.ts`）、手写 fetch/缓存（`web/src/lib/api.ts`）与手工表单校验。 |
| 文档与运行态漂移 | `docs/architecture.md` 等 | `docs/architecture.md` 第 61 行声明 `History` 已进入 Redis（`internal/storage/redisstore/history.go` 与 `Stores.History` 已实现），但第 110 行仍写“会话链路历史只保存在各副本内存中”，存在文档与运行态不一致。 |

---

## 2. 重构原则与约束边界

1. **允许破坏性变更**：本次重构明确允许调整内部架构约束（`TestDependencyRule`）、配置优先级语义、数据库 Schema、管理面 REST API 以及前端依赖栈，以换取长期清晰、低耦合的工程结构。
2. **安全不变量不可妥协**：以下安全核心设计原则在重构前后必须保持等价或更强：
   - **默认拒绝、最小权限**：未注册、未声明 `access` 或未通过策略与角色校验的能力一律不可见、不可调。
   - **凭据零透传**：下游凭据只在调用期间以租约注入，不进入 Prompt、参数、审计或结果。
   - **先规范化再决策**：命令与查询先解析为结构化事实再交由 OPA，不做原始字符串正则放行。
   - **策略单调收紧与 Fail-Closed**：下层策略和插件只能收紧，未知必填义务 Fail-Closed；审计阻断策略下写入失败即扣留结果。
3. **单一文件与包体量红线（建议目标）**：
   - Go 核心业务文件尽量控制在 `400` 行以内（单文件不超过 `500` 行）；`internal/app` 回归纯组装根，总行数压降至 `2,500` 行以内。
   - 前端页面与表单组件单文件尽量控制在 `350` 行以内，复杂向导与多 Tab 页面必须按子面板/步骤拆分。

---

## 3. 目标架构与七大重构主题

```mermaid
flowchart TB
    subgraph Ingress["接入层 (internal/ingress/*)"]
        HS["httpserver (Gin 路由 / 认证 / 限流 / OAuth)"]
        IMCP["ingress/mcp (MCP / Artifact / ToolSearch)"]
        IADM["ingress/admin (管理 API / SSE)"]
        ICON["ingress/console (UI 托管 / 登录 / SSO / TOTP)"]
        HS --> IMCP
        HS --> IADM
        HS --> ICON
    end

    subgraph Protocols["多协议与执行层"]
        GOV["共享请求治理骨架 (internal/govern)"]
        PIPE["broker.Pipeline (MCP 数据面)"]
        A2A["internal/a2a"]
        LLM["internal/llm"]
        CONN["internal/connector"]
        RUN["internal/runner"]
        IMCP --> PIPE
        A2A --> GOV
        LLM --> GOV
        PIPE --> GOV
        PIPE --> CONN
        CONN --> RUN
    end

    subgraph Services["应用服务层 (internal/service/*)"]
        SVC_CP["控制面 Overlay & Reconciler 管线"]
        SVC_OPS["upstreams / exports / governance / roles / check / accounts"]
        SVC_CP --> SVC_OPS
    end

    subgraph Domain["领域与端口层 (internal/broker/*)"]
        BRK["broker (核心模型与 Pipeline)"]
        BRK_IAM["broker/iam"]
        BRK_CP["broker/controlplane"]
        BRK_PROTO["broker/protocol"]
        BRK_PLANS["broker/plans"]
        BRK_NET["broker/netguard"]
    end

    subgraph Storage["存储适配器 (internal/storage/*)"]
        SQLDB["storage/sqldb (通用事务 / CAS / Revision / 分页)"]
        STORES["planstore / accounts / reviews / upstreams / governance / roles / auditstore / oauthstore / redisstore"]
        STORES --> SQLDB
    end

    APP["组装根 (internal/app)"]
    APP -.->|"装配与注入"| Ingress
    APP -.->|"装配与注入"| Protocols
    APP -.->|"装配与注入"| Services
    APP -.->|"装配与注入"| Storage

    Ingress --> Services
    Ingress --> Domain
    Services --> Domain
    Protocols --> Domain
    Storage --> Domain
```

### 主题 1：拆分 `internal/broker` 子域端口

将当前 `internal/broker` 根目录下 24 个平铺文件按领域边界拆分为职责清晰的子包，保持“零外部依赖（仅依赖标准库与 `internal/broker`）”的纯洁性：

| 目标包 | 承载职责 | 迁移来源（示例） |
|---|---|---|
| `internal/broker` | 核心调用模型（`Call`/`Decision`/`Result`/`Principal`）、洋葱 `Pipeline`、基础端口（`AuthN`/`PolicyEngine`/`AuditSink`/`CapabilityStore`）、`breaker`、`errors` | `broker.go`、`ports.go`、`breaker.go`、`errors.go`、`explain.go`、`state.go`、`views.go` |
| `internal/broker/plans` | 已有：计划与 JIT 窗口领域模型与状态机端口 | 保持并微调与公共错误/视图的引用 |
| `internal/broker/netguard` | 已有：SSRF 防护与重定向拦截传输层 | 保持 |
| `internal/broker/iam` | 账号目录、API Token、TOTP、业务角色权限模型与 OAuth 2.1 授权服务器端口 | `accounts.go`、`roles.go`、`oauth.go` |
| `internal/broker/controlplane` | 动态上游、治理设置、工具审核（`ToolReview`）、配置修订向量（`RevisionVector`）、多副本同步状态（`ReplicaSyncStatus`）与 `PendingHub` | `upstreams.go`、`governance.go`、`review.go`、`sync.go`、`pending.go`、`runner.go` |
| `internal/broker/protocol` | A2A / LLM / Composite 工具编排 / Progress 转发 / 通用治理端口 | `composite.go`、`multiprotocol.go`、`progress.go`、`govern.go` |

---

### 主题 2：引入应用服务层 & 瘦身 `internal/app`

目前 `internal/app` 之所以臃肿，核心原因是 `TestDependencyRule` 不允许业务包跨包调用，导致所有横跨存储、控制面、审核、连接器与通知的用例编排全部落入 `internal/app`。

1. **新增 `internal/service/*` 应用服务层**：
   - `internal/service/controlplane`：统一的配置叠加（Overlay）、快照构建触发与多副本协调器（迁出 `reconciler.go`、`snapshot.go`）。
   - `internal/service/upstreams`：动态上游 CRUD、OpenAPI 规范校验、私有网络限制与重载触发（迁出 `app/upstreams.go`）。
   - `internal/service/exports`：工具发现、指纹审核（`ToolReviews`）与规则展开编排（迁出 `app/exports.go`、`app/registry.go`）。
   - `internal/service/governance`：Egress / Limits / Notify / Custom Policy / LLM & A2A 扩展配置管理与合规校验（迁出 `app/governance.go`）。
   - `internal/service/roles`：动态角色管理与能力权限匹配计算（迁出 `app/roles.go`）。
   - `internal/service/accounts`：用户初始化、账号与 Token 管理、TOTP 校验编排（迁出 `app/accounts_cli.go`、`app/initwizard.go`）。
   - `internal/service/doctor`：上线前自检 `airlock check`（迁出 `app/check.go`）。
2. **更新 `internal/broker/architecture_test.go`**：
   - 在 `TestDependencyRule` 中新增 `internal/service/...` 规则：允许依赖 `internal/broker/...` 与 `internal/controlplane`（配置模型）以及 `internal/audit` / `internal/policy` / `internal/exports` 等纯能力端口，**严禁**直接导入 `internal/storage/...` 具体实现或 `internal/ingress/...`。
3. **`internal/app` 回归纯组装根**：
   - `Gateway` 结构体从 `45+` 字段收敛为仅持有生命周期管理（`ctx/cancel/wg`）、配置加载器、打开的端口集合与组装好的服务/协议处理器，删除 `app` 中直接操作 SQL/Store 细节的业务方法。

---

### 主题 3：统一「静态配置 + 动态控制面叠加」模型

目前 `upstreams`、`exports`、`governance`、`roles` 存在 4 套各自独立的叠加函数（`applyUpstreamOverlay`、`applyGovernanceOverlay`、`applyRoleOverlay` 等）与不一致的冲突优先级（例如 `roles.go` 中静态配置覆盖 DB 并打印 Warn，而 `governance.go` 中 DB 覆盖静态配置）。

1. **抽象统一的 `OverlayProvider` 与管线**：
   - 定义泛型或接口化的叠加单元：`Name() string`、`Revision(ctx) (string, error)`、`Apply(ctx, cfg) (cfg, rev, err)`。
   - 收口为统一的 `OverlayPipeline`，按确定顺序执行叠加、生成统一的 `RevisionVector` 并驱动 `Reconciler` 防抖同步。
2. **统一冲突优先级语义（破坏性变更）**：
   - 明确约定：**静态 YAML 为不可变基础设施基线，动态控制面（DB）不得静默覆盖静态同名资源；或统一为「显式 `source: static | dynamic` 命名空间隔离，同名冲突在写入管理 API 时即返回 `409 Conflict`」**（推荐在管理 API 写入时即拒绝与静态基线同名的资源，彻底消除运行时静默覆盖与告警漂移）。
3. **保留分表与类型安全**：
   - 不强行合并为单表无类型 JSON，保留各领域表的独立索引与强类型约束，仅统一叠加编排协议与审计/广播样板。

---

### 主题 4：按职责拆分 `internal/ingress`

将 `internal/ingress`（7,958 行 / 38 文件）拆分为 4 个高内聚子包，并将 `ingress.HTTP`（40 字段）重构为分层配置结构体：

- `internal/ingress/httpserver`：
  - 负责 Gin 引擎初始化、健康检查（`/healthz`、`/readyz`）、主体认证中间件、按主体/IP 限流、`CrossOriginProtection`、OAuth 2.1 公开端点挂载与错误响应编码（`Problem`）。
  - 用组合式配置替代 40 字段扁平结构体：
    - `DataPlaneConfig`（MCP、A2A、LLM、OAuth Resource）
    - `AdminPlaneConfig`（独立 `AdminListen`、审批/JIT/Exports/Registry/Audit/Admin 服务接口）
    - `ConsoleConfig`（UI 开关、`UIAuth`、OAuth Consent）
    - `SharedInfraConfig`（Audit、Logger、RateLimits、TrustedProxies）
- `internal/ingress/mcp`：
  - 承载 MCP Streamable HTTP 接入、Composite 工具编排（`composite.go`）、Artifact 存储与结构索引（`artifact.go`、`artifact_index.go`）及 `ToolSearch`（`toolsearch.go`、`search_index.go`）。
- `internal/ingress/admin`：
  - 承载管理面与审批面 REST 路由（`/approvals`、`/grants`、`/exports`、`/access`、`/registry`、`/admin/*`）以及实时推送 `/events` SSE（`events.go`）。
- `internal/ingress/console`：
  - 承载 `go:embed` 静态前端托管、控制台本地登录/密码/TOTP 会话签发（`ui_auth.go`、`ui_login.go`）与 OIDC SSO 流程（`ui_sso.go`）。

---

### 主题 5：多协议（MCP / A2A / LLM）共享请求治理骨架

1. **抽离共享请求治理骨架（`internal/govern` 或扩展 `internal/broker/protocol` + `internal/govern`）**：
   - 将当前散落在 `pipeline`、`a2a/gateway.go` 和 `llm/proxy.go` 中的共性治理动作抽象为可组合的阶段辅助：
     - **主体与会话上下文校验**（Principal / ClientIP / TraceID 提取）
     - **策略前置评估与义务解析**（`PolicyEngine.Evaluate` + `Obligation` 合并）
     - **凭据租约生命周期包装**（Acquire -> Invoke -> Revoke/Zeroize）
     - **Fail-Closed 审计与 HPKE 取证**（`AuditSink.Write` + `ForensicsRecorder`）
     - **流式/非流式出口脱敏封装**（`ContentScrubber` / `StreamScrubber`）
2. **拆分 `a2a` 与 `llm` 大文件**：
   - `internal/a2a/gateway.go`（984 行）拆分为 `gateway.go`（路由与装配）、`card.go`（Agent Card 发现与漂移检测）、`forward.go`（HTTP/SSE 转发与委托链 hop 控制）、`govern.go`（接入共享治理骨架）。
   - `internal/llm/proxy.go`（752 行）拆分为 `proxy.go`（路由与装配）、`completion.go`（非流式/SSE 流式转发与故障转移）、`tokens.go`（Token 计数与 RPM/TPM 配额）、`govern.go`（接入共享治理骨架）。

---

### 主题 6：`internal/runner`、`internal/storage` 与 `internal/connector` 收敛

1. **`internal/runner` 重构**：
   - 从 `driver_docker.go`（925 行）与 `driver_k8s.go`（795 行）中抽离统一的 `WorkloadSpec`、`HealthProbe`、环境变量/凭据安全注入与日志脱敏采集器（`LogCollector`），驱动层只保留 Docker API 与 K8s Client-go 的平台差异适配。
   - 将 `bridge.go`（811 行）拆分为进程生命周期管理、stdio-to-HTTP 会话桥接与信号/超时回收。
2. **`internal/storage` 收敛**：
   - 在 `internal/storage/sqldb` 之上抽离通用 SQL 辅助（如 `WithTx`、`UpdateCAS`、`BumpRevision`、通用游标/偏移分页及 `seal.Sealer` 加密字段读写包装），消除 `planstore`、`reviews`、`roles`、`upstreams`、`governance` 中的重复样板代码。
   - 将 `app.Stores` 中暴露的具体 `*Store` struct 指针（如 `*accounts.Store`、`*upstreams.Store`、`*governance.Store`、`*roles.Store`、`*reviews.Store`）全部替换为 `internal/broker/*` 中定义的端口接口，彻底解耦存储实现与上层服务。
3. **`internal/connector` 与多副本边界对齐**：
   - 拆分 `connector/openapi.go`（802 行，拆为 spec 解析、参数映射、HTTP 执行）与 `connector/mcp.go`（583 行，拆为会话管理、指纹校验/singleflight、进度转发）。
   - 核对并统一 `input.facts.history` 多副本共享行为（确保所有需要会话历史的路径统一使用 `broker.HistoryStore` / `redisstore/history.go`），并同步更新 `docs/architecture.md` 消除描述矛盾。

---

### 主题 7：前端控制台（`web/src`）组件拆分与技术栈升级

1. **巨型组件拆分**：
   - `web/src/pages/Governance.tsx`（1,456 行）：延续已有的 `web/src/pages/governance/LimitsPanel.tsx` 模式，将剩余 4 个区块拆分为独立组件：
     - `EgressPanel.tsx`（出站脱敏规则与预览测试）
     - `NotifyPanel.tsx`（多渠道通知配置与测试）
     - `PoliciesPanel.tsx`（自定义 OPA Rego 管理）
     - `ExtensionsPanel.tsx`（LLM Routes / A2A Agents / Composites 管理）
   - `web/src/pages/upstreams/UpstreamWizard.tsx`（1,241 行）：按向导步骤与传输类型拆分为 `StepBasic.tsx`、`StepTransportHTTP.tsx`、`StepTransportStdio.tsx`、`StepTransportOpenAPI.tsx`、`StepRunner.tsx`、`StepReview.tsx` 及独立的状态管理 Hook。
2. **引入成熟轻量前端基础设施**：
   - **数据请求与缓存**：引入 `@tanstack/react-query`，替代 `web/src/lib/api.ts` 与各页面中重复的 `useEffect` + `useBusy` + 手工缓存失效逻辑，并与 `/events` SSE 推送联动触发 `queryClient.invalidateQueries`。
   - **路由管理**：引入 `react-router`（使用 `createHashRouter` / `HashRouter`），替代手写 `web/src/lib/router.ts`，支持嵌套路由、路由级懒加载与类型安全参数。
   - **表单状态与校验**：引入 `react-hook-form` + `zod`（轻量无运行时膨胀），替代手工受控表单与分散的提交前校验逻辑。
3. **安全与构建约束**：
   - 保持 Vite 零内联脚本/样式输出，确保严格 CSP 策略与 `internal/ingress/ui/dist` 嵌入体积可控，`make ui-check`（`tsc` + `biome` + `vitest`）全量通过。

---

## 4. 分阶段实施路线图（P0 → P3）

每个阶段均要求独立可编译、可测试并通过全套门禁，避免长期大分支积压冲突：

| 阶段 | 核心目标 | 主要交付物 | 前置依赖 |
|---|---|---|---|
| **P0：地基与边界** | 确立新包边界与存储抽象 | 1. 拆分 `internal/broker/{iam,controlplane,protocol}`<br>2. 更新 `internal/broker/architecture_test.go` 规则（预留 `internal/service/*` 与 `internal/govern`）<br>3. `storage/sqldb` 抽离 CAS/Revision/Tx 公共辅助，收口 `app.Stores` 为端口接口 | 无 |
| **P1：控制面与组装根解耦** | 瘦身 `internal/app`，统一叠加模型 | 1. 新建 `internal/service/*` 迁出 `governance`、`upstreams`、`exports`、`roles`、`reconciler`、`check`、`accounts`<br>2. 落地统一 `OverlayPipeline` 与冲突校验语义<br>3. `internal/app` 回归纯组装根 | P0 |
| **P2：接入层与执行面重构** | 拆分 `ingress`，复用多协议治理骨架 | 1. 拆分 `internal/ingress/{httpserver,mcp,admin,console}` 并重组配置 struct<br>2. 抽离 `internal/govern` 并拆分 `a2a/gateway.go` 与 `llm/proxy.go`<br>3. 抽离 `internal/runner` 公共生命周期与日志逻辑，拆分 `connector/openapi.go` 与 `mcp.go` | P0, P1 |
| **P3：前端升级与文档对齐** | 前端现代化拆分与文档同步 | 1. 接入 TanStack Query + React Router + React Hook Form/Zod<br>2. 拆分 `Governance.tsx` 与 `UpstreamWizard.tsx`<br>3. 全量同步 `docs/architecture.md`、`docs/configuration.md` 与 `api/openapi.yaml` | P2（管理 API 稳定后） |

---

## 5. 破坏性变更清单与迁移检查模板

由于本次重构允许破坏性变更，落地各阶段时需在变更说明中明确记录并校验以下事项：

- **控制面配置优先级变更（P1）**：静态 YAML 与动态 DB 资源同名时的处理从“静默覆盖/部分告警”统一为“显式拒绝同名冲突（`409 Conflict`）或统一基线覆盖策略”。升级前需检查现有数据库中是否存在与静态 `airlock.yaml` / `roles` 同名的动态记录。
- **管理面 REST API 与字段调整（P2）**：若随 `ingress/admin` 与 `OverlayPipeline` 调整了错误码（`Problem`）或 DTO 结构，必须同步更新 `api/openapi.yaml` 及前端 `web/src/lib/api.ts` 错误映射。
- **DB Schema 演进（P0/P1）**：若统一 Revision 或调整索引/约束，必须在 `internal/storage/schema/schema.go` 中追加递增的 `sqldb.Migration` 版本，同时验证 SQLite 与 PostgreSQL（`make test-pg`）双后端迁移幂等性。
- **内部包导入路径变更（P0-P2）**：`internal/broker/*`、`internal/service/*` 与 `internal/ingress/*` 拆分后，需同步更新 `cmd/`、测试文件及 `TestDependencyRuleCases` 用例。

---

## 6. 每阶段验收门禁

每个阶段（P0 / P1 / P2 / P3）合入前，必须全量通过以下检查：

```sh
make fix-check   # go fix -diff ./... 无差异
make ui-check    # tsc --noEmit、biome lint 与控制台 vitest 单元测试
make build       # 编译控制台，再 CGO_ENABLED=0 全量编译
make vet
make lint        # golangci-lint（.golangci.yml）零告警
make test        # 编译控制台后 go test -race ./...（含 TestDependencyRule、TestOpenAPICoversRoutes、Chart 渲染）
make policy-test # 内置和自定义 Rego 测试
helm lint charts # ha 与 standalone 两档
```

### 重构专项补充门禁

- **依赖架构测试**：`go test ./internal/broker -run TestDependencyRule` 必须 100% 通过，验证无循环依赖或跨层违规导入。
- **OpenAPI 路由与错误码契约**：`TestOpenAPICoversRoutes` 与 `TestOpenAPIProblemCodes` 通过，确保 `api/openapi.yaml` 与新 `ingress/*` 路由完全一致。
- **双存储后端验证**：涉及 `internal/storage/*` 或 `schema.go` 变更时，需额外通过 `make test-pg`（PostgreSQL 并发 CAS 与迁移验证）。
- **前端 CSP 与产物体积**：验证 `web/` 构建产物无任何内联 `<script>`/`<style>`，且核心首屏 chunk 体积在可接受预算内。
