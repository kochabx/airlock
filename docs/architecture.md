# 网关架构

airlock 是通用的 MCP 安全网关。它位于 AI Agent 与各类下游工具服务（业务 API、SaaS 服务、数据库、云平台、基础设施等各自的 MCP Server 或 OpenAPI 服务）之间，自身不内置任何原生驱动。每个请求都经过同一条洋葱管道（`broker.Pipeline`），能力目录、策略和凭据由控制面管理。配置与接口行为见 [configuration.md](configuration.md)。

## 设计原则

1. **默认拒绝、最小权限**：未注册、未声明 `access`、标记 `access: deny`、缺少匹配的业务角色或未通过策略的能力一律不可见、不可调。网关从凭据解析主体和角色，从资产库读取资产等级与标签。
2. **凭据零透传**：下游凭据只在调用期间以租约注入，不进入 Prompt、参数、审计或结果。
3. **先规范化再决策**：命令和查询先解析成结构化事实，再交给 OPA，不对原始字符串做正则放行。
4. **策略单调收紧**：下层策略和插件只能收紧；未知的必填义务 Fail-Closed。
5. **控制面与数据面解耦**：单二进制（SQLite + 本地 YAML；内存仅开发）与多副本集群（Postgres + Redis + 签名 Bundle + Vault）共用同一套领域接口。
6. **MCP-First**：上游接任意标准 MCP 客户端，下游只接 MCP Server；新增一类外部能力就是接入一个新的 MCP Server，网关代码不改。
7. **声明式配置与运行治理**：静态配置通过 Git 审核与热加载更新。动态上游和治理配置通过管理 API 写入数据库并叠加到运行态。写操作要求管理员权限，按服务器配置校验 TOTP，并在变更前写审计。

## 数据面管道

| 顺序 | 中间件 | 包 | 职责 |
|---|---|---|---|
| 1 | 观测 | audit | Span、指标；审计 `trace_id` 与 OTel trace 关联；可选 FlightRecorder |
| 2 | Fail-Closed 审计 | audit | 每个调用一条事件；`audit.failure: block` 时写入失败即扣留结果 |
| 3 | 粗粒度配额 | connector | 全局、租户、主体三个维度，在任何解析、策略和数据库操作之前拒绝超额请求 |
| 4 | 计划装载 | approval | 把 `gateway.execute_plan` 还原为计划中的工具调用 |
| 5 | 能力解析 | exports | 按调用者的角色视图解析工具、资源、提示词；按 `paramLocks` 校验并补齐锁定参数（不匹配即拒绝）后校验参数 Schema |
| 6 | 工具配额 | connector | 按工具限流（需要先解析出绑定） |
| 7 | 规范化 | canonicalizer | Shell、MySQL、K8s Manifest/Patch、PromQL/LogQL、Redis 命令和 K8s GVR 转为结构化事实；从资产库补全等级与标签 |
| 8 | 策略决策 | policy | 先附上本会话近期调用摘要（`facts.history`，不含参数值），再做四层 OPA 单调合并；执行 Obligations（强制参数；与静态 `paramLocks` 冲突或未知必填义务均 Fail-Closed） |
| 9 | 取证 | audit | 策略要求时，先把原始参数用 HPKE 封装写入取证库 |
| 10 | 风险闸门 | approval | 写操作生成带 `plan_hash` 的计划（可附 Dry Run 差异）；执行时校验哈希、会签、写意图审计、CAS 领取 |
| 11 | 出口治理 | egress | 结构化脱敏（含多文档 YAML）、DLP、会话假名化、控制符清洗、提示词注入检测（打标或按义务扣留）与信封、首尾预算截断，以及 `post_call` Hook；进度消息经同一套脱敏后才转发 |
| 12 | 读调用合并 | connector | 相同主体、凭据、参数的只读调用共享一次下游请求；`cacheSeconds` 内复用结果 |
| 13 | 执行控制 | connector | 超时、读重试、并发 |
| 终端 | 连接器 | connector | 按调用即时申请凭据租约，调用下游，结束后释放；HTTP MCP 后端把租约凭据放进当次请求头 |

## 包与依赖

`internal/` 的包：

| 包 | 职责 |
|---|---|
| app | 唯一组装根：按配置的存储块打开存储（`internal/app/stores.go`）、装配网关与运行时快照（`internal/app/runtime.go`）、挂载服务与协议处理器 |
| broker | 领域模型、Ports 接口（含 `CapabilityCatalog`、`PlanDesk`、共享状态端口 `Limiter`/`Counter`/`DriftStore`/`ReplayGuard`/`LoopTraces`/`SessionStore`/`SaltStore`/`HistoryStore`）、Pipeline、描述指纹；只依赖标准库 |
| broker/iam | 账号、角色与 OAuth 领域模型及存储端口（`AccountStore`、`RoleStore`、`AccountDirectory`、`TokenManager`、`OAuthServer`） |
| broker/controlplane | 控制面端口与模型：动态上游、治理配置、工具审核（`UpstreamStore`、`GovernanceStore`、`ReviewStore`）、多副本同步与通知中心 |
| broker/plans | 计划与 JIT 窗口领域模型：状态机规则（审批、驳回、破窗、领取、对账）与 `Store`/`GrantStore` 端口 |
| broker/protocol | 多协议辅助端口与共享请求治理骨架：组合工具（`Composite`）、多协议主上下文、进度转发（`ProgressFrom`）、策略评估、凭据租约与审计脱敏辅助 |
| controlplane/manage | 动态控制面编排：统一 `OverlayPipeline` 静态基线叠加、`Reconciler` 多副本防抖同步，以及上游/治理/角色/工具审核用例编排 |
| exports | 工具、资源、提示词目录；角色视图；参数锁与 Schema 校验 |
| ingress/httpserver | Gin 引擎、分层平面配置（`DataPlaneConfig`/`AdminPlaneConfig`/`ConsoleConfig`/`SharedInfraConfig`）、探针、主体认证、限流与 OAuth 2.1 公开端点 |
| ingress/mcp | stdio / Streamable HTTP MCP 接入、按主体过滤列表、Composite 编排、Artifact 存储与 `ToolSearch` |
| ingress/admin | 管理面与审批面 REST 路由（`/approvals`、`/grants`、`/exports`、`/access`、`/registry`、`/admin/*`、`/account`）及 `/events` SSE |
| ingress/console | 控制台静态资源托管（`ingress/ui`）、本地密码 / TOTP 登录与 OIDC SSO 会话签发 |
| canonicalizer | `mvdan.cc/sh` Shell 语法树、TiDB parser（MySQL 8.0）、K8s Manifest/Patch 逃逸信号、Prometheus PromQL 解析与 LogQL 选择器、Redis 命令分类、YAML 资产库 |
| policy | 平台红线、资产策略、租户 RBAC、自定义与插件四层；签名 Bundle 缓存、快照内策略编译、Shadow 对比、Rego 测试 |
| approval | 审批工作流：Gate、会签、审批角色、紧急破窗（`Desk`）、JIT（`GrantDesk`）、TOTP；通知；Reconciler 对账 |
| dlp | 独立的出站内容检测、策略决策、变换与流式引擎。无网关依赖 |
| egress | 将 DLP 接入网关输出与进度，处理会话盐、注入检测与预算 |
| connector | MCP Streamable HTTP（含资源、提示词与进度转发）；OpenAPI；指纹漂移；超时、重试、并发和四维配额 |
| runner | 独立容器执行面，通过 Docker 或 Kubernetes 协调上游工作负载，并将 stdio MCP 桥接为 Streamable HTTP |
| secrets | 即时凭据：环境变量、凭据助手（KMS / STS / TokenRequest）、Vault KV 与动态租约 |
| audit | Fail-Closed 审计、Hash 链、加密取证库、ClickHouse、Syslog（SIEM）、OTel 追踪与指标 |
| plugin | 插件发现与授权、签名验签（Ed25519 / ML-DSA-65）、Pack 约束、插件 Rego、进程外 gRPC Hook |
| controlplane | 配置加载与校验、字段登记与差异检查、版本化原子快照、重载审计钩子 |
| storage/sqldb | 持久库连接：SQLite 文件或 PostgreSQL，统一 `$n` 占位符（`Rebind`）；绝对叶子包 |
| storage/planstore | 计划与 JIT 窗口的 SQL（SQLite / PostgreSQL）与内存实现 |
| storage/seal | 落盘文档加密（HKDF + AES-256-GCM，绑定记录 ID） |
| storage/accounts | 账号库：用户、bcrypt 密码、TOTP 密钥（落盘加密）、API Token（只存 SHA-256）、首次初始化 |
| storage/reviews | 工具审核记录与发现快照 |
| storage/auditstore | 数据库审计表（控制台跨副本检索） |
| storage/redisstore | Redis 共享状态：限流、计数、漂移广播、TOTP 防重放、循环检测、会话盐、会话污染历史（History）与待处理事件通知（Pending）；所有键带 `airlock:` 前缀 |
| storage/session | 会话激活与查询产物（内存或 Redis） |
| storage/oauthstore | OAuth 2.1 客户端、单次授权码与可吊销 Refresh Token 族持久化 |
| oauth | 内置轻量 MCP OAuth 2.1 授权服务器（RFC 8414 / PKCE S256 / RFC 8707 / DCR / CIMD） |
| a2a | 可选模块化 A2A 协议安全网关（`/.well-known/agent-card.json`、`/a2a`、委托链防放大、Card 指纹漂移与审批/脱敏） |
| llm | 可选模块化多 Provider LLM 路由与流式 SSE 脱敏代理（`/v1/*`、熔断故障转移、RPM/TPM 配额与密级路由） |

`internal/app` 是唯一组装根：把 `controlplane` 的配置翻译成各适配器自己的设置类型，打开存储（sqlite 为 SQLite 文件 + 进程内存，postgres 为 PostgreSQL + Redis，memory 仅用于开发），启动下游与插件，构建管道和控制面；其余代码只拿到 `broker` 中的端口接口。`cmd` 包只保留 Cobra 子命令、参数绑定和退出处理，仓库根目录的 `main.go` 调用 `cmd.NewRoot`，`go build .` 即可构建。

依赖方向（`internal/broker/architecture_test.go` 递归校验 `internal/**` 与 `cmd/`，测试文件除外）：`broker` 只依赖标准库，`broker/*` 只依赖标准库与 `broker`；`storage/sqldb` 不导入任何内部包，其余 `storage/*` 只依赖 `broker`、`broker/*` 与其他 `storage` 包；`controlplane/manage` 只依赖 `broker`、`broker/*` 与纯能力端口（严禁导入 `storage/*`、`ingress/*`、`app`、`cmd`）；`ingress/*` 只依赖 `broker`、`broker/*` 与 `ingress/*`；`app` 可以导入任何包，但没有包导入 `app`；`cmd` 只能经 `app` 使用存储；且只有 `storage` 可以导入 go-redis。跨包协作都通过 `broker` 中的接口，由组装根注入实现。下游一律是 MCP server，新增一类外部能力就是接入一个新的 MCP Server，网关代码不需要改。

## 静态配置与动态控制面叠加

静态 YAML 为不可变基础设施基线，`internal/controlplane/manage` 通过统一的 `OverlayProvider` 与 `OverlayPipeline` 按确定顺序叠加动态配置（`roles`、`upstreams`、`governance`），通过字段登记表验证 overlay 来源，并生成统一 `RevisionVector`。文件、SIGHUP、数据库、管理 API 和已验签 Bundle 更新由 `Reconciler` 去抖与重试。发布结果写入审计链和指标，失败保留旧快照。写入动态角色、动态上游或扩展配置（`llm/routes`、`a2a/agents`、`composites`）时若与静态基线同名，管理 API 直接返回 `409 Conflict` 拒绝静默覆盖。

## 能力暴露：工具目录与审核

控制面持久化业务配置（可通过 `seed.yaml` 首次导入，并在控制台「工具目录」批量或单条审核暴露，或由 `rules` 按后端用通配符批量暴露下游工具），工具说明和 Schema 来自审批人批准过的下游描述。`storage.ReviewStore`（审批库中的 `airlock_tool_reviews` 表）记录每个描述及其 SHA-256 和审核状态（待审核、已批准、已拒绝、已被替代）；网关在运行配置发布、会话重连和收到工具列表变更通知时发现下游工具，空闲时不扫描。多副本在读取前领取序号，完整快照按已提交序号更新；批准时核对当前指纹。上游静默变更会等到下一次发现事件，新的或变化的描述进入待审核，从不自动批准（`memory` 开发模式除外）。`controlplane.Load` 不展开规则；网关在构建运行时前从已批准集合组装 `controlplane.ReviewedSet`（重新计算指纹，手改的记录被拒绝），再由 `controlplane.ExpandRules` 展开为普通工具，展开结果带固定指纹，并改为拒绝 Schema 之外的参数。没有批准记录的 upstream 不暴露任何工具。暴露配置（工具/规则）是策略，审核记录是下游契约的信任状态（存审批库，可用快照在网关实例间迁移），两者独立变更、同时满足才暴露。合并顺序：显式 `tools:` 优先，其次按规则先后，`access: deny` 表示永不暴露，未命中任何规则或未显式暴露的工具一律隐藏。连接器在启动时和每次调用前比对下游实际描述与固定指纹，不一致时暂停该 server（启动时也一样：网关照常启动，便于在控制台审核新版本），批准新版本并重载后恢复。审核结果变化时通过 Redis 通知各副本后台同步，15 秒的数据库修订号检查用于补足遗漏的通知。

## 命名约定

YAML 配置、返回给 Agent 的结果信封、OPA `input`（含全部 `facts`）、策略义务和策略数据使用小驼峰；审计日志、Prometheus 指标和 Webhook 通知使用 snake_case，便于 SIEM、ClickHouse 和告警系统直接消费。拒因码是稳定取值，不随字段命名变化。

## 策略分层

1. **平台红线**（`internal/policy/guardrails.rego`）：破坏性命令、管道送入解释器、无 WHERE 的 UPDATE / DELETE、DDL、只读工具里的写 SQL、读取 K8s Secret。
2. **资产与写入策略**（`assets.rego`，数据来自 `data.settings.assets`）：封网窗口、夜间禁写、P0 资产会签。
3. **租户 RBAC**（`tenant.rego`）：默认拒绝的工具白名单及作用域隔离（`allowedScopes`）。
4. **自定义与插件**：`package airlock.custom.<name>` 模块，以及插件 Rego。自定义策略可用模板授权 Shell 命令：按角色、资产通配符、程序、子命令、参数模式和允许的 flag 匹配；只接受单条简单命令（不允许链式、管道、重定向、子 Shell、通配符或环境变量覆盖）。

合并规则：取最严格的决策；输出上限取最小，会签人数取最大，策略层对脱敏 Profile 必须一致，指定不同 Profile 时拒绝请求，冲突的强制参数直接拒绝；未知的 Obligation 字段视为策略错误并拒绝。策略可来自目录或签名 Bundle（必须验签），失败时保留旧策略。Shadow 策略只记录差异，不影响结果。可切换的护栏和写审批默认开启，网关配置经保留的 `data.airlock` 文档注入并计入策略版本。

## 两阶段审批

状态：`planned → approved / rejected / expired → executing → succeeded / failed / unknown`。`plan_hash` 绑定工具、规范化参数、目标指纹和策略版本，任一变化即作废。请求人不能审批自己的计划；会签需要不同审批人，并可要求审批角色。紧急破窗需要 `break-glass` 角色和理由，会通知所有渠道。`unknown` 不会自动重试，由 Reconciler 通过 MCP 工具声明的 `statusTool` 或人工 `resolve` 收敛（`GET /approvals?state=unknown` 或 `airlock approval list --state unknown` 查看积压）。MCP 写工具可以声明 `dryRunTool` 或 `dryRunArgs`，策略要求 `dryRunFirst` 时据此生成预览；未声明则拒绝创建计划。SQL 存储以版本号做 CAS，多副本并发领取同一计划只有一个成功。

## 信任边界

- 身份来自凭据（API Token、OIDC），每个 HTTP 请求单独解析；stdio 使用配置的固定身份。
- 下游凭据只在调用期间以租约形式存在，不进入参数、审计或结果。Vault 动态租约在调用结束时撤销。
- 下游返回内容一律视为不可信数据：经过脱敏/注入检测后的载荷直接内联返回，或超阈值时返回 `{artifact_id, structure, next_step}` 句柄；`kind`（`untrusted_tool_output`）、`tool`、`traceId`、`delivery` 及 `redactionsApplied`、`truncated`、`injectionSuspected` 等网关元数据随 MCP `_meta.airlock` 传递。
- 容器型 MCP 由独立 Runner 管理，容器运行环境和资源约束由 Docker 或 Kubernetes 驱动应用。
- 热加载可以更新工具、资源、提示词、资产、策略、批准的指纹和后端。新批准的指纹会先和下游实际描述比对，不一致则拒绝重载。新增或修改的后端在切换前建好连接；被替换的旧连接留出宽限期（至少 30 秒），让在途请求完成后再关闭。只有插件变更仍需重启，因为 Hook 是独立进程。
- 运行时快照（`internal/app/runtime.go`）一起持有目录、连接器、执行控制、提示词、主策略与 Shadow 策略，随 `atomic.Pointer` 整体切换。请求固定一代运行时，Rego 和 Go Veto 从同一编译策略读取开关。内置发布端签名并发布 Bundle 后通过管理员同步接口通知网关。协调构建按配置地址拉取 Bundle，验签后编译并随新一代快照生效。热路径只读 map，取执行控制时没有内存分配。

## 已知边界

- PostgreSQL 存储使用与 SQLite 相同的 SQL 和 CAS 逻辑。`make test-pg` 在 Docker 中起一个临时 PostgreSQL，对审批、JIT 和加密存储跑同一套用例（含双连接并发领取）；默认的 `make test` 不依赖它，只跑 SQLite。
- 不转发下游的 elicitation（向用户追问）。`/mcp` 是无状态 Streamable HTTP，无法向 Agent 发起请求；网关与下游之间是共享会话，SDK 收到的追问无法对应到具体调用，转发可能把一个主体的追问交给另一个主体。网关不声明 elicitation 能力，下游会收到不支持的答复，应改用工具参数传入所需信息。
- Vault、OIDC、ClickHouse 和飞书等外部系统用协议级的假服务测试，没有连接真实服务。
- KMS / STS 通过凭据助手命令（`secrets.exec`）或标准 OAuth Token Exchange（`secrets.oauth`）接入，没有内置云厂商 SDK。
- 会话链路历史（`input.facts.history`）：在 `postgres` + Redis 高可用模式下通过 `broker.HistoryStore`（`internal/storage/redisstore/history.go`）跨副本共享；在 `sqlite` / `memory` 模式下保存在进程内存中。
- 流式重叠窗口用于网关内的文本分块处理，并已通过 `StreamScrubber` 接入 LLM（`/v1/*`）与 A2A（`/a2a`）的 SSE 流式透传脱敏；管理控制台通过 `/events` SSE 接收审批/工具审核队列的实时变更通知。

## HTTP 接入层

HTTP 层使用 Gin（`gin.New`，Release 模式；不用 `gin.Default`，它的日志会写到 stdout）。中间件包括 panic 恢复和基于 `slog` 的访问日志（只记录路由模板、状态码和耗时）。路由分组：

- `/healthz`、`/readyz`：探针。
- `/mcp`：Agent 认证，1 MB 请求体上限，剥离原始 `Authorization` 头，再交给 SDK 的 Streamable HTTP 处理器。
- `/.well-known/oauth-authorization-server`、`/oauth/register|authorize|token|revoke`（配置 `authorizationServer` 时）：内置 OAuth 2.1 授权服务器的公开端点，与 `/mcp` 同在数据面，注册和换发按地址限流，错误按 RFC 6749 返回。逻辑在 `internal/oauth`（只依赖 `broker` 端口），记录由 `internal/storage/oauthstore` 保存；`/oauth/consent` 与 `/account/oauth` 在管理面，只接受控制台会话。
- `/approvals`、`/grants`、`/exports`、`/access`、`/registry`、`/account`、`/admin`：独立认证，`http.NewCrossOriginProtection` 跨站防护，按主体分别限流，`Cache-Control: no-store`。
- `/ui`（`serve --ui`）：`/ui/auth/*` 是控制台登录接口，其余路径提供 `go:embed` 嵌入的 React 编译产物（`web/` → `internal/ingress/ui/dist`）。

所有对外路由都写在 [api/openapi.yaml](../api/openapi.yaml) 里。`TestOpenAPICoversRoutes` 会挂载全部可选平面，把 Gin 实际注册的路由（加上 `/ui/auth/*` 的分派表）和文档逐条比对，多一条或少一条都会失败。`TestOpenAPIProblemCodes` 检查 `Problem` 枚举和处理器实际返回的错误码是否一致。

参数统一用 `ShouldBindUri` / `ShouldBindWith` / `ShouldBindQuery` 校验。JSON 绑定器基于 `encoding/json/v2` 并拒绝未知字段，校验失败返回脱敏的 `{"error","message"}`。

无状态 HTTP 模式下，客户端可通过 `X-Airlock-Session` 头（8 到 128 位，字符限 `[A-Za-z0-9._-]`）在多次请求间保持同一个假名会话。会话按调用主体隔离；不带这个头时，每个请求使用一次性会话，假名不会跨请求关联。

## MCP 连接器

- **指纹校验缓存**：一次校验在 `schemaCheckSeconds`（默认 30 秒）内有效，并发调用通过 `singleflight` 共用同一次 `tools/list`。收到下游的 `tools/list_changed` 通知时立即重新校验；后台也会低频巡检。设为 `-1` 则每次调用都校验。
- **漂移暂停与多副本同步**：发现漂移后暂停整个 upstream（该 upstream 的所有工具调用都返回 `tool_paused`），并通过 `DriftStore` 广播：配置 Redis 时写入 `airlock:drift:upstream:<upstream>` 并在 `airlock:drift` 频道发布，其他副本收到后立即暂停同一 server；新启动的副本也会读取现有标记。标记记录它针对的批准指纹，批准新版本后旧标记自动作废并清除；管理员复核后可调用 `POST /admin/upstreams/{upstream}/resume` 清除标记，仍在漂移的工具会在下次校验时再次暂停。
- **进度转发**：Agent 请求带 `progressToken` 时，连接器给下游发一个网关生成的 token，并把下游的 `notifications/progress` 经出口脱敏后转发给 Agent。SDK 会先交付响应、后处理排在它前面的通知，所以 token 在调用结束后再保留 2 秒，以免丢掉最后几条进度。
- **并发与会话**：并发槽位由 `maxConcurrency` 配置（默认 32）。下游返回的 JSON-RPC 错误、单个 HTTP 请求超时都不会关闭共享会话；只有连接真正断开，才会重建会话。
- **按调用注入凭据**：HTTP MCP 后端把当次调用的 `SecretLease` 放进该请求的认证头，覆盖静态 `secret`。规则可以设置 `secretRef`，让同一个下游的读规则用只读 Token、写规则用写 Token。写凭据只在审批通过、进入执行时才申请。
- **熔断器**：每个后端一个三态熔断器（`circuitBreaker: {failureThreshold, openSeconds, halfOpenMaxCalls}`，默认 5 / 30 / 1）。只有传输失败、超时和 HTTP 5xx 计数；下游正常返回的工具错误不计数。打开后直接返回 `backend_unavailable`，不占并发槽位；冷却后放行试探调用，成功即关闭。只作用于 `tools/call`。
- **响应上限**：`maxDownstreamBytes`（默认 16 MiB）。超过上限的响应直接报错，不会把网关内存撑爆。

## 密码学

- **取证库**：用 HPKE（ML-KEM-768 + X25519，HKDF-SHA256，AES-256-GCM）封装，`trace_id` 作为 info 绑定到记录上。网关只持有公钥；`airlock audit keygen` 生成密钥对，`audit decrypt --private-key` 离线解密。
- **策略 Bundle**：配置 `policy.mldsaPublicKeyFile` 后，除 OPA 自带的 RS256 签名外，还要求 `<bundleUrl>.mldsa` 处有有效的 ML-DSA-65 分离签名，两者都通过才接受。`policy build --mldsa-key` 和 `policy serve --mldsa-key` 负责生成这个签名。
- **假名**：每个实体类型（IP、主机、邮箱）的 HMAC 密钥由会话盐经 HKDF 单独派生。
- **ID**：`trace_id`、计划 ID 都使用按时间排序的 UUIDv7。
- **内存擦除**：以 `GOEXPERIMENT=runtimesecret` 构建时，凭据签发在 `runtime/secret.Do` 内执行，返回后擦除用过的栈和寄存器（linux/amd64、linux/arm64）。默认构建只清零网关持有的字节缓冲；已转为 `string` 的值无法原地清零。
- **日志**：设置 `logFile` 后，通过 `slog.NewMultiHandler` 同时写入 stderr 和该文件。
- **stdio stderr**：Runner 采集容器日志，网关在输出到 `GET /admin/status`、控制台和 `airlock status` 前脱敏。

## 诊断

被拒绝或失败的工具调用在 `structuredContent` 中返回稳定的拒因码（如 `schema_validation_failed`、`change_window_closed`、`requires_approval`、`scope_not_allowed`、`backend_unavailable`）、修复提示和 `retryable`，让 Agent 区分该改参数、等待还是放弃。拒因码不暴露 Rego 规则或内部错误。

`airlock check` 在上线前检查配置、凭据、策略、下游、状态存储和可写路径，失败时退出码非零，可用 `--json` 接入 CI。

`metrics.listen` 在独立端口提供 Prometheus `/metrics`（可用 Bearer 保护），包括工具调用、审计事件、break-glass、审计写入失败、`unknown` 计划数和各后端熔断状态。

`audit.flightRecorder` 启用 `runtime/trace.FlightRecorder`，在内存中保留最近约 10 秒的运行轨迹。调用超过 `latencyMs`，或以 `error`、`schema_paused`、`launch_failed_or_unknown`、`audit_failed` 结束时，把轨迹快照写入目录（每分钟最多一次），可用 `go tool trace` 分析。

## 依赖选型

| 用途 | 选型 | 说明 |
|---|---|---|
| MCP 协议 | 官方 MCP Go SDK | stdio 与 Streamable HTTP 的 transport、handler 和进程回收都用 SDK |
| 策略 | OPA Rego SDK（嵌入） | 不另起 OPA 进程；签名 Bundle 用 OPA 自带 RS256，可叠加 ML-DSA-65 |
| Schema 校验 | google/jsonschema-go | |
| 配置 | Viper | 解码标签为 `json`，键名小驼峰；自定义 Codec 把 JSON Schema、注解等大小写敏感子树原样保留。下游响应体的 YAML 脱敏直接用 go.yaml.in/yaml/v3 |
| HTTP | Gin（Release 模式） | 参数绑定基于 `encoding/json/v2` 并拒绝未知字段 |
| 限流 | golang.org/x/time/rate | |
| 可观测 | OpenTelemetry SDK + OTLP HTTP | 沿用组织已有 Collector |
| 插件 Hook | grpc-go + Protobuf | 网关拉起进程，私有 Unix socket + 版本化 Describe 握手；未采用 HashiCorp go-plugin，需要远程重连或更完整协商时再评估 |
| 控制台 | React 19 + TypeScript + Vite（npm，Node.js ≥ 26.15.0） | 只生成外部 JS/CSS（无内联代码，满足严格 CSP）；hash 路由；使用 Vitest 运行工具函数和组件测试 |
| 标准库 | slog、`encoding/json/v2`、`crypto/hpke`、`crypto/mldsa`、`testing/synctest`、goroutineleak profile | |

作业平台（如 AWX）不内置客户端，通过它自己的 MCP Server 接入，模板和 inventory 由下游固定。

## 验收门禁

每次变更合并前必须通过（Go ≥ 1.27.4，Node.js ≥ 26.15.0，CI 同步执行，Actions 固定到 commit SHA）：

```sh
make fix-check   # go fix -diff ./... 无差异
make ui-check    # tsc --noEmit 与控制台单元测试
make build       # 编译控制台，再 CGO_ENABLED=0 全量编译
make vet
make lint        # golangci-lint（.golangci.yml）零告警
make test        # 编译控制台后 go test -race ./...（含 OpenAPI 路由覆盖、Chart 渲染）
make policy-test # 内置和自定义 Rego 测试
helm lint charts # ha 与 standalone 两档
```

镜像工作流（`image.yml`）先复用上述门禁，通过后再构建 `linux/amd64,linux/arm64` 多架构镜像。

专项回归覆盖：命令注入与绕过（引号拆分、命令替换、管道、重定向、环境变量覆盖、编码混淆）、Tool Poisoning / Rug-Pull（下游篡改描述后立即暂停）、DLP 跨块与控制符清洗、审批并发领取与 `plan_hash` 防篡改、`testing/synctest` 确定性并发测试与 goroutine 零泄漏断言、规则通配与已审核描述的防漂移检查，以及控制台静态资源的 CSP 与无内联代码约束。
