# 配置与运行规范

本文是 airlock 配置、接口与运行行为的规范说明。完整可加载的配置在 [examples/](../examples/README.md)，接口定义在 [`api/openapi.yaml`](../api/openapi.yaml)，内部结构见 [architecture.md](architecture.md)。

## 配置文件

- 入口是 `airlock.yaml`（`-c` / `--config` 或环境变量 `AIRLOCK_CONFIG`），通过 `upstreamsFile`、`exportsFile`、`assetsFile` 引用同目录的其他文件；`exports.yaml` 的锁文件固定为同名的 `*.lock.yaml`。
- 所有文件经 Viper 加载，键名一律小驼峰；未知键、旧的 snake_case 键、旧的 `*Env` 键和多文档 YAML 都会在加载时报错。
- **凭据只接受整值 `"${ENV_NAME}"` 引用**：`authToken`、`approverToken`、`adminToken`、`identities[].token`、`reviewers[].totpSecret`、`oidc.uiClientSecret` / `uiSessionKey`、`approval.dsn` / `encryptionKey`、`approval.lark.appId` / `appSecret`、`approval.notify[].url` / `secret`、`redis.password`、`secrets.vault.token`、`audit.clickhouse.password`、`upstreams.*.secret`、`metrics.token`。写明文、`$VAR`、`Bearer ${VAR}` 都会报错。只有这些字段解析 `${...}`，其他字段里的 `$1`、`${foo}` 原样保留。凭据在内存中是 `SecretString`，日志、`%+v`、JSON 和配置快照里一律显示 `[REDACTED]`。YAML 流式写法（`{token: ...}`）中必须加引号。
- `upstreams[].passEnv` 是 stdio 子进程的环境变量透传白名单，不是凭据。

## Upstream

- 只有两种下游：`transport: stdio`（网关拉起子进程）和 `transport: http`（Streamable HTTP）。网关不内置原生驱动，Kubernetes、SSH、数据库、云 API、作业平台（如 AWX）都通过各自的 MCP Server 接入，资源级权限由下游自己的最小权限身份兜底。
- 远程 MCP 支持 HTTPS、Bearer、指定认证 header、附加 CA 和出站 mTLS（`caFile`、`certFile`、`keyFile`）。证书文件变化后在下一次握手自动重载。`tls.requireDownstreamTls` 让非本机的 `http://` 下游成为加载错误，`tls.requireDownstreamMtls` 还要求非本机下游配客户端证书；`127.0.0.1`、`localhost` 不受约束。不支持 mTLS 的社区 MCP Server 可套 [deploy/mtls-sidecar](../deploy/mtls-sidecar/README.md)。
- 执行控制：`timeoutSeconds`、`retries`（仅读工具）、`concurrency`、`ratePerSecond`、`maxResponseBytes`（默认 16 MiB）、`circuitBreaker`（默认 5 次失败 / 打开 30 秒 / 半开 1 次试探）。崩溃或超时使当前会话失效，按退避重连；超时会终止本地子进程。
- stdio 子进程环境变量清空，可配 `sandbox`（命名空间、rlimit、seccomp、`wrapper` 如 bwrap）。
- stdio 子进程的 `stderr` 由网关接管：每行截断到 4KB，令牌桶限流（20 行/秒，突发 50），经出口标准 DLP 脱敏后写入 `slog`（`upstream` 标签），并在每个 upstream 保留最近 100 行。每行带单调递增的 `seq`，客户端可据此只追加新行、发现滚出缓冲区的缺口。缓冲经 `GET /admin/status` 的 `upstreams[].stderr`、`airlock status --stderr-lines` 和控制台透出；`airlock check` 连接失败时附上最后几行。
- 长耗时工具：Agent 在 `tools/call` 中带 `progressToken` 时，下游的 `notifications/progress` 经同一套脱敏后转发，单条最多 512 字节。

## 能力暴露

- `exports.yaml` 的 `rules` 用通配符（`match` / `exclude`）按 upstream 批量暴露下游工具，说明和 Schema 来自锁文件。暴露名为 `<upstream>.<下游工具名>`，可用 `prefix` 改。
- 合并顺序：同名的显式 `tools:` 条目优先；多条规则命中同一工具时排在前面的生效（所以永不暴露和写工具的规则写在前面）；`risk: unknown` 表示永不暴露；未命中任何规则的工具一律隐藏。规则暴露的工具拒绝 Schema 之外的参数。
- `secretRef` 写在规则上，让同一下游的读规则用只读凭据、写规则用写凭据；支持 `env:`、`exec:`（KMS / STS 助手，如 `kubectl create token`）、`vault:`（含动态租约撤销），按调用作为 Bearer 发给 HTTP 下游。写凭据只在审批通过、进入执行时才申请。
- `risk: write` 工具必须声明 `impact`、使用封闭参数 Schema，且不重试；可声明 `dryRunTool` / `dryRunArgs`（策略要求 `dryRunFirst` 时必需）和 `statusTool`（Reconciler 查询终态）。下游返回的 `executionId`（或 `jobId`、`operationId`、`id`）记为审计的 `execution_id`。
- `canonical: {kind, arg}` 声明哪个参数是命令或查询，`canonical.assetArg` 指向资产库（`assetsFile`）中的资产，环境和等级以资产库为准，不采信调用方传入的 `env`。

### 锁文件

`airlock exports sync` 调用下游的 `tools/list`，按规则筛选，把每个工具的完整描述（名称、说明、注解、输入输出 Schema）及其 SHA-256 写入锁文件；`--write` 写入，`--diff` 在锁文件过期时非零退出（用于 CI）。网关只暴露锁文件里记录的工具；手改过的锁文件因指纹不符被拒绝。启动时或运行时发现下游描述与锁文件不一致，就拒绝启动或暂停该 upstream。

### 多集群路由（`routeByArg`）

示例：[snippets/route-by-arg.yaml](../examples/snippets/route-by-arg.yaml)。

- 路由参数作为必填枚举注入暴露的 `inputSchema`，非法值在 Schema 校验阶段被拒绝。
- OPA 的 `input.env` 取自命中目标的 `environment`，路由信息记录在 `input.facts.route`。
- `strip: true` 时转发前去掉路由参数。
- `exports sync` 为每个目标分别锁定指纹；同名工具在各目标上的描述必须完全一致，否则加载失败。
- 路由规则必须设置 `prefix`；凭据写在各目标的 `secretRef` 上。

### 参数锁（`paramLocks`）

示例：[snippets/param-locks.yaml](../examples/snippets/param-locks.yaml)。

- 暴露的 `inputSchema` 保留锁定字段并标注 `const`。锁定值必须满足字段自身的 Schema，且不能锁定 `routeByArg` 的路由参数。
- 在 Schema 校验、规范化和 OPA 之前处理：`reject`（默认）模式下传入其他值即拒绝（`param_locked`），`override` 模式下强制覆写；省略的字段自动补上锁定值。
- 只收紧不放宽：OPA 义务 `forcedArgs` 与静态锁冲突时 Fail-Closed（`forced_args_conflict`）。

## 身份与接入

- **stdio**：使用配置中的固定身份，适合同机开发或由 MCP 客户端启动的专用进程。stdout 专用于 MCP 协议。
- **HTTP**：`/mcp` 走 Streamable HTTP，要求 Agent 凭据：`identities`（每个 Agent 一个 Token 或证书 CN，带租户、角色、可用环境）、`oidc`（JWT + JWKS）或 `tls.clientCaFile`（mTLS）。`tools/list` 只返回调用者可见的工具。`GET /healthz` 检查进程，`GET /readyz` 探测已连接的下游。
- **端口隔离**：`adminListen`（或 `AIRLOCK_ADMIN_LISTEN`）把管理面（`/approvals`、`/grants`、`/admin`、`/ui`）挪到独立监听，`listen` 只剩 `/mcp`、`/healthz`、`/readyz`；两边互访对方路由返回 404。两个端口共用 `tls` 证书，一起启停。`adminListen` 不能与 `listen`、`metrics.listen` 冲突。不配置时共用一个端口；生产环境或非本机监听时，配了 `adminToken`、审批人或 OIDC 而未配 `adminListen`，`airlock check` 告警。建议：开发 `127.0.0.1:8080` + `127.0.0.1:8081`，生产 `0.0.0.0:8443` + `0.0.0.0:9443`，指标 `9464`。
- **假名会话**：无状态 HTTP 模式下，`/mcp` 请求可带 `X-Airlock-Session: <8 到 128 位，[A-Za-z0-9._-]>` 让多次请求的假名保持一致；会话按调用主体隔离，不带时每个请求独立。

## 策略

- 四层 OPA 单调合并：平台红线、环境与资产、租户 RBAC、自定义与插件（`package airlock.custom.<name>`）。取最严格的决策，输出上限取最小，会签人数取最大，脱敏级别取最严格，冲突的强制参数和未知的义务字段均拒绝。
- `policy.directory` 放自定义 Rego 和 `data.json`（封网窗口、夜间禁写、P0 会签、命令授权，示例见 [examples/production/policy](../examples/production/policy/)）；`policy.bundleUrl` 拉取签名 Bundle 并热切换，失败保留旧策略；`policy.mldsaPublicKeyFile` 额外要求 ML-DSA-65 分离签名；`policy.shadowDirectory` 只记录差异。
- 运维语言规范化（在请求到达下游前拦截）：
  - `shell`：Shell 语法树（破坏性命令、管道到解释器、敏感重定向等）。
  - `sql`：MySQL 8.0 语法（TiDB parser），只允许单条语句；无 `WHERE` 的写、生产 DDL、读工具执行写语句被拒绝。`dialect` 默认 `mysql`。
  - `k8s_manifest`：YAML / JSON、合并补丁和 JSON Patch；拒绝 `privileged`、`hostNetwork` / `hostPID` / `hostIPC`、敏感 `hostPath` 和危险 capability。
  - `promql` / `logql`：拒绝匹配全部序列的选择器；时间窗超过 `maxQueryRangeSeconds`（默认 7 天）、子查询嵌套超过 `maxSubqueryDepth`（默认 1）、或不带 `requiredLabels`（默认 `namespace`/`service`/`job`/`app`）且时间窗超过 1 小时的查询被拒绝。
  - `redis`：规范化命令名、空白和引号；拒绝 `KEYS`、`FLUSHALL`、`FLUSHDB`、`CONFIG SET`、`EVAL`、`DEBUG`、`SHUTDOWN`、`REPLICAOF`、`MODULE`、`MONITOR` 等及读工具里的写命令。
- **死循环熔断**：`limits.maxCallsPerSession` 限制单个 MCP 会话的调用总数（1 小时无调用清零；stdio 进程算一个会话）。`limits.repeatFailureLimit` 在同一会话里同一工具、同一组参数连续失败达到阈值后直接拒绝（`repeated_failure`），成功一次清零，15 分钟无新失败过期。审计结果为 `loop_blocked`。配置 `redis` 时计数跨副本共享，计数器不可用时拒绝调用。

## 审批

### 两阶段执行

1. 调用写工具生成计划（有效期 10 分钟）。生产写操作和显式要求审批的操作都需要审批。
2. 审批人持独立凭据（`approverToken`、`reviewers` 或带 `approver` 角色的 OIDC 用户）查看并批准或拒绝。请求人不能审批自己的计划；策略要求会签时需要多名不同审批人；持 `break-glass` 角色可凭理由紧急放行，所有通知渠道收到复核提醒。
3. Agent 调用 `gateway.execute_plan`。网关重新校验参数、策略与审批，并校验 `plan_hash`（工具、规范化参数、目标指纹、策略版本），任一变化即作废；随后写审计意图、CAS 领取并执行。已提交的计划返回原结果，状态不明的进入 `unknown`，不自动重试。

`approval.autoExecute: true` 时，达到会签（或破窗）后网关在后台以发起人身份执行，同样走策略、哈希、审计意图和 CAS，一个计划只执行一次。Agent 用 `gateway.plan_status`（参数 `plan_id`）查询自己计划的状态、已批准人数和脱敏结果摘要（最多 1 KB）。

### 审批入口

- **Headless API**：`GET /approvals/{id}`、`POST /approvals/{id}`、`/reject`、`/break-glass`、`/resolve`，列表 `GET /approvals?state=&owner=&tool=&limit=`（`limit` 1–200，默认 100）。示例见 [examples/approval-api.md](../examples/approval-api.md)。返回码：`204` 成功；`400` 请求体不符（含未知字段），返回 `{"error":"invalid_request","message":...}`；`403` 自审、缺角色、跨站或 `totp_invalid`；`404` 不存在、过期或 ID 非法；`409` 状态不允许；`429` 超出频率限制。
- **Web 审批**：通知里的 `review_url` 由 `approval.reviewUrl`（必须是 http(s)）加 `plan=<id>` 拼成，保留已有查询参数和片段。指向控制台时自动打开该计划；`plan` 只接受 UUID。
- **飞书 / Lark 卡片**：`approval.lark`（`domain`、`appId`、`appSecret`、`receiveIdType`、`receiveId`）配合 `reviewers[].larkOpenId`。卡片 JSON 2.0 只显示计划 ID、工具、影响、发起人、会签进度和过期时间，不含参数；表单带 6 位 TOTP 输入。网关用自建应用的 WebSocket 长连接收回调，不需要公网地址。结果原地更新同一张卡片。不配置就不启动。
- **CLI**：`airlock approval list | view | approve | reject | break-glass | resolve`，令牌只从环境变量读取。

### TOTP

`reviewers[].totpSecret`（Base32，至少 80 位）开启后，该审批人的批准和破窗请求必须带 `"totp"`。`approval.requireTotp: true` 时所有审批人都必须带，没有密钥的审批人（含共享 `approverToken`）无法批准。RFC 6238（HMAC-SHA1、6 位、30 秒），允许前后各偏一步；同一审批人同一时间步的验证码只能用一次，多副本经 Redis 共享。失败返回 `403 totp_invalid`，审计记 `totp_rejected`（不记验证码）。只用 OIDC 登录的审批人可以只写 `subject` 和 `totpSecret`。

### 限时提权窗口（JIT）

一名审批人发起（`POST /grants`），写明主体、环境和至少一个 `namespaces` 或 `upstreams`，时长 60 秒到 `approval.jitMaxSeconds`（默认 4 小时）；另一名持 `break-glass` 或 `jit-approver` 角色的审批人批准（TOTP 规则同上），发起人和窗口主体都不能批准，待批准申请 10 分钟失效。窗口内命中范围的写调用跳过逐条审批，但强制 `recordForensics`（未配置或写入失败即拒绝），审计带 `jit_grant`。窗口不放行策略拒绝，也不绕过两人以上会签。吊销或到期后立即恢复逐条审批，窗口内创建但未执行的计划需重新审批。

### 通知

`approval.notify[]` 支持通用 Webhook、飞书、钉钉、企微、Slack。事件：`approval_requested`、`break_glass`、`approved`、`rejected`、`expired`、`succeeded`、`failed`、`unknown`，每个渠道用 `events` 选择，默认只收 `approval_requested` 和 `break_glass`。过期每 30 秒扫描，多副本共享 SQL 存储时只通知一次。通知不含工具参数和执行结果。`secret` 加签：Webhook 用 `X-Airlock-Timestamp` + `X-Airlock-Signature: v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>`；飞书、钉钉按各自机器人加签规范；Slack 和企微不支持，配置 `secret` 报错。

### 存储

默认内存存储随进程重启清空，只适合单副本；`approval.store: sqlite` 单机持久化，`postgres` 支持多副本 CAS 领取。`approval.encryptionKey`（32 字节，base64 或 hex，可用 `openssl rand -base64 32` 生成）开启落盘加密：每条记录独立盐经 HKDF-SHA256 派生子密钥，AES-256-GCM 加密，计划 ID 作附加认证数据；已有明文记录仍可读。`approval.requireEncryption: true` 时无密钥不能启动、读到明文即报错。JIT 窗口与计划存在同一个库。

## 出口

- 返回给模型的信封只有 `kind`、`tool`、`traceId`、`data`；脱敏计数、截断和注入标记只在发生时出现。结果按行数和字节限制首尾截断。
- 脱敏 `standard` 档（默认）只拦截凭据、密钥、私钥、Token、DSN 密码和个人敏感信息（手机号、身份证、银行卡），保留集群内域名、内网 IP、`trace_id` 等排障信息；`strict` 档再隐藏主机名、IP 和邮箱，可配合会话假名化。`egress.customRules` 补充企业 Token 正则，`egress.allowKeys` 补充不做高熵检测的字段名。
- 提示词注入启发式检测（指令覆盖、角色伪装、诱导调用工具、索取凭据及其 base64 形式）：命中时信封带 `injectionSuspected: true`，信号名只记入审计；策略义务 `blockPromptInjection: true` 时直接扣留结果。

## 审计与可观测

- JSONL 默认写入配置目录下的 `audit.jsonl`，可启用 `auditStderr`。事件记录参数数量和状态，不记原始参数和结果。默认写入失败即扣留结果；`auditFailure: warn` 改为放行并告警。
- `audit.hashChain` 防篡改链；`forensicsFile` + `forensicsPublicKeyFile` 用 HPKE（ML-KEM-768 + X25519）加密取证，网关只持公钥；ClickHouse、Syslog 外送；`logFile` 让日志同时写 stderr 和文件；`audit.flightRecorder` 在慢调用或异常结束时落盘运行轨迹。
- 日志只写 stderr：终端上默认彩色文本（`NO_COLOR` 去色），非终端自动 JSON；`--log-format=auto|text|json` 或 `AIRLOCK_LOG_FORMAT` 强制格式，`logFile` 始终 JSON。
- `telemetry: true` 启用 OTLP HTTP 指标和追踪（按 OpenTelemetry 环境变量配置）。`metrics: {listen, token}` 在独立端口提供 Prometheus `/metrics`；告警规则模板见 [deploy/alerts.prometheus.yaml](../deploy/alerts.prometheus.yaml)。
- 用 `GOEXPERIMENT=runtimesecret` 构建时，凭据签发在 `runtime/secret.Do` 中执行，返回后擦除用过的栈和寄存器。

## 共享状态

`redis`（支持 `tls`、`caFile`、`certFile`、`keyFile`）承载四维限流、会话假名盐、TOTP 已用记录、死循环计数和描述漂移标记。任一副本发现漂移，所有副本立即暂停该 upstream；更新锁文件并重载后恢复，或复核后调用 `POST /admin/upstreams/{upstream}/resume`。

## 管理控制台（`serve --ui`）

默认不提供 Web 界面。`--ui` 在 HTTP 模式下挂载 `/ui`：编译进二进制的原生 HTML/CSS/JS，无构建步骤、无外部资源；不开启时 `/ui` 返回 404。

- **审批中心**：计划统计、按状态筛选与搜索，详情抽屉含影响、会签进度、Dry-Run 差异、时间线和 6 位 TOTP 表单；`?plan=<id>` 深链直接打开计划。
- **JIT 窗口**：申请、批准、吊销。
- **运行观测**：各 upstream 的健康、熔断、漂移暂停（可一键解除）；所有 stdio upstream 的脱敏 stderr 按时间合并在一个面板，没有输出的 upstream 不显示，全部为空时面板隐藏。默认每 5 秒实时刷新（同一时刻只有一个请求），按 `seq` 只追加新行，最多保留 500 行。
- **审计检索**：`GET /admin/audit?traceId=&tool=&subject=&outcome=&limit=`，读取 `auditFile`，默认 100 条、最多 500 条；未配置本地审计文件时返回 501。
- **配置与插件**：只读查看 upstream、导出工具（含参数锁）和插件；YAML 生成器只在浏览器本地生成片段供下载，**不写入网关**，改动仍走 Git 评审和 `exports sync`。

安全约束：

- 控制台本身不持有权限，所有操作调用现有鉴权接口。手动输入的 Reviewer / Admin Token 只保存在当前标签页的 `sessionStorage`。
- 响应带严格 CSP（`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'`）、`X-Frame-Options: DENY`、`nosniff`、`no-store`；禁止内联脚本与样式、外部来源和 `innerHTML` 类写入（由 `TestUIAssetsSelfContained` 保证）。写接口一律经过 `http.CrossOriginProtection`。
- **SSO 登录**（示例：[snippets/oidc-console.yaml](../examples/snippets/oidc-console.yaml)）：配置 `oidc.uiClientId` 后启用。网关作为 BFF 走 Authorization Code + PKCE（S256，带 `state`、`nonce`），校验 `id_token` 后把 access token 放进 AES-256-GCM 加密的 `HttpOnly; SameSite=Strict` Cookie（HTTPS 时 `Secure`，不超过 Token 的 `exp`）；浏览器脚本读不到 Token，`GET /ui/auth/me` 只返回 `subject` 与 `roles`。每个请求用 Cookie 中的 Token 重新走与 Bearer 相同的验签和角色过滤；Cookie 只对 `/approvals`、`/grants`、`/admin` 生效，`/mcp` 不接受。IdP 须签发 JWT access token，`aud` 含 `oidc.audience`，并带 `approver` / `admin` 角色；回调地址仅 localhost 允许 http。未设 `uiSessionKey` 时每次启动随机生成（重启需重新登录）。

## 插件

Upstream 插件、Pack 和进程外 gRPC Hook 的安装、签名与 CLI 见 [plugins.md](plugins.md)。`plugins.publicKeyFile`（Ed25519 PEM 或 ML-DSA-65）配合 `plugins.requireSignature: true` 时，安装、校验和启动都要求 `plugin.sig` 有效。

## 运维命令

命令清单见 [examples/operations.md](../examples/operations.md)。

- `check`：一次检查配置、环境变量、凭据签发、策略编译与 `*_test.rego`、下游连通性与锁文件指纹、SQLite / Postgres / Redis，以及审计、日志和取证路径是否可写；每个失败项附修复建议，有失败时非零退出，`--json` 供 CI 使用。
- `status`：调用 `GET /admin/status`，并行探测每个下游（MCP ping，3 秒超时），列出健康、熔断状态（`closed` / `open` / `half_open`）、漂移暂停、已锁定工具数、配置 / 策略版本、锁文件 SHA-256 和 stdio stderr 尾部。
- `audit query`：按 `--trace`、`--tool`、`--subject`、`--outcome`、`--plan`、`--since` / `--until` 筛选，普通和 Hash 链格式都能读；只读不校验链（校验用 `audit verify`）。
- **热加载**：`kill -HUP`、修改配置文件（10 秒内生效）或 `POST /admin/reload`。工具、策略、锁文件和下游都可热加载，旧连接留出宽限期后关闭；只有插件变更需要重启。

## 部署

- 容器：`Dockerfile` 构建单网关镜像；Kubernetes 示例 [deploy/kubernetes.example.yaml](../deploy/kubernetes.example.yaml)。
- Helm：[deploy/helm/airlock](../deploy/helm/airlock/)（网关 + 签名 Bundle 控制面、HPA、PDB、NetworkPolicy、可选 gVisor RuntimeClass）。默认开启 `8081` 管理端口，NetworkPolicy 分别用 `ingressNamespaces`（数据面）和 `adminNamespaces`（管理面）放行。
- 下游：[deploy/kubernetes-mcp](../deploy/kubernetes-mcp/README.md)（单实例 `kubernetes-mcp-server` + 按调用签发的只读 / 写 Token）、[deploy/mtls-sidecar](../deploy/mtls-sidecar/README.md)、[deploy/otel-collector.yaml](../deploy/otel-collector.yaml)。
