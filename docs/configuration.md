# 配置与运行规范

本文是 airlock 配置、接口与运行行为的规范说明。完整可加载的配置在 [examples/](../examples/README.md)，接口定义在 [`api/openapi.yaml`](../api/openapi.yaml)，内部结构见 [architecture.md](architecture.md)。

## 配置文件

- 入口是 `airlock.yaml`（`-c` / `--config` 或环境变量 `AIRLOCK_CONFIG`；两者均未设置且存在 `/etc/airlock/airlock.yaml` 时默认使用该路径），通过 `upstreamsFile`、`exportsFile`、`assetsFile` 引用同目录的其他文件。
- 配置由 YAML v3 和 JSON v2 严格解码，键名采用小驼峰；未知键和多文档 YAML 都会在加载时报错。
- `stdio: {principal, agent}` 只在 stdio 模式（未配置 `listen`）下必填，是本地唯一调用方的固定身份（可用 `AIRLOCK_PRINCIPAL`、`AIRLOCK_AGENT` 覆盖）；HTTP 模式下每个调用方以自己的凭据认证。没有顶层 `namespaces`：命名空间只是 Kubernetes 一类下游的概念，按工具（`scope: namespace`）和按主体（账户资料中的命名空间、`oidc.groups.*.namespaces`）声明；stdio 模式需要固定命名空间时用 `paramLocks`（如 `{namespace: orders}`）。
- **凭据只接受整值 `"${ENV_NAME}"` 引用**：`oidc.ui.clientSecret`、`secretKey`、`storage.postgres.dsn` / `password`、`approval.lark.appId` / `appSecret`、`approval.notify[].url` / `secret`、`storage.redis.password`、`secrets.vault.token`、`audit.clickhouse.password`、`runtime.token`、`metrics.token`。写明文、`$VAR`、`Bearer ${VAR}` 都会报错。只有这些字段解析 `${...}`，其他字段里的 `$1`、`${foo}` 原样保留。凭据在内存中是 `SecretString`，日志、`%+v`、JSON 和配置快照里一律显示 `[redacted:secret]`。YAML 流式写法（`{token: ...}`）中必须加引号。

## Upstream

- 三种下游：`transport: stdio`（由独立 Runner 托管容器）、`transport: http`（Streamable HTTP）和 `transport: openapi`（把 OpenAPI 文档中声明的 REST 操作作为虚拟 MCP 工具，见下）。网关不内置原生驱动，Kubernetes、SSH、数据库、云 API、作业平台（如 AWX）都通过各自的 MCP Server 接入，资源级权限由下游自己的最小权限身份兜底。
- 远程 MCP 支持 HTTPS、Bearer、指定认证 header、附加 CA 和出站 mTLS（`caFile`、`certFile`、`keyFile`）。证书文件变化后在下一次握手自动重载。`airlock.yaml` 的 `tls`（`caFile`、`certFile`、`keyFile`）是访问 MCP 的默认 TLS：`https://` 上游如果三项都没写，就整体沿用它；写了任何一项则只用自己的，不与默认值混用；`http://` 和 stdio 上游不受影响。配了就加密，没配就按 `endpoint` 走，没有强制开关。`tls.caFile` 也是 `storage.redis`（`tls: {}` 或未在 Redis TLS 块中指定 `caFile` 时）的默认 CA；客户端证书不会用于 Redis。`tls` 与网关自己的 HTTPS 无关：网关只监听明文 HTTP，HTTPS 由 Ingress 或 Caddy 等反向代理提供，见 [部署方式](../deploy/README.md)。不支持 mTLS 的 MCP Server 统一放在 [mTLS Gateway](../deploy/mcp/README.md) 后面，由 Gateway 终止 mTLS。
- 读调用合并：同一主体、租户、凭据、参数完全相同的只读调用若同时进行，只向下游发一次请求；规则或工具上设 `cacheSeconds`（仅读工具，最大 300）后，结果在这段时间内复用。合并发生在出口之后，每次调用仍单独脱敏、裁剪和审计；写操作、计划执行和失败结果不缓存。
- 执行控制：`timeoutSeconds`、`retries`（仅读工具）、`concurrency`、`ratePerSecond`、`upstreams.<name>.maxDownstreamBytes`（默认 16 MiB）、`circuitBreaker`（默认 5 次失败 / 打开 30 秒 / 半开 1 次试探）。连接断开后按退避重连。
- 容器型上游通过 `container.env` 注入普通环境变量，通过 `container.secretEnv` 引用凭据，并由 Runner 应用网络和资源限制。
- **OpenAPI 转 MCP（`transport: openapi`）**：`endpoint` 是 API 的基础 URL（规则与 `transport: http` 相同：带凭据或证书时必须是 https），`openapi.specFile` 是本地 OpenAPI 3.0/3.1 文档（YAML 或 JSON，最大 8MB，只支持文档内 `$ref`），`openapi.sha256` 锁定文档内容（不一致时拒绝加载；未设置时 `airlock check` 告警）。只有 `operations` 列出的操作会成为工具，其余一律不暴露；`id` 是 `operationId` 或 `METHOD /path`（后者必须写 `name`），`name` 默认取 `operationId`。每个工具的输入 Schema 由路径、查询、header 参数和 `body`（仅 JSON 请求体）组成，顶层及声明了 `properties` 的对象都是闭合的（`additionalProperties: false`）。只有 `GET`/`HEAD` 可以声明 `readOnly: true`（工具带 `readOnlyHint`）；读调用到达未声明 `readOnly` 的操作时网关直接拒绝（`openapi_not_read_only`），所以即使暴露规则写成 `access: read`，`POST`/`PUT`/`PATCH`/`DELETE` 也只能经写操作的计划与审批执行。这些工具与其他 MCP 工具走同一条管道：工具审核与指纹锁定、`paramLocks`、OPA 策略、审批与 `dryRunArgs`、出口 DLP 与注入检测、审计。下游认证使用 `secretRef` 与可选的 `header`，客户端证书配置在 `tls` 下。出站防护：请求只发往 `endpoint` 所在主机，路径参数逐段转义且拒绝 `.`/`..`，不跟随重定向（3xx 作为工具错误返回），响应超过 `maxDownstreamBytes` 即中止；拨号时按实际连接的地址拒绝链路本地、组播、未指定地址和云元数据地址（`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`），配置中的内部 API 允许使用环回、私网和 CGNAT 地址；不使用环境代理。HTTP 4xx 作为工具错误返回给调用方，5xx 和连接失败计入熔断。文档在连接器创建时读取一次，修改文档后更新 `sha256` 并重载配置。
  ```yaml
  secrets:
    env:
      billing: BILLING_TOKEN
  upstreams:
    billing:
      transport: openapi
      endpoint: https://billing.internal.example/api/v1
      secretRef: "env:billing"
      openapi:
        specFile: specs/billing.yaml
        sha256: <sha256sum specs/billing.yaml>
        operations:
          - {id: listInvoices, readOnly: true}
          - {id: "POST /invoices/{id}/void", name: void_invoice}
  ```
- 容器型上游的 stderr 由 Runner 提供，网关在通过 `GET /admin/status`、CLI 和控制台展示前进行标准 DLP 脱敏。
- 长耗时工具：Agent 在 `tools/call` 中带 `progressToken` 时，下游的 `notifications/progress` 经同一套脱敏后转发，单条最多 512 字节。

## 能力暴露

- 业务暴露配置存储在控制面数据库中，支持通过 `--seed-file` 传入 `seed.yaml` 首次导入，并在控制台「工具目录」批量或单条审核暴露（也支持通过 YAML 导入/导出）；若配置了 `rules`，则用通配符（`match` / `exclude`）按 upstream 批量暴露下游工具，说明和 Schema 来自审核通过的下游描述，暴露名为 `<upstream>.<下游工具名>`，可用 `prefix` 改。
- 合并顺序：同名的显式 `tools:` 条目优先；多条规则命中同一工具时排在前面的生效（所以永不暴露和写工具的规则写在前面）；`access: deny` 表示永不暴露；未命中任何规则的工具一律隐藏。规则暴露的工具拒绝 Schema 之外的参数。
- `secretRef` 写在规则上，让同一下游的读规则用只读凭据、写规则用写凭据；支持 `env:`、`exec:`（KMS / STS 助手，如 `kubectl create token`）、`vault:`（含动态租约撤销）、`oauth:`（见下），按调用作为 Bearer 发给 HTTP 下游。写凭据只在审批通过、进入执行时才申请。
- `secrets.oauth.<name>` 定义 `oauth:<name>`：配置 `subjectTokenFile` 时做 RFC 8693 Token Exchange，用网关自己的工作负载 Token（如投射的 ServiceAccount Token，每次交换时重新读取）换取只对该下游有效的 Token（`audience` / `resource` / `scope`）；不配则用 client credentials。`tokenUrl` 必须是 https（仅 localhost 可用 http），`clientSecret` 写成 `${ENV}`，`caFile` 可选。Token 签发给网关而非调用者，缓存到过期前 30 秒；Agent 的 Token 从不转发给下游。需要下游看到调用者身份时改用 `exec:`。
- `access` 取值 `deny | read | write | destructive`：`deny` 永不暴露（替代旧的 `risk: unknown`），未声明 `access` 的工具同样不暴露；OPA 中对应 `input.access`。
- `access: write` 工具必须声明 `impact`、使用封闭参数 Schema，且不重试；可声明 `dryRunTool` / `dryRunArgs`（策略要求 `dryRunFirst` 时必需）和 `statusTool`（Reconciler 查询终态）。下游返回的 `executionId`（或 `jobId`、`operationId`、`id`）记为审计的 `execution_id`。
- `canonical: {kind, arg}` 声明哪个参数是命令或查询，`canonical.assetArg` 指向资产库（`assetsFile`）中的资产，从资产库读取等级及可选的 `labels`。

### 工具审核

先分清两样东西：

| | 暴露策略 | 下游契约审核记录 |
|---|---|---|
| 在哪 | 控制台「工具目录」/ `seed.yaml`（`tools` / `rules`） | 审批库 `airlock_tool_reviews` 表 |
| 回答什么 | 哪些下游工具**可以**暴露、以什么权限、要不要审批 | 下游给出的哪个描述版本（说明 + Schema 的 SHA-256）**值得信任** |
| 谁来改 | Git 评审 + 热加载 | 审批人在控制台或命令行批准 / 拒绝 |
| 性质 | 配置（Policy） | 信任状态（Trust State），不是配置文件 |

一个工具要同时满足两边才会暴露：有规则命中、且命中的那个描述版本已批准。改规则不会改审核记录，反之亦然；控制台「工具审核」每条记录旁边都显示当前命中的规则（编号、名称、`access`、是否需审批、暴露名），已经没有规则命中的记录不会暴露，在启动和每次热加载成功生效后自动删除（`airlock exports sync` 也会删除），无需手动清理；热加载失败时不做任何删除；以后规则再次命中时会重新进入待审核。

审核记录的生命周期：

- **发现**：网关为规则引用的每个上游保持一条连接，包括还没有已批准工具的上游（这类上游只用于审核，不暴露任何工具，连不上也不影响启动和热加载，连接器会在后台重试）。连接器每次拉取 `tools/list` 时，都把规则命中的工具的完整描述（名称、说明、注解、输入输出 Schema）及其 SHA-256 记入审批库。拉取时机：启动时、热加载生效后、上游推送 `notifications/tools/list_changed` 时、与上游重新建立连接时（上游重启或升级），以及后台指纹巡检（默认每 60 秒，`schemaCheckSeconds` 的两倍）。工具列表没有变化时不会重复写库。第一次出现或描述有变化的版本进入「待审核」；已经批准、拒绝过的同一版本不会重复记录。下游回滚到被替代的旧版本时重新进入待审核。已批准工具的描述变化（包括上游不发通知、会话也没断的情况，比如无状态 HTTP 上游重启升级）会在指纹巡检或调用时被检测到：先暂停该上游并告警，新版本同时进入「待审核」。控制台不提供手动发现；`airlock exports sync` 用独立连接在命令行做一次完整发现（适用于 stdio 部署和 CI）。
- **注入检测**：每个描述的说明、注解和 Schema 文字都过一遍提示词注入检测（与出口检测同一套规则），命中的在控制台标红，批准前需再次确认。
- **审核**：审批人在控制台「工具审核」对比新旧描述后批准或拒绝，批准需要 TOTP；可勾选多条（或表头全选）一次批准，一个 TOTP 覆盖整批（`POST /exports/approve`，`{"ids": [...], "totp": "123456"}`），命中注入检测的条目会再次列出确认；也可用 `airlock exports review` / `show` / `approve` / `reject` 在命令行审核（直接写审批库，适用于 stdio 部署、CI 和网关起不来的情况）。批准新版本会替代该工具的旧版本；已批准的版本也可以撤回。**使用持久化审批库时，发现工具不会自动批准任何版本。**
- **生效**：批准或拒绝后，网关先保存决定，再通知各副本后台同步。副本每 15 秒检查审核修订号，补足遗漏的通知。描述变化后旧的批准版本继续生效；网关在启动时和调用前比对指纹，发现漂移就暂停该 upstream（启动时不会因此失败，控制台照常可用），直到新版本被批准。网关读取审核记录时会重新计算指纹，手改过的记录会被拒绝。
- **开发模式**：`storage.memory: true` 时审核记录只在进程内，发现的工具立即生效、不经审核，仅用于本地开发。
- **快照（冷启动、多环境、灾备）**：`airlock exports snapshot export -o reviews.json` 导出全部已批准的描述及批准人；在目标环境先 `airlock exports snapshot import reviews.json` 查看变化（`new` / `replace` / `unchanged` / `rejected` / `no-rule`），复核后用 `--approve` 直接批准，或 `--pending` 只记为待审核、再到控制台逐条审批。导入前会校验所有条目的描述与指纹是否一致。指纹用于校验内容一致性，无法证明快照来源。只对来源可信且已复核的快照使用 `--approve`。目标环境没有规则命中的条目会跳过，新写入的描述会重新做注入检测。快照用于迁移和恢复审核记录。

### 参数锁（`paramLocks`）

给 Kubernetes 读工具或规则加上以下字段，可以把所有调用固定到 `orders` 命名空间。完整规则见 [Kubernetes 种子配置](../examples/kubernetes/seed.yaml)（可通过 `--seed-file` 首次导入并在控制台可视化修改）。

```yaml
scope: namespace
paramLocks:
  namespace: orders
```

- Agent 看到的 `inputSchema` 不含锁定字段（也从 `required` 中去掉），调用时由网关补上；网关内部仍按锁定值（`const`）校验参数。锁定值必须满足字段自身的 Schema。不同角色要锁不同值时，为每组锁定值配置独立的暴露名称，并在各角色中匹配对应名称。
- 在 Schema 校验、规范化和 OPA 之前处理：传入其他值即拒绝（`param_locked`），省略的字段自动补上锁定值。
- 只收紧不放宽：OPA 义务 `forcedArgs` 与静态锁冲突时 Fail-Closed（`forced_args_conflict`）。

## 身份与接入

- **stdio**：使用配置中的固定身份，适合同机开发或由 MCP 客户端启动的专用进程。stdout 专用于 MCP 协议。
- **HTTP**：`/mcp` 支持 MCP `2026-07-28` 的无状态 Streamable HTTP，接受账户签发的 API Token 或 `oidc` JWT。`tools/list` 只返回调用者可见的工具。`GET /healthz` 检查进程。`GET /readyz` 检查配置已生效、存储可达（PostgreSQL 和 Redis，或 SQLite）。它故意不看下游：某个 MCP Server 不可用时，只有它的工具失败（熔断，`/admin/status` 可见），网关照常服务其他工具、审批和控制台。
- **Runner 容器兼容性**：`transport: stdio` 优先使用 `server/discover` 探测容器是否支持 MCP `2026-07-28`。仅支持握手协议的容器会继续通过 `initialize` 协商版本，例如 `2025-03-26`。不同上游可使用不同协议版本。
- **OIDC 声明映射**：`subjectClaim`、`agentClaim` 和 `groupsClaim` 支持点分路径，例如 `realm_access.roles`。群组声明可使用字符串数组或空格分隔的字符串。
- **群组授权（`oidc.groups`）**：`groupsClaim`（默认 `groups`）给出调用方所在的 IdP 群组，`groups` 以群组名为键声明 `{systemRoles, roles, scopes}`。命中多个群组时 `systemRoles`、`roles` 与 `scopes` 的各维度分别去重取并集（某维度含 `"*"` 即不限该维度）。未命中任何已配置群组时返回 401。
- **`scope` 与 `scopeArg`**：工具或规则上的 `scope` 默认 `upstream`，表示资源范围由下游凭据兜底；需要按资源维度隔离时，可声明任意合法标识符（如 `namespace`、`database`、`repo`），并用可选的 `scopeArg` 指定参数名（默认与 `scope` 同名）。
- **作用域隔离**：调用方的 `allowedScopes`（来自账户资料的 `scopes` 或 `oidc.groups.*.scopes`）进入 `broker.Principal` 与 OPA `input.allowedScopes`。对声明了非 `upstream` `scope` 的工具，若该维度名单非空且不含 `"*"`（为空或含 `"*"` 表示不限），内置策略要求目标值（`scope == "namespace"` 时优先取规范化 K8s 结果，否则取 `args[scopeArg]`）在名单内，否则拒绝（`scope_not_allowed`）。不同业务组可共用同一个工具名（如 `k8s.pods_log`、`db.query`），无需按组复制工具或手写 Rego。
- **授权发现（RFC 9728）**：同时配置 `oidc` 和对外 HTTPS origin `publicUrl` 后，网关在 `/.well-known/oauth-protected-resource/mcp`（及不带路径的 `/.well-known/oauth-protected-resource`）发布受保护资源元数据，授权服务器为 `oidc.issuer`；`/mcp` 返回 401 时 `WWW-Authenticate` 带 `resource_metadata`，按 MCP 授权规范实现的客户端可以自动发现登录入口。网关只做资源服务器；JWT 仍按 `oidc.audience` 校验，通常把它设为 `<publicUrl>/mcp`。
- **内置授权服务器（OAuth 2.1，`authorizationServer`）**：MCP 客户端（Claude Desktop、IDE 插件等）按 MCP 授权规范自助登录，无需管理员发 API Token。
  - 端点：网关在 `listen` 上发布 `/.well-known/oauth-authorization-server`（RFC 8414）、`/oauth/register`（RFC 7591 动态注册）、`/oauth/authorize`、`/oauth/token`、`/oauth/revoke`，受保护资源元数据（RFC 9728）的授权服务器指向 `issuer`。
  - 客户端：只有公开客户端（无 secret，`token_endpoint_auth_method: none`），必须 PKCE S256，`resource` 必须是 `<issuer>/mcp`（RFC 8707）。`client_id` 也可以是 https 的客户端元数据文档 URL（CIMD），网关经防 SSRF 的拨号器拉取并缓存（1 小时刷新）。
  - 回调地址：loopback 的 http（任意端口，RFC 8252）、`redirectUris` 中逐字列出的地址，以及 CIMD 客户端自己域名下的 https 地址；其他一律拒绝。
  - 同意：`/oauth/authorize` 校验后把浏览器交给控制台的同意页（`<consoleUrl>/ui/#/oauth`），用户用账户密码加 TOTP 登录后确认；同意接口只接受控制台会话 Cookie，不接受 API Token。授权码 60 秒内一次有效。
  - Token：access token 是网关自签的 HS256 JWT（`at+jwt`，默认 `accessTokenSeconds: 600`），每次使用都回库校验账户启用、账户代次（改密、重置 TOTP、禁用后立即失效）与授权未撤销；调用者身份取账户的角色、租户和命名空间，Agent 记为 `oauth:<客户端名>`。refresh token 每次轮换，整条链不超过 `refreshTokenDays`（默认 30）；旧 refresh token 再次出现即视为泄露，撤销整条授权并记审计。
  - 管理：用户在控制台“账户”页查看和撤销已授权的客户端（`GET /account/oauth`、`POST /account/oauth/{id}/revoke`）；注册、同意、拒绝、换发、重放、撤销都写审计（工具名 `oauth_*`）。注册按地址限流，`maxClients`（默认 1000）封顶，闲置 `clientIdleDays`（默认 30）天且无有效授权的客户端自动清理。
  - 约束：`secretKey` 和 `publicUrl` 必填，签名密钥由 `secretKey` 派生；需要 HTTP 模式和 `sqlite` / `postgres` 存储；必须启用 `--ui`；与外部 OIDC 的资源发现模式互斥；配置了 `adminListen` 时须设 `consoleUrl`（控制台的对外 origin）。修改需要重启。

  ```yaml
  publicUrl: https://airlock.example          # /mcp 对外的 origin
  consoleUrl: https://airlock-admin.example   # 控制台 origin（adminListen 时必填）
  secretKey: "${AIRLOCK_SECRET_KEY}"
  authorizationServer:
    redirectUris: [https://chat.example/oauth/callback]
  ```
- **按需发现工具**：`agent.discovery.mode: search` 时，`tools/list` 只列出 `alwaysList` 匹配的工具和网关元工具，其余工具由 Agent 用 `gateway.search_tools`（按名称、别名和关键词检索，只返回调用者可用的工具及其 Schema，命中的工具随后出现在该会话的列表中）查找，再用 `gateway.call_tool {name, arguments}` 调用。代理调用以真实工具名走完整管道，鉴权、策略、审批和审计与直接调用相同；未列出的工具仍可直接按名调用。默认 `mode: full` 直接列出全部可见工具；只有可见工具很多、需要节省上下文时才用 search，它会让每个新工具多一轮模型推理。详见下文 [Agent 调用设置](#agent-调用设置)。
- **端口隔离**：`adminListen`（或 `AIRLOCK_ADMIN_LISTEN`）把管理面（`/approvals`、`/grants`、`/access`、`/admin`、`/ui`）挪到独立监听，`listen` 只剩 `/mcp`、`/healthz`、`/readyz`；两边互访对方路由返回 404，两个端口一起启停。`adminListen` 不能与 `listen`、`metrics.listen` 冲突。不配置时共用一个端口；监听在非回环地址且未配 `adminListen` 时，`airlock check` 告警。建议：开发 `127.0.0.1:8080` + `127.0.0.1:8081`，生产 `0.0.0.0:8080` + `0.0.0.0:8081`（只对反向代理和受控网络开放，HTTPS 由代理提供），指标 `9464`。
- **反向代理（`trustedProxies`）**：可信反向代理的地址或 CIDR 列表。只有来自这些地址的请求，网关才采信 `X-Forwarded-For` 作为客户端地址（用于登录、初始化的按地址限流）；默认为空，即不信任任何代理，按 TCP 对端地址计算，防止客户端伪造来源绕过限流。部署在 Ingress、负载均衡后面时填上它们的网段，如 `[10.0.0.0/8]`。
- **假名会话**：无状态 HTTP 模式下，`/mcp` 请求可带 `X-Airlock-Session: <8 到 128 位，[A-Za-z0-9._-]>` 让多次请求的假名保持一致；会话按调用主体隔离，不带时每个请求独立。

## 策略

- 四层 OPA 单调合并：平台红线、资产与写入策略、租户 RBAC、自定义与插件（`package airlock.custom.<name>`）。取最严格的决策，输出上限取最小，会签人数取最大，脱敏级别取最严格，冲突的强制参数和未知的义务字段均拒绝。
- `policy.directory` 放自定义 Rego 和 `data.json`（封网窗口、夜间禁写、P0 会签、命令授权）；`policy.bundleUrl` 拉取签名 Bundle 并热切换，失败保留旧策略；`policy.mldsaPublicKeyFile` 额外要求 ML-DSA-65 分离签名；`policy.shadowDirectory` 只记录差异。
- `policy.guardrails` 按 ID 配置默认开启的护栏，只有显式设置为 `false` 才会关闭对应检查。内置 ID 为 `destructive_command`、`shell_interpreter`、`env_override`、`sql_ddl`、`sql_privilege_change`、`cluster_rbac_change`、`redis_wildcard_write`。未知 ID 会导致策略编译失败。网关通过保留的 `data.airlock` 注入开关，开关变化会更新策略版本。
- 运维语言规范化（在请求到达下游前拦截）：
  - `shell`：Shell 语法树（破坏性命令、管道到解释器、敏感重定向等）。
  - `sql`：MySQL 8.0 语法（TiDB parser），只允许单条语句；无 `WHERE` 的写、DDL、读工具执行写语句被拒绝。`dialect` 默认 `mysql`。
  - `k8s_manifest`：YAML / JSON、合并补丁和 JSON Patch；拒绝 `privileged`、`hostNetwork` / `hostPID` / `hostIPC`、敏感 `hostPath` 和危险 capability。
  - `promql` / `logql`：拒绝匹配全部序列的选择器；时间窗超过 `maxQueryRangeSeconds`（默认 7 天）、子查询嵌套超过 `maxSubqueryDepth`（默认 1）、或不带 `requiredLabels`（默认 `namespace`/`service`/`job`/`app`）且时间窗超过 1 小时的查询被拒绝。
  - `redis`：规范化命令名、空白和引号；拒绝 `KEYS`、`FLUSHALL`、`FLUSHDB`、`CONFIG SET`、`EVAL`、`DEBUG`、`SHUTDOWN`、`REPLICAOF`、`MODULE`、`MONITOR` 等及读工具里的写命令。
- **会话链路**：策略输入带 `input.facts.history`：本会话（同一主体、同一会话 ID）最近 32 次调用的工具、风险、结果，以及出口是否脱敏过（`redacted`）、是否检测到注入（`injection`），不含参数和结果内容。两个同名汇总标志在会话内一旦置位就保持，1 小时无调用后清空。没有持续会话的调用方（stdio，或不带 `X-Airlock-Session` 的无状态 HTTP）按主体共用一份历史，所以不发会话头也甩不掉之前的记录；记录只在本副本内存中。可用自定义策略实现以下规则：会话里出现过注入就禁止写操作，出现过脱敏数据则写操作一律转人工审批，只读调用不受影响。
- **死循环熔断**：`limits.maxCallsPerSession` 限制单个 MCP 会话的调用总数（1 小时无调用清零；stdio 进程算一个会话）。`limits.repeatFailureLimit` 在同一会话里同一工具、同一组参数连续失败达到阈值后直接拒绝（`repeated_failure`），成功一次清零，15 分钟无新失败过期；检查位于参数校验之前，因此重复的 `invalid_arguments`、`unknown_tool`、`param_locked` 拒绝同样会计数并拦截。审计结果为 `loop_blocked`。配置 `storage.postgres` 和 `storage.redis` 时计数经 Redis 跨副本共享，计数器不可用时拒绝调用。

升级前，将旧账号和 OIDC 群组依赖的环境限制显式映射到上游工具角色及资源作用域，并删除配置和资产记录中的旧字段。升级时，带旧环境限制的账户需要重新授权。已有的待审和生效 JIT 窗口视为过期，使用新范围重新申请。需要按资产分类编写策略时，可通过 `input.facts.asset.labels` 读取标签，例如 `labels: {env: prod}`。

## 审批

### 两阶段执行

1. 调用写工具生成计划（有效期 10 分钟）。写操作默认需要审批。设置 `approval.defaultRequireApproval: false` 可关闭默认审批。工具的 `approval: true`、P0 资产及其他策略要求的审批仍然生效。
2. 具有 `approver` 角色的本地或 OIDC 用户查看并批准或拒绝。请求人不能审批自己的计划；策略要求会签时需要多名不同审批人；持 `break-glass` 角色可凭理由紧急放行（一人即可，替代会签人数），所有通知渠道收到复核提醒。
3. 手动模式下，用户确认批准后，Agent 直接调用 `gateway.execute_plan`。网关重新校验参数、策略、审批和 `plan_hash`，随后写审计意图、通过 CAS 领取并执行。已提交的计划返回原结果，状态不明的计划进入 `unknown`，交由现有对账流程处理。

`approval.autoExecute: true` 或发起人为服务账户时，网关在计划获批后以发起人身份执行，通过相同的校验和 CAS。恢复任务定期扫描获批计划，重试领取前因限流、封网窗口或下游不可用而暂缓的执行。建计划时的 `execution_mode` 指明 `manual` 或 `automatic`。建计划与 `gateway.plan_status` 均返回 `next_action`，取值为 `wait_for_approval`、`wait_for_result`、`execute_plan` 或 `done`。后台执行时，Agent 在任务需要结果时可用 `plan_id` 查询状态和脱敏摘要。若结果仍在等待，等用户继续任务或收到完成信息后再查询。

### 审批入口

- **Headless API**：`GET /approvals/{id}`、`POST /approvals/{id}`、`/reject`、`/break-glass`、`/resolve`，列表 `GET /approvals?state=&owner=&tool=&limit=`（返回最新的 `limit` 条，按创建时间从旧到新排列；`limit` 1–200，默认 100）。接口定义见 [OpenAPI](../api/openapi.yaml)。返回码：`204` 成功；`400` 请求体不符（含未知字段），返回 `{"error":"invalid_request","message":...}`；`403` 自审、缺角色、跨站或 `totp_invalid`；`404` 不存在、过期或 ID 非法；`409` 状态不允许；`429` 超出频率限制。
- **Web 审批**：网关优先用 `consoleUrl`，其次用 `publicUrl`，生成 `/ui/?plan=<UUID>` 深链。通知和需要审批的 MCP 结果通过 `review_url` 返回链接。反向代理分开暴露 MCP 和控制台时，应显式设置两个公开 origin。
- **飞书 / Lark 卡片**：`approval.lark`（`domain`、`appId`、`appSecret`、`receiveIdType`、`receiveId`）配合账户中绑定的飞书 Open ID。卡片 JSON 2.0 只显示计划 ID、工具、影响、发起人、会签进度和过期时间，不含参数；表单带 6 位 TOTP 输入。网关用自建应用的 WebSocket 长连接收回调，不需要公网地址。结果原地更新同一张卡片。不配置就不启动。
- **CLI**：`airlock approval list | view | approve | reject | break-glass | resolve` 与 `airlock approval grant request | approve | revoke | list`，令牌只从环境变量读取。

### TOTP

审批人从账户完成 TOTP 绑定后，批准和破窗请求必须带 `totp`。RFC 6238（HMAC-SHA1、6 位、30 秒），允许前后各偏一步。同一审批人同一时间步的验证码只能用一次，多副本经 Redis 共享。失败返回 `403 totp_invalid`，审计记 `totp_rejected`（不记验证码）。

**重置他人账户**：管理员在控制台「用户」页可以重置其他用户的密码或 TOTP，每次都要输入**管理员自己**当前的 TOTP 验证码（`POST /admin/users/<用户名>/reset-password` 与 `reset-totp`，请求体 `{"totp":"123456"}`；验证码一次有效）。验证码缺失或错误返回 403 `totp_invalid`，并记一条拒绝审计（`totp_rejected`）。这样仅凭泄露的会话 Cookie 或 API Token 无法重置审批人、接管其账户。这两个接口拒绝重置当前登录的账户（409）：管理员在「账户」页用旧密码修改自己的密码，丢失 TOTP 时用下面的 CLI 恢复。

**首个管理员的 setup token**：还没有管理员时，网关启动会生成一个 24 小时有效的一次性 token 写进日志，哈希存入审批库由所有副本共享（有效期内重启不会再生成）。打印它的副本已不在、日志已轮转或已过期时，执行 `airlock account setup-token` 生成新 token 并打印，旧 token 立即失效；先写审计（`account_setup_token`），已有管理员时拒绝执行。

**管理员恢复**：唯一的管理员忘记密码或丢失 TOTP 设备时，在能读取网关配置和审批库的机器上执行 `airlock account reset-password <用户名>`（打印临时密码，下次登录必须修改）或 `airlock account reset-totp <用户名>`（下次登录重新绑定）。两者都直接写审批库、立即结束该用户所有会话，并先写审计（`account_reset_password` / `account_reset_totp`，主体 `cli:$USER`），审计写入失败则不做任何修改。信任前提与 `setupToken` 相同：能访问服务器配置和数据库的人。SSO 用户的密码在身份提供方修改，服务账户不登录控制台。

### 限时提权窗口（JIT）

窗口只能为自己申请，主体就是认证后的申请人。入口有两个：控制台 JIT 页（任何 SSO 登录的 OIDC 用户，不需要 `approver` 角色，对应 `GET /access/options`、`POST /access`），以及 MCP 元工具 `gateway.access_options` / `gateway.request_access`（HTTP 模式下有写工具时出现，Token、证书、OIDC 身份的 Agent 都能为自己申请）。审批人不能再替别人开窗口。

可选值全部从现有配置推出，不新增配置项，服务端对每个请求重新校验：upstream 取主体可见的写工具所在的 upstream；资源作用域只在主体可见的写工具声明了非 `upstream` `scope` 时出现在选项的 `scopes` 字段下（否则窗口只按 upstream 划定范围，带作用域的申请被拒绝），主体受限时只能从账户或 `oidc.groups.*.scopes` 允许的值中选，不受限（为空或含 `"*"`）时可填合法名称（`namespace` 校验 RFC 1123），`paramLocks` 固定的值作为候选；时长 60 秒到 `approval.jitMaxSeconds`（默认 4 小时）。至少要选一个作用域或 upstream。

另一名持 `approver` 角色且审批范围覆盖窗口的审批人批准（TOTP 规则同上），申请人自己不能批准，待批准申请 10 分钟失效；申请人可随时撤回自己的窗口（`POST /access/{id}/revoke`），审批人可吊销其审批范围内的窗口。窗口内命中范围的写调用跳过逐条审批，但强制 `recordForensics`（未配置或写入失败即拒绝），审计带 `jit_grant`。窗口不放行策略拒绝，也不绕过两人以上会签。吊销或到期后立即恢复逐条审批，窗口内创建但未执行的计划需重新审批。

### 通知

`approval.notify[]` 支持通用 Webhook、飞书、钉钉、企微、Slack。事件：`approval_requested`、`break_glass`、`approved`、`rejected`、`expired`、`succeeded`、`failed`、`unknown`，每个渠道用 `events` 选择，默认只收 `approval_requested` 和 `break_glass`。过期每 30 秒扫描，多副本共享 SQL 存储时只通知一次。通知不含工具参数和执行结果。`secret` 加签：Webhook 用 `X-Airlock-Timestamp` + `X-Airlock-Signature: v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>`；飞书、钉钉按各自机器人加签规范；Slack 和企微不支持，配置 `secret` 报错。

### 存储

所有状态由一个 `storage` 块决定，三种模式：

| 存储配置 | 持久数据（计划与 JIT 窗口、用户与 API Token、工具审核、审计事件） | 共享计数（限流、调用计数、漂移标记、TOTP 防重放、假名盐、死循环记录、按需激活的工具、临时查询结果） | 副本数 |
|---|---|---|---|
| SQLite（默认） | SQLite 文件 `storage.path`，默认 `$XDG_STATE_HOME/airlock/airlock.db`（即 `~/.local/state/airlock/airlock.db`） | 进程内存 | 1 |
| `storage.postgres` 和 `storage.redis` | PostgreSQL（`storage.postgres.dsn`） | Redis（`storage.redis`） | 任意 |
| `storage.memory: true` | 进程内存，重启清空；没有用户账号（不能用 HTTP 模式），规则工具不经审核直接暴露 | 进程内存 | 1，仅开发 |

```yaml
storage:
  postgres:
    dsn: "${AIRLOCK_PLANS_DSN}"        # postgres://airlock@db:5432/airlock?sslmode=verify-full
    password: "${AIRLOCK_POSTGRES_PASSWORD}"  # 可选；设置后覆盖 DSN 里的密码，无需 URL 转义
    maxOpenConns: 25                # 连接池；以下均为默认值
    maxIdleConns: 5
    connMaxLifetimeSeconds: 1800
    connMaxIdleSeconds: 300
  redis:
    address: redis.airlock-data.svc.cluster.local:6379
    password: "${AIRLOCK_REDIS_PASSWORD}"
    tls: {}                         # caFile 默认沿用顶层 tls.caFile；另可配 certFile / keyFile（mTLS）
```

`storage.postgres.password` 单独引用密码：URL 形式的 DSN 会按 URL 规则编码，`key=value` 形式会加引号转义，所以随机生成的密码不需要手工转义（Helm 内置 PostgreSQL 就是这样注入的）。`postgres` 必须同时配置 `postgres` 和 `redis`；`sqlite` / `memory` 不允许出现二者，`postgres` 不允许 `path`，避免「以为共享其实各存一份」。Helm Chart 在副本数大于 1 或开启 HPA 时要求配置 PostgreSQL 和 Redis。

数据库结构由内置迁移器管理：`airlock_schema_migrations` 记录已应用的版本（从 v1 起），多副本同时启动时经 PostgreSQL advisory lock 串行迁移；数据库版本高于当前二进制时拒绝启动。已结束的计划与 JIT 窗口在过期 24 小时后由后台任务回收（请求路径不做删除）。`secretKey`（32 字节，base64 或 hex，可用 `openssl rand -base64 32` 生成）开启落盘加密：每条记录独立盐经 HKDF-SHA256 派生子密钥，AES-256-GCM 加密，计划 ID 作附加认证数据；配置密钥后，只读取加密的计划文档。TOTP 绑定始终需要配置密钥，已有明文 TOTP 密钥需由管理员重置后重新绑定。

## 出口

- 返回给模型的信封只有 `kind`、`tool`、`traceId`、`data`；脱敏计数、截断和注入标记只在发生时出现。结果按行数和字节限制首尾截断。
- 默认 `standard` 处理凭据、私钥、校验通过的身份证与银行卡，以及带有手机号语境的号码。它保留集群域名、IP、邮箱和 `trace_id` 等排障信息。`strict` 与 `maximum` 使用更低的置信度门槛，并对主机名、IP、邮箱进行会话假名化。
- 提示词注入启发式检测（指令覆盖、角色伪装、诱导调用工具、索取凭据及其 base64 形式）：命中时信封带 `injectionSuspected: true`，信号名只记入审计；策略义务 `blockPromptInjection: true` 时直接扣留结果。

### 出站脱敏配置

```yaml
egress:
  defaultProfile: standard
  pseudonymTtlSeconds: 3600
  maxDecodeDepth: 2
  entropy:
    minLength: 20
    minEffectiveBits: 64
    hexThreshold: 3.0
    base64Threshold: 4.5
  disabledRules: []
  allowlist:
    keys: [build_id, artifact_id]
    paths: ['$.metadata.uid', '$.items[*].metadata.uid']
    patterns: ['^CORP-DOC-[0-9]{6}$']
    stopwords: [example, placeholder]
  customRules:
    - id: corp.token
      infoType: CREDENTIAL_TOKEN
      pattern: '\bCORP-[0-9A-F]{16}\b'
      keywords: ['CORP-']
      confidence: 0.95
  profiles:
    standard:
      minConfidence: 0.75
      actions:
        corp.token: {kind: audit}
        CN_MOBILE: {kind: mask, keepHead: 3, keepTail: 4}
      pathActions:
        '$.metadata.annotations.internal-note': {kind: redact, tag: secret}
```

- 内置 Profile 上的动作配置覆盖对应默认动作。新增 Profile 由其 `actions` 定义。策略可以通过 `redactProfile` 选择 Profile，否则使用 `egress.defaultProfile`。
- `actions` 先按规则 ID 匹配，再按 `infoType` 匹配，最后使用 `"*"`。动作包括 `redact`、`mask`、`pseudonymize`、`hash`、`withhold` 和 `audit`。命中 `audit` 时保留文本并记录安全摘要。命中 `withhold` 时扣留整个响应。`pathActions` 可按 JSONPath 前缀或通配符对结构化字段强制执行动作。
- `allowlist.keys` 按规范化标识符匹配。`paths` 支持 JSONPath 前缀和 `*` 通配符。`patterns` 使用 Go RE2，可用 `^…$` 限定整个值。自定义规则也可配置自己的 `allowlist`。`keywords` 为预过滤提示，设置时，所有可能的正则命中都应包含至少一个提示词。
- `maxDecodeDepth` 支持 1 或 2。流式脱敏至少保留 1 KiB 前瞻，单段无法安全切分且达到 16 KiB 时扣留该流。
- 管理台的「检测规则」读取当前运行时的规则库，显示内置和自定义规则的来源以及 `disabledRules` 决定的启用状态。规则启用后，命中仍由所选 Profile 的置信度与动作配置决定。在列表切换规则会更新配置草稿中的 `disabledRules`。保存脱敏配置后，列表仍显示当前运行时状态，列表随同步事件更新，无需定时请求。页面显示已保存版本、本副本生效版本和同步错误。编辑器保存时提交读取的配置版本，版本过期返回 409 并保留草稿。`GET /admin/governance/egress` 返回 `{config, version}`，`PUT` 提交相同结构，其中 `version` 是读取草稿基线时的版本。
- 管理员可在出站脱敏面板编辑 JSON 草稿并预览。预览接口 `POST /admin/governance/egress/preview` 接受 `text`、可选的 `profile` 和完整的可选 `draft`，返回 `scrubbed`、`changed` 和 `report`。命中范围使用 UTF-8 字节偏移。复杂结构用源标量范围或路径定位。规则计数进入审计日志，OTel 指标 `airlock.dlp.findings` 按规则、信息类型和动作计数。

## 审计与可观测

- JSONL 默认写入配置目录下的 `audit.jsonl`，可启用 `audit.stderr`。事件记录参数数量和状态，不记原始参数和结果。默认写入失败即扣留结果；`audit.failure: warn` 改为放行并告警。
- `audit.hashChain` 防篡改链；`forensicsFile` + `forensicsPublicKeyFile` 用 HPKE（ML-KEM-768 + X25519）加密取证，网关只持公钥；ClickHouse、Syslog 外送；`logFile` 让日志同时写 stderr 和文件；`audit.flightRecorder` 在慢调用或异常结束时落盘运行轨迹。
- 日志只写 stderr：终端上默认彩色文本（`NO_COLOR` 去色），非终端自动 JSON；`--log-format=auto|text|json` 或 `AIRLOCK_LOG_FORMAT` 强制格式，`logFile` 始终 JSON。
- `telemetry` 默认 `false`（关闭）；设为 `true` 且同时配置了 `OTEL_EXPORTER_OTLP_ENDPOINT`（或 `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` / `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`）时才会启用 OTLP HTTP 指标和追踪推送，避免未配置 Collector 时向 `localhost:4318` 报错。`metrics: {listen, token}` 在独立端口提供 Prometheus `/metrics`。
- 用 `GOEXPERIMENT=runtimesecret` 构建时，凭据签发在 `runtime/secret.Do` 中执行，返回后擦除用过的栈和寄存器。

## 共享状态

配置 `storage.postgres` 和 `storage.redis` 时，Redis 承载四维限流、会话假名盐、TOTP 已用记录、死循环计数、按需激活的工具、临时查询结果和描述漂移标记；`sqlite` 时这些都在进程内存。任一副本发现漂移，所有副本立即暂停该 upstream；批准新版本后恢复，或复核后调用 `POST /admin/upstreams/{upstream}/resume`。

## 共享 Agent 审批

在控制台「账户管理」中创建 `kind: service` 的服务账户，例如 `multica-agent`，明确授权上游工具角色及资源作用域。服务账户只可调用与其角色显式匹配的导出工具。对于 Kubernetes 命名空间隔离，导出规则还需配置 `scope: namespace`。

管理员在服务账户行点击「签发令牌」，把一次性展示的令牌配置到 Multica 的 MCP HTTP 请求头。服务账户不能登录控制台、管理网关、审批或使用 JIT，写调用始终生成审批计划。配置控制台 URL 后，MCP 计划结果会返回 `review_url`：

```yaml
consoleUrl: https://airlock.example
```

审批人登录 Airlock 后打开链接，按计划的资源作用域、角色及会签要求输入自己的 TOTP。获批的服务账户计划自动执行，网关定期拾取仍处于已批准状态的计划。Agent 用 `gateway.plan_status` 查看结果。普通用户继续遵循原有 `autoExecute` 和 `alwaysReviewSubjects` 设置。

## 管理控制台（`serve --ui`）

默认不提供 Web 界面。`--ui` 在 HTTP 模式下挂载 `/ui`；不开启时 `/ui` 返回 404。

控制台源码在 `web/`（React 19 + TypeScript + Vite，Node.js 26.15.0 以上），`make build` / `make ui-build` 把它编译到 `internal/ingress/ui/dist` 并嵌入二进制。编译产物不进版本库；没有嵌入控制台的二进制会对 `/ui/` 返回 `503 console_not_built`。`/ui/assets/` 下的文件名带内容哈希，按 `immutable` 长期缓存，其他响应一律 `no-store`。开发时在 `web/` 里运行 `npm run dev`，它会把 API 请求代理到 `127.0.0.1:8080`。

导航按账户角色显示：审批中心需要 `approver` 或 `break-glass`，工具审核与 JIT 审批需要 `approver`，运行观测、审计和配置概览对 `admin` 和 `auditor` 开放（`auditor` 只读），YAML 生成和用户管理需要 `admin`；JIT 申请和个人中心对所有人开放。会话失效时只重新检查一次，不会循环弹窗；会话确认前显示启动页，不会闪出未登录内容。

- **审批中心**：计划统计、按状态筛选与搜索，详情抽屉含影响、会签进度、Dry Run 差异、时间线和 6 位 TOTP 表单；持有 `break-glass` 的审批人可以填理由加 TOTP 紧急放行；执行结果未知的计划可由审批人对账（`succeeded` / `failed` 加 `executionId`）。提交期间按钮锁定，防止重复提交。`?plan=<id>` 深链直接打开计划。
- **JIT 窗口**：为自己申请（按可用的 upstream 和资源作用域划定范围，时长选项按 `approval.jitMaxSeconds` 生成）、查看与撤回自己的窗口；审批人看到申请理由、时长和到期时间后批准或吊销。
- **运行观测**：「同步配置」按钮调用 `POST /admin/sync`，返回 `202 Accepted` 后由副本后台处理。自动化可用 `?wait=true` 等待接收请求的副本，成功返回配置版本，失败返回 `422`。运行观测显示已同步副本数、每个副本的状态及同步错误。状态流同时推送上游健康、熔断、漂移暂停和脱敏 stderr。stderr 按 `seq` 追加，跳过的行显示为缺口，最多保留 500 行。
- **审计检索**：`GET /admin/audit?traceId=&tool=&subject=&outcome=&planId=&limit=`，返回最新的匹配事件（默认 100 条、最多 500 条）。审计事件同时写入存储库的 `airlock_audit` 表并从中检索，多副本共用 PostgreSQL 时任一副本都能查到全部事件；保留 `audit.retentionDays` 天（默认 90），每小时清理一次（`memory` 模式下随进程清空）。
- **上游配置与运行治理**：管理员可以安装和维护动态上游，并调整出站脱敏、限流、通知、自定义策略和协议扩展。审计员可查看配置和治理数据。静态上游与插件通过配置文件维护。

安全约束：

- 控制台通过登录会话调用管理 API，服务端按账户角色校验权限。
- 响应带严格 CSP（`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'`）、`X-Frame-Options: DENY`、`nosniff`、`no-store`；编译产物里不能有内联脚本和样式，也不能引用外部来源（由 `TestUIBuildSelfContained` 保证）；`web/src` 里不能出现 `dangerouslySetInnerHTML`、`innerHTML`、`eval`、`localStorage`、`document.cookie`（由 `TestUISourceAvoidsDangerousSinks` 保证）。写接口一律经过 `http.CrossOriginProtection`。
- **SSO 登录**（示例：[OIDC 配置](../examples/oidc-console.yaml)）：配置 `oidc.ui`（`clientId`，可选 `clientSecret` 和 `scopes`）后启用。网关作为 BFF 走 Authorization Code + PKCE（S256，带 `state`、`nonce`），校验 `id_token` 后把 access token 放进 AES-256-GCM 加密的 `HttpOnly; SameSite=Strict` Cookie（HTTPS 时 `Secure`，不超过 Token 的 `exp`）；浏览器脚本读不到 Token，`GET /ui/auth/me` 返回身份和会话状态，已登录会话同时返回 `systemRoles` 和 `roles`。每个请求用 Cookie 中的 Token 重新走与 Bearer 相同的验签和角色过滤；Cookie 只对 `/approvals`、`/grants`、`/exports`、`/access`、`/account`、`/admin` 生效，`/mcp` 不接受。IdP 须签发 JWT access token，`aud` 含 `oidc.audience`，审批和管理需带 `approver` / `admin` 角色（为自己申请 JIT 窗口不需要）；回调地址仅 localhost 允许 http。回调地址从 `consoleUrl` 或 `publicUrl` 派生，会话密钥从 `secretKey` 派生。


## 工具目录与治理接口

`GET /tools` 列出可见工具与运行状态，控制台从「工具目录」查看。动态能力发现、审批与快照导入导出通过 `/admin/tools/*`、`/admin/resources/*`、`/admin/prompts/*` 或 `airlock tools` CLI 管理。
动态上游由 `/admin/upstreams` 管理，治理配置由 `/admin/governance` 管理。管理员写操作需要 TOTP 和写前审计；审计员可以只读访问这两个配置域。具体请求和响应见 [OpenAPI 契约](../api/openapi.yaml)。

动态配置存入数据库并叠加到静态配置，同名静态上游优先。容器型上游需要 [独立 Runner](../deploy/README.md#容器型-mcp-与-runner)。审计策略、监听与认证、存储、签名公钥和主密钥通过静态配置或部署 Secret 管理。

## 插件

Upstream 插件、Pack 和进程外 gRPC Hook 的安装、签名与 CLI 见 [plugins.md](plugins.md)。`plugins.publicKeyFile`（Ed25519 PEM 或 ML-DSA-65）配合 `plugins.requireSignature: true` 时，安装、校验和启动都要求 `plugin.sig` 有效。

## 容器执行器

`runtime.endpoint` 指向独立运行的 Airlock Runner，`runtime.token` 引用 `AIRLOCK_RUNNER_TOKEN`。使用 HTTPS 时可通过 `runtime.tls` 指定 CA 或客户端证书。
容器型上游设置 `transport: stdio` 和 `container.image`，可用 `container.args` 传入参数，并用 `container.network`、`memoryMb`、`cpus` 和 `pidsLimit` 约束运行环境。设置 `container.port` 后，Runner 转发到 MCP 容器的 HTTP 端口。

## 初始化与 IAM 变更签名

- **`airlock init`**：`--profile standalone|ha`、`--upstream name=url`（可重复）、`--dir`、`--offline`、`--force`。它会写出以下文件，生成后按 `.env.example` 填写并加载环境变量，再用 `airlock check -c <dir>/airlock.yaml` 校验：
  - `airlock.yaml`、`upstreams.yaml`、`exports.yaml`、`.env.example`（列出要填写的变量）。
  - 每个上游一条只读规则：能连上时列出声明为只读的工具名，连不上时写一个占位名，修改之前不会暴露任何工具。
  - 写规则只以注释示例给出。
  - `ha` 档还会在 `certs/` 下生成开发用的 CA 和客户端证书（私钥 0600）。上线前请换成自己的 CA，并把 `ca.key` 移出主机。
  
  已有文件时不会覆盖，除非加 `--force`。默认不预置访问角色，需由管理员在控制台或 YAML 中显式创建。
- **工具目录与变更签名**：
  - 高危 IAM 变更（新建/修改/删除账户、签发服务账户令牌、修改已绑定账户的动态角色）及高危目录变更（批准指纹并激活工具、修改 `active` 工具安全敏感字段、新增/修改 `Variant`、`snapshot import --approve`）返回 `428 signature_required` 并生成一次性挑战 ID；操作员须在网关主机执行 `airlock sign --id <chg_...>` 核对域、变更摘要与负载哈希并取得签名后提交。默认使用由 `secretKey` 派生的 HMAC 密钥；也可通过 `airlock sign keygen` 生成 Ed25519 密钥对并在配置中设置 `signPublicKey`（32 字节 hex 或 base64 公钥），签名时传入 `--key-file`。未配置任何签名密钥时默认 fail-closed（返回 `503 signature_unavailable`）。
  - 日常审批（写计划、JIT 窗口）与应急止血操作（禁用工具、拒绝待审、删除 `Variant`）使用 6 位 TOTP 验证码。

## 运维命令

常用运维入口如下。完整参数可以运行 `airlock <子命令> --help` 查看。插件命令见 [插件指南](plugins.md)。

- `serve`（默认入口，支持 `--ui`、`--seed-file`）、`runner`（独立容器执行面，见[容器执行器](#容器执行器)）与 `stdio-bridge -- <command> [args...]`（将本地 stdio MCP 服务桥接为 Streamable HTTP）。
- `check`：一次检查配置、环境变量、凭据签发、策略编译与 `*_test.rego`、下游连通性与固定指纹、存储（SQLite / PostgreSQL 可连且已迁移、Redis 可达）、工具审核（已批准与待审核数量），以及审计、日志和取证路径是否可写；每个失败项附修复建议，有失败时非零退出，`--json` 供 CI 使用。
- `status`：调用 `GET /admin/status`，并行探测每个下游（MCP ping，3 秒超时），列出健康、熔断状态（`closed` / `open` / `half_open`）、漂移暂停、已锁定工具数、配置 / 策略版本、工具审核计数和 stdio stderr 尾部。
- `config import`（`-f/--file`）：向控制面数据库导入引导种子包（`--seed-file` 格式）。
- `tools`（`list` / `show` / `approve` / `disable` / `reject` / `snapshot export` / `snapshot import`）：查看、审核、禁用与迁移统一工具目录。
- `policy`：`airlock policy test [dir...]`（或 `make policy-test`）运行内置和自定义 Rego 测试，`shadow`（`--candidate`、`--input`）对比候选策略，Bundle 签名与发布见 `airlock policy build --help`、`airlock policy serve --help` 与 `mldsa-keygen`。
- `audit`：`audit query` 按 `--trace`、`--tool`、`--subject`、`--outcome`、`--plan`、`--since` / `--until` 筛选，普通和 Hash 链格式都能读（只读不校验链）；校验用 `audit verify`，取证密钥生成与离线解密用 `audit keygen` 与 `audit decrypt <forensics.jsonl> [trace-id] --private-key`。
- `account`（`setup-token` / `reset-password` / `reset-totp`）与 `sign`（`--id` / `keygen`）：见[TOTP](#totp)与工具目录/变更签名。
### 配置同步与重启

SIGHUP、配置文件变化、数据库治理变更、`POST /admin/sync` 和已验签的远程策略 Bundle 都进入同一后台协调器。网关先校验配置来源、编译策略并构建运行时，再原子切换。失败时继续使用上一代，并按 2、5、15、30 秒的间隔重试。旧连接在成功切换后经过宽限期关闭。网关监听配置所在目录的文件系统事件，收到事件后读取配置文件并校验内容 SHA-256。内容变化会触发整份配置的校验和重建。仅修改时间戳不会触发同步，Kubernetes ConfigMap 的符号链接切换会触发内容检查。

字段级规则见[配置字段登记表](../internal/controlplane/testdata/config_fields.golden)。`reload:"hot"` 标记可热重载字段，其他字段默认需要重启。`source:"db"` 授权数据库 overlay，其余字段只能从文件设置。子字段继承父字段的重载和来源规则，`*` 表示 map 键或列表元素。开发者新增或调整字段时应明确 `reload`、`source` 与 `audit`，并运行 `go test ./internal/controlplane -run TestConfigFieldsGolden -update` 更新登记表，随代码评审。

| 类别 | 字段 |
|---|---|
| 文件和数据库可热重载 | `roles`、`upstreams`、`tools`、`resources`、`prompts`、`rules`、`limits`、`egress`、`agent.calls.composites`、`a2a.agents`、`llm.routes` |
| 仅文件可热重载 | `upstreamsFile`、`exportsFile`、`assetsFile`、`a2a` 和 `llm` 的静态启停及其余设置 |
| 仅文件可热重载，并记录安全事件 | `policy.guardrails`、`approval.defaultRequireApproval` |
| 需要重启 | 监听、认证、存储、审计、插件、指标、`agent` 下其余设置，以及策略信任锚和 Lark 凭据等字段 |

策略目录内容和已验签 Bundle 内容可热重载；目录位置、Bundle URL 和验签公钥需要重启。护栏或默认审批的有效开关改变时会轮换策略版本。已批准但未执行的旧计划需要按新策略重新生成和审批。收紧可以通过热重载快速生效；放宽也应通过 GitOps PR 评审及统一发布，减少副本持有不同安全设置的时间。

使用内置发布端时，启动 `airlock policy serve` 时设置 `--notify-url`（或 `AIRLOCK_BUNDLE_NOTIFY_URL`），并通过 `AIRLOCK_ADMIN_TOKEN` 提供网关管理令牌。此后发布端监听策略目录，签名后的 Bundle 及分离签名可下载时自动调用 `POST /admin/sync`。Helm 可设置 `controlPlane.notify.url` 和 `controlPlane.notify.existingSecret`。使用自定义 CA 时，命令行可设置 `--notify-ca-file`。共享存储部署通过同步代号通知其他副本。网关启动时拉取初始 Bundle，之后在发布通知、手动管理同步或 SIGHUP 时拉取。升级时从配置中移除 `policy.pollSeconds`。

在 CI 中使用 `airlock config check -c airlock.yaml --against baseline.yaml --output json`。基线使用主分支对应配置，且相对文件在两份配置各自的目录解析。退出码 `0` 表示通过，`1` 表示校验失败，`2` 表示有需要重启的字段，应走滚动发布。预检加载本地配置与辅助文件并编译本地策略。集群中的数据库记录、远程策略和上游连通性由运行时或 `airlock check` 校验。Helm Deployment 的 `checksum/config` 注解会在 Helm 配置变更时触发滚动重启，信任锚变更可以随版本灰度与回滚。

通过 `--against-gateway https://管理监听地址` 可读取当前副本生效配置作基线。使用 `AIRLOCK_ADMIN_TOKEN`，自签 CA 可配 `--ca-file`。接口仅挂载到独立 `adminListen`，读取需要管理员权限并写入 `config_effective_read` 审计。响应标记数据库覆盖的字段，并在服务端遮蔽凭据；双方都配置的凭据引用在 CLI 结果中列为 `unverifiedSecrets`，可通过两份原始配置文件比较其引用。

每次重载记录 `config.generation_applied` 或 `config.generation_rejected`，包含触发来源、代号、来源修订号、文件哈希和脱敏字段差异。护栏及默认审批开关变更额外写入 `config.security_changed`，发出 WARN 和告警。`/admin/status` 展示生效安全开关，运行观测列出各副本代号和收敛情况。

| Prometheus 指标 | 含义 |
|---|---|
| `airlock_config_reload_last_successful` | 最近一次尝试成功为 1，失败或拒绝为 0 |
| `airlock_config_reload_last_success_timestamp` | 最近成功生效的 Unix 秒 |
| `airlock_config_reload_total` | 按结果和触发来源计数 |
| `airlock_config_generation_info` | 当前代号与策略版本，值为 1 |
| `airlock_config_security_changes_total` | 按登记表中的安全字段计数 |

配置 `metrics.enabled` 和 `metrics.prometheusRule.enabled` 可启用 [Helm 告警规则](../charts/templates/prometheusrule.yaml)。默认告警条件为重载持续失败 5 分钟、同一部署持有多个代号 10 分钟，以及安全字段变更。

## 部署

Helm Chart 用 `profile` 选择两档预设：

| | `ha`（默认） | `standalone` |
|---|---|---|
| 副本 | `replicaCount`（默认 2），可开 HPA；多副本时自动生成 PDB 和按节点分散的 `topologySpreadConstraints` | 固定 1 个，`Recreate` 更新，不生成 PDB |
| 存储 | PostgreSQL + Redis（外部，或 `postgresql.enabled` / `redis.enabled` 内置） | SQLite，放在 `<release>-data` PVC（`standalone.persistence`）上 |
| 密钥 | `existingSecret` 提供 | Chart 首次安装时生成 `<release>-keys`（`helm.sh/resource-policy: keep`，升级和卸载都保留） |
| 到 MCP 的 mTLS | `mtls.enabled: auto` 时开启，挂载 `mtls.trustSecret` / `mtls.clientSecret` | 默认关闭 |
| 内置配置 | [files/airlock-ha.yaml](../charts/files/airlock-ha.yaml) | [files/airlock-standalone.yaml](../charts/files/airlock-standalone.yaml) |

`config.airlock.yaml` 留空时使用该档的内置文件；也可以写完整的配置覆盖它。Chart 在渲染时会拒绝不安全的组合：多副本却不是 `postgres`、`standalone` 开 HPA 或内置数据库、启用内置 PostgreSQL 但配置没有引用 `${AIRLOCK_PLANS_DSN}` 和 `${AIRLOCK_POSTGRES_PASSWORD}`。其他默认行为：

- **ServiceAccount**：默认创建（`serviceAccount.create`），不挂载 Token。
- **控制台**：`ui.enabled` 控制是否加 `--ui`。
- **探针**：`startupProbe` 和 `readinessProbe` 都查 `/readyz`。
- **停机**：`preStop` 先等待 `preStopSleepSeconds`，再在 `terminationGracePeriodSeconds` 内退出。
- **入站 NetworkPolicy**：命名空间列表为空时谁都不放行，而不是全部放行。
- **出站 NetworkPolicy**：`networkPolicy.egress.enabled` 打开后，只放行 DNS、内置数据存储和 `egress.rules`。
- **Ingress**：除 `/mcp` 外，还放行 `/.well-known/oauth-protected-resource`、`/.well-known/oauth-authorization-server` 和 `/oauth/`。
- **内置 Redis**：密码写进私有卷上的配置文件，不出现在命令行；只允许 TLS 1.2 以上，设置 `maxmemory` 并使用 `noeviction`。

安装、初始化和升级见 [部署指南](../deploy/README.md)。

### Agent 调用设置

`agent` 分组按调用阶段控制面向 Agent 的行为，各项独立开关，省略时全部关闭：工具全部列出、结果原样返回、循环保护使用 `limits.repeatFailureLimit` 的简单计数。

```yaml
agent:
  discovery:                  # 工具如何出现在 tools/list
    mode: full                # full（默认，全部列出）| search（按需发现）
    alwaysList: []            # 仅 search：常驻列表的工具名 glob
    maxResults: 8             # 仅 search：搜索默认返回条数，1–25
    compactDescriptions: false  # 精简列表中的工具描述和 Schema（去掉 examples、截断长描述）
  responses:                  # 结果如何返回
    maxResponseBytes: 1052672 # 结果 JSON 信封上限（含元数据），省略或为 0 时默认 1 MiB + 4 KiB
    largeResults:
      mode: inline            # inline（默认，原样返回）| artifact
      thresholdBytes: 6144    # 仅 artifact：超过即返回 artifact_id，1024–1048576
  calls:                      # 调用如何执行
    loopGuard: false          # 另外识别 A/B 来回失败；阈值沿用 limits.repeatFailureLimit
    composites: []            # 复合工具，见下文
```

- `discovery.mode` 怎么选：可见工具少（几个到几十个）用 `full`，模型可以直接调用；工具很多时用 `search`，把常用工具放进 `alwaysList` 以省掉一轮搜索。
- `responses.largeResults.mode: artifact` 时注册 `read_artifact`，模型按 `artifact_id`、JSON Pointer 和偏移分页读取临时结果。读取说明通过 MCP 初始化的 Server `instructions` 下发一次，不再追加到每个业务工具描述中，搜索 `read_artifact` 不会召回无关工具。
- 工具级的 `aliases`、`keywords`、`contextArgs` 始终生效，不依赖任何开关。
- `calls.composites` 随配置热加载；`agent` 下其余各项变更需要重启，热加载会提示。

常驻工具示例：

```yaml
agent:
  discovery:
    mode: search
    alwaysList:
      - "k8s.pods_list*"
      - "k8s.pods_get"
```

最小只读导出配置写入 `seed.yaml`（或在控制台「工具目录」直接审核暴露）：

```yaml
tools:
  - upstream: k8s
    downstream: pods_get
    exposedName: k8s.pods_get
    access: read
```

需要合并多步调用时，在 `agent.calls.composites` 中声明复合工具。

```yaml
# airlock.yaml，合并到现有配置
agent:
  calls:
    composites:
      - name: gateway.composite.pod_diagnosis
        description: 获取 Pod 状态、事件和日志
        inputSchema:
          type: object
          properties:
            namespace:
              type: string
            pod:
              type: string
          required:
            - namespace
            - pod
          additionalProperties: false
        steps:
          - id: pod
            tool: k8s.pod_get
            arguments:
              namespace:
                $ref: /input/namespace
              name:
                $ref: /input/pod
          - id: events
            tool: k8s.events_list
            dependsOn:
              - pod
            arguments:
              namespace:
                $ref: /input/namespace
              pod:
                $ref: /input/pod
          - id: logs
            tool: k8s.pods_log
            dependsOn:
              - pod
            arguments:
              namespace:
                $ref: /input/namespace
              name:
                $ref: /input/pod
        output:
          pod:
            $ref: /steps/pod/data
          events:
            $ref: /steps/events/data
          logs:
            $ref: /steps/logs/data
```

步骤工具名和参数必须对应已批准的下游 Schema。
复合工具必须以 `gateway.composite.` 开头，最多 32 个只读步骤。
模板使用仅含 `$ref` 的对象表示引用，支持 `/input` 和已声明依赖的
`/steps/<id>` JSON Pointer。步骤的出口信封保留元数据，JSON 类型的
`data` 会解析为对象或数组，便于后续步骤引用。
独立步骤最多四个并行，依赖完成即可调度；失败会取消剩余步骤。
每个子调用经过完整鉴权、参数校验、策略、审计和出口治理。
聚合结果再次进行出口治理；各步骤没有事务回滚需求，因为只允许读操作。

搜索别名和关键词可加到单个工具或导出规则中。

```yaml
aliases:
  - "Pod 日志"
  - "容器日志"
keywords:
  - "container logs"
  - "排查"
```

`aliases` 和 `keywords` 用于中英文词项召回，精确工具名和别名优先。
搜索先计算候选排名，再对候选鉴权，收满 Top-K 后停止。
命中工具在稳定会话内激活，后续列表按当前权限过滤后分页。
激活最多保留 128 个工具，30 分钟过期。
只对公开 Schema 移除示例并把描述限制为 512 个 Unicode 字符，校验约束继续保留。

当上游 Schema 声明了对应字段时，可以从可信调用者上下文注入参数。

```yaml
contextArgs:
  tenant_id: tenant
  user_id: subject
```

`contextArgs` 支持可信 `tenant` 和 `subject`。
目标字段必须由原始 Schema 声明，不能与参数锁和路由字段冲突。
上下文隐藏支持顶层对象字段；带根级引用、组合或依赖约束的 Schema 会在加载时被拒绝，
以确保公开 Schema 与注入后的校验契约一致。
网关从公开 Schema 隐藏它们，在完整参数校验前注入。
调用者显式传入隐藏字段时会收到纠错提示。
凭据继续通过连接器租约注入。

完整 JSON 在内联预算内通过 `delivery: "inline"` 返回，`data` 是原生 JSON 值。
内联预算按序列化后的 `data` 计算。内联响应和 artifact 响应的 JSON 信封受 `agent.responses.maxResponseBytes` 限制，包含响应元数据。默认 1052672 字节（1 MiB + 4 KiB），显式设置的非零值至少为 1024 字节。
在 artifact 模式下，超出内联预算或转存阈值的完整脱敏结果以 `delivery: "artifact"` 和 `artifact_id` 返回。
信封还附带 `next_step`（简短读取提示）和 `structure`（结构摘要）：`type` 为根类型，`total` 为根数组长度或纯文本字符数，
`keys` 为根对象的顶层字段（最多 32 个），`arrays` 列出经对象可达的数组 Pointer 及元素数（按元素数降序，最多 16 个）。
列表有截断时 `truncated` 为 `true`。两者都受 `maxResponseBytes` 约束，超出时先逐步裁剪摘要列表，再省略。
完整 JSON 超出策略硬限制、无法检查或无法交付时返回工具错误。
`read_artifact` 的 `operation` 支持 `read`（默认，读取字段、按条目分页或按字符分页文本）、`count`（只返回 JSON Pointer 所选数组的 `total`）
和 `inspect`（返回所选值的 `structure` 摘要）。Pointer 不存在、计数目标不是数组或读取值超出预算时，错误 `hint` 会列出实际存在的数组 Pointer、顶层字段或下一级 Pointer。
通过以下工具读取临时结果：

```json
{"name":"read_artifact","arguments":{"artifact_id":"返回的 ID","pointer":"/items","operation":"count"}}
```

JSON 检查上限为 1 MiB。临时结果有效期为 5 分钟，每条存储记录（含元数据）另有 1 MiB 上限。
读取时重新检查调用者、会话、策略与目录版本，并用原工具参数走当前完整策略管道；
授权检查使用占位结果，避免再次调用下游。
查询的 JSON 信封（含元数据）上限为 6 KiB。数组页默认 10 条、最多 100 条，会按预算自动缩小，有后续数据时通过 next_offset 返回下一页偏移。单项超出预算时可通过 Pointer 读取条目的子字段。
纯文本（根为文本，或所选字段超出预算、显式传入 `offset`/`limit`）按完整 UTF-8 字符分页：未传 `limit` 时在 6 KiB 预算内（含 JSON 转义）尽量填满，传入 `limit` 时作为字符数上限。
`total` 为总字符数，`next_offset` 为下一页偏移；读取日志尾部可直接使用 `offset = total - N`。
使用 SQLite 时使用有界内存，`postgres` 时存入 Redis；
Redis 每个会话最多保留八份临时结果。具备分块索引的数组按页读取，计数只读取索引。
传输层分别用 `airlock.mcp.http.response.bytes` 和 `airlock.mcp.stdio.message.bytes` 记录写出的响应体和消息字节数，包含协议分帧。
在 artifact 模式下，HTTP 客户端须在工具调用和 `read_artifact` 中发送同一个 `X-Airlock-Session`。握手版客户端也可以回传初始化时由 Airlock 签发的 `Mcp-Session-Id`。会话按已认证主体隔离。单机使用本地内存，HA 使用 Redis 共享临时结果，后续请求可以由任意副本处理。
没有稳定会话且需要转存时返回工具错误。
stdio 使用连接会话。会话结束或结果过期后，可重新初始化并执行原查询。

优化模式默认在连续两次相同失败后拦截第三次调用；
显式的 `limits.repeatFailureLimit` 优先。
连续失败的 A/B/A/B 震荡会在再次调用 A 时拦截。
成功调用重置失败序列，改参和过期允许恢复，取消与限流不计入失败。
只读工具可按需设置缓存时间，单位为秒。

```yaml
cacheSeconds: 5
```

缓存继续沿用 `cacheSeconds` 和原有隔离键，等待者取消仅结束自己的等待。

指标包括 `airlock.agent.requests`、`airlock.agent.duration`、
`airlock.read_cache.requests`、`airlock.loop.blocked` 和 `airlock.response.bytes`。
Agent 请求和复合步骤使用 `source` 区分；缓存事件使用 `outcome` 区分。
响应字节的 `original` 阶段为既有出口治理后的数据，
`returned` 为内联数据或结果引用。
日志记录哈希会话标识、工具名、结果和耗时，不记录参数或响应内容。

原始下游响应与既有出口预算处理后的字节对照由
`airlock.egress.response.bytes` 的 `raw` 和 `returned` 阶段记录。

## 业务角色与控制台角色

在主配置 `airlock.yaml` 的顶层定义业务角色，也可以在控制台「角色管理」中创建动态角色。静态配置优先于同名动态角色。启用的角色按权限条目授予 MCP 工具、资源、提示词、LLM 路由和 A2A 代理权限。用户和服务账户需要持有至少一个匹配的业务角色才能查看或调用能力。

```yaml
roles:
  k8s-readonly:
    enabled: true
    description: Kubernetes 只读排障
    permissions:
      - kind: tool
        upstreams: [k8s]
        access: [read]
        match: [pods_list, "k8s.nodes_*"]
        exclude: ["*secret*"]
  sre:
    enabled: true
    permissions:
      - {kind: a2a, match: [ops]}
      - {kind: llm, match: [smart]}
```

- 角色名称为 1–64 个小写字母、数字或短横线，以字母或数字开头。
- `systemRoles` 只授予用户账户，支持 `admin`、`auditor`、`approver` 和 `break-glass`。账户的 `roles` 引用业务角色，OIDC 群组也使用这两个独立字段。直接通过 Stdio 调用时，在 `stdio.roles` 中指定本地身份的业务角色。
- 单条权限内，`kind`、`upstreams`、`access` 和名称模式必须同时匹配。省略 `upstreams` 或 `access` 表示该维度不限。`match` 至少填写一项，命中任一 `exclude` 时此条权限失效。多条权限满足其一即可授权。
- 模式使用 Go `path.Match` 语法，可匹配 MCP 暴露名或下游原始名。LLM 按逻辑路由名匹配，A2A 按代理名匹配。多后端工具和 LLM 路由要求同一角色覆盖全部可选后端，LLM 也可直接用逻辑路由名覆盖整条路由。通配符 `*` 不跨越 `/`。
- 部署动态上游后，在角色管理按上游和能力名称预览授权，再将该角色分配给账户。工具版本审批决定哪些工具可暴露，角色权限决定哪些账户可使用已暴露能力。
- 升级旧配置时，将工具、资源、提示词、暴露规则、LLM 路由和 A2A 代理里的 `roles` 改为顶层角色定义。账户数据和 `oidc.groups` 中的管理角色迁入 `systemRoles` 后再启用新版；原有账户角色数据不会自动迁移。Rego 使用 `input.systemRoles` 检查管理角色，`input.roles` 检查业务角色。

## 模块化多协议网关（`a2a` 与 `llm`）

`a2a` 与 `llm` 均为可选独立协议层，未开启 `enabled: true` 时不挂载任何路由也不产生运行时开销，需要重启生效。

### A2A 协议网关（`a2a`）

网关通过 `GET /.well-known/agent-card.json` 提供按角色和租户裁剪的 Agent Card。JSON-RPC 客户端使用 Card 中的 `/a2a/{agent}` 接口，并发送 `A2A-Version: 1.0`。只有一个可见代理时，客户端也可使用 `/a2a`。

支持 `SendMessage`、`SendStreamingMessage`、`GetTask`、`CancelTask` 和 `SubscribeToTask`。共享下游凭据模式下，`ListTasks` 返回不支持操作，避免列出其他调用者的任务。下游必须在其 Agent Card 中声明同源的 A2A 1.0 JSON-RPC 地址。网关校验 Card 指纹，审批待处理的请求以 `TASK_STATE_INPUT_REQUIRED` 和 `metadata.airlock.planId` 返回。旧版 Card 路径、方法名和版本均已移除。配置了 `pinnedCardHash` 的部署需用新版 Agent Card 的完整规范化 JSON 重新计算 SHA-256 指纹。

```yaml
publicUrl: https://airlock.example
a2a:
  maxHops: 4
  cardPollSeconds: 60
  agents:
    ops:
      endpoint: https://ops-agent.internal:8443
      secretRef: vault:a2a/ops#token
      access: write
      approval: true
      pinnedCardHash: "<sha256-hex>"
      timeoutSeconds: 30
```

### LLM 路由与流式脱敏代理（`llm`）

兼容 OpenAI（`GET /v1/models`、`POST /v1/chat/completions`、`POST /v1/responses`）与 Anthropic（`POST /v1/messages`），支持多 Provider 优先级/权重路由、熔断故障转移、RPM/TPM 配额、OPA 密级/污点路由以及跨 SSE 帧滑动窗口脱敏与提示词注入阻断：

```yaml
llm:
  enabled: true
  defaultRedactProfile: strict
  pseudonymize: false
  quotas:
    rpmPerPrincipal: 60
    tokensPerMinutePrincipal: 100000
    tokensPerMinuteTenant: 1000000
  providers:
    openai-public:
      kind: openai # openai | anthropic | gemini | openai_compat
      baseUrl: https://api.openai.com
      secretRef: env:openai_key
      sensitivity: public # public | internal | confidential | restricted
      timeoutSeconds: 60
      maxFailures: 5
      cooldownSeconds: 30
    internal-vllm:
      kind: openai_compat
      baseUrl: https://vllm.internal:8443
      secretRef: env:vllm_key
      sensitivity: internal
  routes:
    smart-default:
      targets:
        - provider: openai-public
          model: gpt-4o
          priority: 1
          weight: 100
        - provider: internal-vllm
          model: llama-3.3-70b
          priority: 2
          weight: 100
```
