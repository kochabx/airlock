# 配置与运行规范

本文是 airlock 配置、接口与运行行为的规范说明。完整可加载的配置在 [examples/](../examples/README.md)，接口定义在 [`api/openapi.yaml`](../api/openapi.yaml)，内部结构见 [architecture.md](architecture.md)。

## 配置文件

- 入口是 `airlock.yaml`（`-c` / `--config` 或环境变量 `AIRLOCK_CONFIG`），通过 `upstreamsFile`、`exportsFile`、`assetsFile` 引用同目录的其他文件。
- 所有文件经 Viper 加载，键名一律小驼峰；未知键和多文档 YAML 都会在加载时报错。
- `stdio: {principal, agent}` 只在 stdio 模式（未配置 `listen`）下必填，是本地唯一调用方的固定身份（可用 `AIRLOCK_PRINCIPAL`、`AIRLOCK_AGENT` 覆盖）；HTTP 模式下每个调用方以自己的凭据认证。没有顶层 `namespaces`：命名空间只是 Kubernetes 一类下游的概念，按工具（`scope: namespace`）和按主体（账户资料中的命名空间、`oidc.groups.*.namespaces`）声明；stdio 模式需要固定命名空间时用 `paramLocks`（如 `{namespace: orders}`）。
- **凭据只接受整值 `"${ENV_NAME}"` 引用**：`oidc.ui.clientSecret`、`console.sessionKey`、`storage.postgres.dsn` / `password`、`approval.encryptionKey`、`approval.lark.appId` / `appSecret`、`approval.notify[].url` / `secret`、`storage.redis.password`、`secrets.vault.token`、`audit.clickhouse.password`、`upstreams.*.secret`、`metrics.token`、`authorizationServer.signingKey`。写明文、`$VAR`、`Bearer ${VAR}` 都会报错。只有这些字段解析 `${...}`，其他字段里的 `$1`、`${foo}` 原样保留。凭据在内存中是 `SecretString`，日志、`%+v`、JSON 和配置快照里一律显示 `[redacted:secret]`。YAML 流式写法（`{token: ...}`）中必须加引号。
- `upstreams[].passEnv` 是 stdio 子进程的环境变量透传白名单，不是凭据。

## Upstream

- 三种下游：`transport: stdio`（网关拉起子进程）、`transport: http`（Streamable HTTP）和 `transport: openapi`（把 OpenAPI 文档中声明的 REST 操作作为虚拟 MCP 工具，见下）。网关不内置原生驱动，Kubernetes、SSH、数据库、云 API、作业平台（如 AWX）都通过各自的 MCP Server 接入，资源级权限由下游自己的最小权限身份兜底。
- 远程 MCP 支持 HTTPS、Bearer、指定认证 header、附加 CA 和出站 mTLS（`caFile`、`certFile`、`keyFile`）。证书文件变化后在下一次握手自动重载。`airlock.yaml` 的 `tls`（`caFile`、`certFile`、`keyFile`）是访问 MCP 的默认 TLS：`https://` 上游如果三项都没写，就整体沿用它；写了任何一项则只用自己的，不与默认值混用；`http://` 和 stdio 上游不受影响。配了就加密，没配就按 `endpoint` 走，没有强制开关。`tls.caFile` 也是 `storage.redis`（`tls: true` 且没写 `caFile` 时）的默认 CA；客户端证书不会用于 Redis。`tls` 与网关自己的 HTTPS 无关：网关只监听明文 HTTP，HTTPS 由 Ingress 或 Caddy 等反向代理提供，见 [部署方式](deployment.md)。不支持 mTLS 的 MCP Server 统一放在 [mTLS Gateway](../deploy/mcp-servers/README.md) 后面，由 Gateway 终止 mTLS。
- 读调用合并：同一主体、租户、凭据、参数完全相同的只读调用若同时进行，只向下游发一次请求；规则或工具上设 `cacheSeconds`（仅读工具，最大 300）后，结果在这段时间内复用。合并发生在出口之后，每次调用仍单独脱敏、裁剪和审计；写操作、计划执行和失败结果不缓存。
- 执行控制：`timeoutSeconds`、`retries`（仅读工具）、`concurrency`、`ratePerSecond`、`maxResponseBytes`（默认 16 MiB）、`circuitBreaker`（默认 5 次失败 / 打开 30 秒 / 半开 1 次试探）。崩溃或超时使当前会话失效，按退避重连；超时会终止本地子进程。
- stdio 子进程环境变量清空，可配 `sandbox`（命名空间、rlimit、seccomp、`wrapper` 如 bwrap）。
- **OpenAPI 转 MCP（`transport: openapi`）**：`endpoint` 是 API 的基础 URL（规则与 `transport: http` 相同：带凭据或证书时必须是 https），`openapi.specFile` 是本地 OpenAPI 3.0/3.1 文档（YAML 或 JSON，最大 8MB，只支持文档内 `$ref`），`openapi.sha256` 锁定文档内容（不一致时拒绝加载；未设置时 `airlock check` 告警）。只有 `operations` 列出的操作会成为工具，其余一律不暴露；`id` 是 `operationId` 或 `METHOD /path`（后者必须写 `name`），`name` 默认取 `operationId`。每个工具的输入 Schema 由路径、查询、header 参数和 `body`（仅 JSON 请求体）组成，顶层及声明了 `properties` 的对象都是闭合的（`additionalProperties: false`）。只有 `GET`/`HEAD` 可以声明 `readOnly: true`（工具带 `readOnlyHint`）；读调用到达未声明 `readOnly` 的操作时网关直接拒绝（`openapi_not_read_only`），所以即使暴露规则写成 `access: read`，`POST`/`PUT`/`PATCH`/`DELETE` 也只能经写操作的计划与审批执行。这些工具与其他 MCP 工具走同一条管道：工具审核与指纹锁定、`paramLocks`、OPA 策略、审批与 `dryRunArgs`、出口 DLP 与注入检测、审计。下游认证沿用 `secret` / `header` / `secretRef`（每次调用的凭据租约）和 `caFile` / `certFile` / `keyFile`。出站防护：请求只发往 `endpoint` 所在主机，路径参数逐段转义且拒绝 `.`/`..`，不跟随重定向（3xx 作为工具错误返回），响应超过 `maxResponseBytes` 即中止；拨号时按实际连接的地址拒绝链路本地、组播、未指定地址和云元数据地址（`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`），默认也拒绝环回、私网和 CGNAT 地址，内部 API 需要显式写 `allowPrivateNetwork: true`；不使用环境代理。HTTP 4xx 作为工具错误返回给调用方，5xx 和连接失败计入熔断。文档在连接器创建时读取一次，修改文档后更新 `sha256` 并重载配置。
  ```yaml
  upstreams:
    billing:
      transport: openapi
      endpoint: https://billing.internal.example/api/v1
      secret: "${BILLING_TOKEN}"
      openapi:
        specFile: specs/billing.yaml
        sha256: <sha256sum specs/billing.yaml>
        allowPrivateNetwork: true
        operations:
          - {id: listInvoices, readOnly: true}
          - {id: "POST /invoices/{id}/void", name: void_invoice}
  ```
- stdio 子进程的 `stderr` 由网关接管：每行截断到 4KB，令牌桶限流（20 行/秒，突发 50），经出口标准 DLP 脱敏后写入 `slog`（`upstream` 标签），并在每个 upstream 保留最近 100 行。每行带单调递增的 `seq`，客户端可据此只追加新行、发现滚出缓冲区的缺口。缓冲经 `GET /admin/status` 的 `upstreams[].stderr`、`airlock status --stderr-lines` 和控制台透出；`airlock check` 连接失败时附上最后几行。
- 长耗时工具：Agent 在 `tools/call` 中带 `progressToken` 时，下游的 `notifications/progress` 经同一套脱敏后转发，单条最多 512 字节。

## 能力暴露

- `exports.yaml` 的 `rules` 用通配符（`match` / `exclude`）按 upstream 批量暴露下游工具，说明和 Schema 来自审核通过的下游描述。暴露名为 `<upstream>.<下游工具名>`，可用 `prefix` 改。
- 合并顺序：同名的显式 `tools:` 条目优先；多条规则命中同一工具时排在前面的生效（所以永不暴露和写工具的规则写在前面）；`access: deny` 表示永不暴露；未命中任何规则的工具一律隐藏。规则暴露的工具拒绝 Schema 之外的参数。
- `secretRef` 写在规则上，让同一下游的读规则用只读凭据、写规则用写凭据；支持 `env:`、`exec:`（KMS / STS 助手，如 `kubectl create token`）、`vault:`（含动态租约撤销）、`oauth:`（见下），按调用作为 Bearer 发给 HTTP 下游。写凭据只在审批通过、进入执行时才申请。
- `secrets.oauth.<name>` 定义 `oauth:<name>`：配置 `subjectTokenFile` 时做 RFC 8693 Token Exchange，用网关自己的工作负载 Token（如投射的 ServiceAccount Token，每次交换时重新读取）换取只对该下游有效的 Token（`audience` / `resource` / `scope`）；不配则用 client credentials。`tokenUrl` 必须是 https（仅 localhost 可用 http），`clientSecret` 写成 `${ENV}`，`caFile` 可选。Token 签发给网关而非调用者，缓存到过期前 30 秒；Agent 的 Token 从不转发给下游。需要下游看到调用者身份时改用 `exec:`。
- `access` 取值 `deny | read | write | destructive`：`deny` 永不暴露（替代旧的 `risk: unknown`），未声明 `access` 的工具同样不暴露；OPA 中对应 `input.access`。
- `access: write` 工具必须声明 `impact`、使用封闭参数 Schema，且不重试；可声明 `dryRunTool` / `dryRunArgs`（策略要求 `dryRunFirst` 时必需）和 `statusTool`（Reconciler 查询终态）。下游返回的 `executionId`（或 `jobId`、`operationId`、`id`）记为审计的 `execution_id`。
- `canonical: {kind, arg}` 声明哪个参数是命令或查询，`canonical.assetArg` 指向资产库（`assetsFile`）中的资产，环境和等级以资产库为准，不采信调用方传入的 `env`。

### 工具审核

先分清两样东西：

| | 暴露策略 | 下游契约审核记录 |
|---|---|---|
| 在哪 | `exports.yaml` 的 `rules` | 审批库 `airlock_tool_reviews` 表 |
| 回答什么 | 哪些下游工具**可以**暴露、以什么权限、要不要审批 | 下游给出的哪个描述版本（说明 + Schema 的 SHA-256）**值得信任** |
| 谁来改 | Git 评审 + 热加载 | 审批人在控制台或命令行批准 / 拒绝 |
| 性质 | 配置（Policy） | 信任状态（Trust State），不是配置文件 |

一个工具要同时满足两边才会暴露：有规则命中、且命中的那个描述版本已批准。改规则不会改审核记录，反之亦然；控制台「工具审核」每条记录旁边都显示当前命中的规则（编号、名称、`access`、是否需审批、暴露名），已经没有规则命中的记录不会暴露，在启动和每次热加载成功生效后自动删除（`airlock exports sync` 也会删除），无需手动清理；热加载失败时不做任何删除；以后规则再次命中时会重新进入待审核。

审核记录的生命周期：

- **发现**：网关为规则引用的每个上游保持一条连接，包括还没有已批准工具的上游（这类上游只用于审核，不暴露任何工具，连不上也不影响启动和热加载，连接器会在后台重试）。连接器每次拉取 `tools/list` 时，都把规则命中的工具的完整描述（名称、说明、注解、输入输出 Schema）及其 SHA-256 记入审批库。拉取时机：启动时、热加载生效后、上游推送 `notifications/tools/list_changed` 时、与上游重新建立连接时（上游重启或升级），以及后台指纹巡检（默认每 60 秒，`schemaCheckSeconds` 的两倍）。工具列表没有变化时不会重复写库。第一次出现或描述有变化的版本进入「待审核」；已经批准、拒绝过的同一版本不会重复记录。下游回滚到被替代的旧版本时重新进入待审核。已批准工具的描述变化（包括上游不发通知、会话也没断的情况，比如无状态 HTTP 上游重启升级）会在指纹巡检或调用时被检测到：先暂停该上游并告警，新版本同时进入「待审核」。控制台不提供手动发现；`airlock exports sync` 用独立连接在命令行做一次完整发现（适用于 stdio 部署和 CI）。
- **注入检测**：每个描述的说明、注解和 Schema 文字都过一遍提示词注入检测（与出口检测同一套规则），命中的在控制台标红，批准前需再次确认。
- **审核**：审批人在控制台「工具审核」对比新旧描述后批准或拒绝，批准需要 TOTP；可勾选多条（或表头全选）一次批准，一个 TOTP 覆盖整批（`POST /exports/approve`，`{"ids": [...], "totp": "123456"}`），命中注入检测的条目会再次列出确认；也可用 `airlock exports review` / `show` / `approve` / `reject` 在命令行审核（直接写审批库，适用于 stdio 部署、CI 和网关起不来的情况）。批准新版本会替代该工具的旧版本；已批准的版本也可以撤回。**使用持久化审批库时，发现工具不会自动批准任何版本。**
- **生效**：批准或拒绝后本副本立即重载；其他副本每 15 秒检查一次审核变更并重载。描述变化后旧的批准版本继续生效；网关在启动时和调用前比对指纹，发现漂移就暂停该 upstream（启动时不会因此失败，控制台照常可用），直到新版本被批准。网关读取审核记录时会重新计算指纹，手改过的记录会被拒绝。
- **开发模式**：`storage.mode: memory` 时审核记录只在进程内，发现的工具立即生效、不经审核，仅用于本地开发。
- **快照（冷启动、多环境、灾备）**：`airlock exports snapshot export -o reviews.json` 导出全部已批准的描述及批准人；在目标环境先 `airlock exports snapshot import reviews.json` 查看变化（`new` / `replace` / `unchanged` / `rejected` / `no-rule`），复核后用 `--approve` 直接批准，或 `--pending` 只记为待审核、再到控制台逐条审批。导入前会校验所有条目的描述与指纹是否一致。指纹用于校验内容一致性，无法证明快照来源。只对来源可信且已复核的快照使用 `--approve`。目标环境没有规则命中的条目会跳过，新写入的描述会重新做注入检测。快照用于迁移和恢复审核记录。

### 多集群路由（`routeByArg`）

示例：[snippets/route-by-arg.yaml](../examples/snippets/route-by-arg.yaml)。

- 路由参数作为必填枚举注入暴露的 `inputSchema`，非法值在 Schema 校验阶段被拒绝。
- OPA 的 `input.env` 取自命中目标的 `environment`，路由信息记录在 `input.facts.route`。
- `strip: true` 时转发前去掉路由参数。
- 每个目标分别审核；同名工具在各目标上批准的描述必须完全一致，否则该工具暂不暴露（网关日志说明原因）。
- 路由规则必须设置 `prefix`；凭据写在各目标的 `secretRef` 上。

### 参数锁（`paramLocks`）

示例：[snippets/param-locks.yaml](../examples/snippets/param-locks.yaml)。

- Agent 看到的 `inputSchema` 不含锁定字段（也从 `required` 中去掉），调用时由网关补上；网关内部仍按锁定值（`const`）校验参数。锁定值必须满足字段自身的 Schema，且不能锁定 `routeByArg` 的路由参数。不同角色要锁不同值时，按 `roles` 拆成多条规则。
- 在 Schema 校验、规范化和 OPA 之前处理：`reject`（默认）模式下传入其他值即拒绝（`param_locked`），`override` 模式下强制覆写；省略的字段自动补上锁定值。
- 只收紧不放宽：OPA 义务 `forcedArgs` 与静态锁冲突时 Fail-Closed（`forced_args_conflict`）。

## 身份与接入

- **stdio**：使用配置中的固定身份，适合同机开发或由 MCP 客户端启动的专用进程。stdout 专用于 MCP 协议。
- **HTTP**：`/mcp` 走 Streamable HTTP，接受账户签发的 API Token 或 `oidc` JWT。`tools/list` 只返回调用者可见的工具。`GET /healthz` 检查进程。`GET /readyz` 检查配置已生效、存储可达（PostgreSQL 和 Redis，或 SQLite）。它故意不看下游：某个 MCP Server 不可用时，只有它的工具失败（熔断，`/admin/status` 可见），网关照常服务其他工具、审批和控制台。
- **OIDC 声明映射**：`subjectClaim`、`agentClaim`、`tenantClaim`、`rolesClaim`、`environmentsClaim`、`groupsClaim` 都可写点分路径读取嵌套 Claim（如 `realm_access.roles`、`resource_access.airlock.roles`），取值可以是字符串数组或空格分隔的字符串，无需改造 IdP。
- **群组授权（`oidc.groups`）**：`groupsClaim`（默认 `groups`）给出调用方所在的 IdP 群组，`groups` 以群组名为键声明 `{roles, tenant, environments, namespaces}`。命中多个群组时 `roles`、`environments`、`namespaces` 去重取并集（任一组含 `"*"` 即不限命名空间），`tenant` 优先取 Token 自身的租户 Claim，否则取按 Token 中群组顺序首个命中的非空值。配置了 `groups` 时，未命中任何群组且 Token 本身不带角色的调用方按未认证拒绝（401，Fail-Closed，零工具可见）；不按空角色放行，因为未设 `roles` 的工具对任何已认证主体可见。
- **`scope`**：工具或规则上的 `scope` 默认 `upstream`，表示资源范围由下游凭据兜底，Grafana、数据库、作业平台等没有命名空间的下游无需配置；只有参数里带命名空间的工具（如 Kubernetes）才写 `scope: namespace`。
- **命名空间隔离**：调用方的 `allowedNamespaces`（来自账户资料或 `oidc.groups`）进入 `broker.Principal` 与 OPA `input.allowedNamespaces`。对 `scope: namespace` 的工具，名单非空且不含 `"*"` 时（为空或含 `"*"` 表示不限），内置策略要求目标命名空间（优先取规范化结果，否则取 `args.namespace`）在名单内，否则拒绝（`namespace_not_allowed`）。不同业务组可共用同一个工具名（如 `k8s.pods_log`），无需按组复制工具或手写 Rego。
- **授权发现（RFC 9728）**：配置 `oidc.resource`（`/mcp` 对外的 https URL，如 `https://airlock.example/mcp`）后，网关在 `/.well-known/oauth-protected-resource/mcp`（及不带路径的 `/.well-known/oauth-protected-resource`）发布受保护资源元数据，授权服务器为 `oidc.issuer`；`/mcp` 返回 401 时 `WWW-Authenticate` 带 `resource_metadata`，按 MCP 授权规范实现的客户端可以自动发现登录入口。网关只做资源服务器；JWT 仍按 `oidc.audience` 校验，通常把它设为与 `resource` 相同。
- **内置授权服务器（OAuth 2.1，`authorizationServer`）**：MCP 客户端（Claude Desktop、IDE 插件等）按 MCP 授权规范自助登录，无需管理员发 API Token。
  - 端点：网关在 `listen` 上发布 `/.well-known/oauth-authorization-server`（RFC 8414）、`/oauth/register`（RFC 7591 动态注册）、`/oauth/authorize`、`/oauth/token`、`/oauth/revoke`，受保护资源元数据（RFC 9728）的授权服务器指向 `issuer`。
  - 客户端：只有公开客户端（无 secret，`token_endpoint_auth_method: none`），必须 PKCE S256，`resource` 必须是 `<issuer>/mcp`（RFC 8707）。`client_id` 也可以是 https 的客户端元数据文档 URL（CIMD），网关经防 SSRF 的拨号器拉取并缓存（1 小时刷新）。
  - 回调地址：loopback 的 http（任意端口，RFC 8252）、`redirectUris` 中逐字列出的地址，以及 CIMD 客户端自己域名下的 https 地址；其他一律拒绝。
  - 同意：`/oauth/authorize` 校验后把浏览器交给控制台的同意页（`<consoleUrl>/ui/#/oauth`），用户用账户密码加 TOTP 登录后确认；同意接口只接受控制台会话 Cookie，不接受 API Token。授权码 60 秒内一次有效。
  - Token：access token 是网关自签的 HS256 JWT（`at+jwt`，默认 `accessTokenSeconds: 600`），每次使用都回库校验账户启用、账户代次（改密、重置 TOTP、禁用后立即失效）与授权未撤销；调用者身份取账户的角色、租户和命名空间，Agent 记为 `oauth:<客户端名>`。refresh token 每次轮换，整条链不超过 `refreshTokenDays`（默认 30）；旧 refresh token 再次出现即视为泄露，撤销整条授权并记审计。
  - 管理：用户在控制台“账户”页查看和撤销已授权的客户端（`GET /account/oauth`、`POST /account/oauth/{id}/revoke`）；注册、同意、拒绝、换发、重放、撤销都写审计（工具名 `oauth_*`）。注册按地址限流，`maxClients`（默认 1000）封顶，闲置 `clientIdleDays`（默认 30）天且无有效授权的客户端自动清理。
  - 约束：`signingKey` 必填（`${ENV}`，32 字节 base64 或 hex）；需要 HTTP 模式和 `sqlite` / `postgres` 存储；必须启用 `--ui`；与 `oidc.resource` 互斥；配置了 `adminListen` 时须设 `consoleUrl`（控制台的对外 origin）。修改需要重启。

  ```yaml
  authorizationServer:
    issuer: https://airlock.example          # /mcp 对外的 origin
    consoleUrl: https://airlock-admin.example # 控制台 origin（adminListen 时必填）
    signingKey: ${AIRLOCK_OAUTH_KEY}
    redirectUris: [https://chat.example/oauth/callback]
  ```
- **按需发现工具**：`agent.discovery.mode: search` 时，`tools/list` 只列出 `alwaysList` 匹配的工具和网关元工具，其余工具由 Agent 用 `gateway.search_tools`（按名称、别名和关键词检索，只返回调用者可用的工具及其 Schema，命中的工具随后出现在该会话的列表中）查找，再用 `gateway.call_tool {name, arguments}` 调用。代理调用以真实工具名走完整管道，鉴权、策略、审批和审计与直接调用相同；未列出的工具仍可直接按名调用。默认 `mode: full` 直接列出全部可见工具；只有可见工具很多、需要节省上下文时才用 search，它会让每个新工具多一轮模型推理。详见下文 [Agent 调用设置](#agent-调用设置)。
- **端口隔离**：`adminListen`（或 `AIRLOCK_ADMIN_LISTEN`）把管理面（`/approvals`、`/grants`、`/access`、`/admin`、`/ui`）挪到独立监听，`listen` 只剩 `/mcp`、`/healthz`、`/readyz`；两边互访对方路由返回 404，两个端口一起启停。`adminListen` 不能与 `listen`、`metrics.listen` 冲突。不配置时共用一个端口；生产环境或非本机监听时，启用了账户存储或 OIDC 而未配 `adminListen`，`airlock check` 告警。建议：开发 `127.0.0.1:8080` + `127.0.0.1:8081`，生产 `0.0.0.0:8080` + `0.0.0.0:8081`（只对反向代理和受控网络开放，HTTPS 由代理提供），指标 `9464`。
- **反向代理（`trustedProxies`）**：可信反向代理的地址或 CIDR 列表。只有来自这些地址的请求，网关才采信 `X-Forwarded-For` 作为客户端地址（用于登录、初始化的按地址限流）；默认为空，即不信任任何代理，按 TCP 对端地址计算，防止客户端伪造来源绕过限流。部署在 Ingress、负载均衡后面时填上它们的网段，如 `[10.0.0.0/8]`。
- **假名会话**：无状态 HTTP 模式下，`/mcp` 请求可带 `X-Airlock-Session: <8 到 128 位，[A-Za-z0-9._-]>` 让多次请求的假名保持一致；会话按调用主体隔离，不带时每个请求独立。

## 策略

- 四层 OPA 单调合并：平台红线、环境与资产、租户 RBAC、自定义与插件（`package airlock.custom.<name>`）。取最严格的决策，输出上限取最小，会签人数取最大，脱敏级别取最严格，冲突的强制参数和未知的义务字段均拒绝。
- `policy.directory` 放自定义 Rego 和 `data.json`（封网窗口、夜间禁写、P0 会签、命令授权，示例见 [examples/kubernetes/policy](../examples/kubernetes/policy/)）；`policy.bundleUrl` 拉取签名 Bundle 并热切换，失败保留旧策略；`policy.mldsaPublicKeyFile` 额外要求 ML-DSA-65 分离签名；`policy.shadowDirectory` 只记录差异。
- 运维语言规范化（在请求到达下游前拦截）：
  - `shell`：Shell 语法树（破坏性命令、管道到解释器、敏感重定向等）。
  - `sql`：MySQL 8.0 语法（TiDB parser），只允许单条语句；无 `WHERE` 的写、生产 DDL、读工具执行写语句被拒绝。`dialect` 默认 `mysql`。
  - `k8s_manifest`：YAML / JSON、合并补丁和 JSON Patch；拒绝 `privileged`、`hostNetwork` / `hostPID` / `hostIPC`、敏感 `hostPath` 和危险 capability。
  - `promql` / `logql`：拒绝匹配全部序列的选择器；时间窗超过 `maxQueryRangeSeconds`（默认 7 天）、子查询嵌套超过 `maxSubqueryDepth`（默认 1）、或不带 `requiredLabels`（默认 `namespace`/`service`/`job`/`app`）且时间窗超过 1 小时的查询被拒绝。
  - `redis`：规范化命令名、空白和引号；拒绝 `KEYS`、`FLUSHALL`、`FLUSHDB`、`CONFIG SET`、`EVAL`、`DEBUG`、`SHUTDOWN`、`REPLICAOF`、`MODULE`、`MONITOR` 等及读工具里的写命令。
- **会话链路**：策略输入带 `input.facts.history`：本会话（同一主体、同一会话 ID）最近 32 次调用的工具、风险、结果，以及出口是否脱敏过（`redacted`）、是否检测到注入（`injection`），不含参数和结果内容。两个同名汇总标志在会话内一旦置位就保持，1 小时无调用后清空。没有持续会话的调用方（stdio，或不带 `X-Airlock-Session` 的无状态 HTTP）按主体共用一份历史，所以不发会话头也甩不掉之前的记录；记录只在本副本内存中。示例 [session_taint.rego](../examples/kubernetes/policy/session_taint.rego)：会话里出现过注入就禁止写操作，出现过脱敏数据则写操作一律转人工审批，只读调用不受影响。
- **死循环熔断**：`limits.maxCallsPerSession` 限制单个 MCP 会话的调用总数（1 小时无调用清零；stdio 进程算一个会话）。`limits.repeatFailureLimit` 在同一会话里同一工具、同一组参数连续失败达到阈值后直接拒绝（`repeated_failure`），成功一次清零，15 分钟无新失败过期；检查位于参数校验之前，因此重复的 `invalid_arguments`、`unknown_tool`、`param_locked` 拒绝同样会计数并拦截。审计结果为 `loop_blocked`。`storage.mode: postgres` 时计数经 Redis 跨副本共享，计数器不可用时拒绝调用。

## 审批

### 两阶段执行

1. 调用写工具生成计划（有效期 10 分钟）。生产写操作和显式要求审批的操作都需要审批。
2. 具有 `approver` 角色的本地或 OIDC 用户查看并批准或拒绝。请求人不能审批自己的计划；策略要求会签时需要多名不同审批人；持 `break-glass` 角色可凭理由紧急放行（一人即可，替代会签人数），所有通知渠道收到复核提醒。
3. 手动模式下，用户确认批准后，Agent 直接调用 `gateway.execute_plan`。网关重新校验参数、策略、审批和 `plan_hash`，随后写审计意图、通过 CAS 领取并执行。已提交的计划返回原结果，状态不明的计划进入 `unknown`，交由现有对账流程处理。

`approval.autoExecute: true` 或发起人为服务账户时，网关在计划获批后以发起人身份执行，通过相同的校验和 CAS。恢复任务定期扫描获批计划，重试领取前因限流、封网窗口或下游不可用而暂缓的执行。建计划时的 `execution_mode` 指明 `manual` 或 `automatic`。建计划与 `gateway.plan_status` 均返回 `next_action`，取值为 `wait_for_approval`、`wait_for_result`、`execute_plan` 或 `done`。后台执行时，Agent 在任务需要结果时可用 `plan_id` 查询状态和脱敏摘要。若结果仍在等待，等用户继续任务或收到完成信息后再查询。

### 审批入口

- **Headless API**：`GET /approvals/{id}`、`POST /approvals/{id}`、`/reject`、`/break-glass`、`/resolve`，列表 `GET /approvals?state=&owner=&tool=&limit=`（返回最新的 `limit` 条，按创建时间从旧到新排列；`limit` 1–200，默认 100）。示例见 [examples/approval-api.md](../examples/approval-api.md)。返回码：`204` 成功；`400` 请求体不符（含未知字段），返回 `{"error":"invalid_request","message":...}`；`403` 自审、缺角色、跨站或 `totp_invalid`；`404` 不存在、过期或 ID 非法；`409` 状态不允许；`429` 超出频率限制。
- **Web 审批**：通知里的 `review_url` 由 `approval.reviewUrl`（必须是 http(s)）加 `plan=<id>` 拼成，保留已有查询参数和片段。指向控制台时自动打开该计划；`plan` 只接受 UUID。需要审批的计划结果里同样带 `review_url`；结果文本以一个中文引用块开头（影响、所需审批人数、剩余有效时间、计划 ID 和「打开审批页面」链接），要求 Agent 原样展示给用户，计划字段以 JSON 跟在后面；未配置 `approval.reviewUrl` 而 `serve --ui` 开着控制台时，链接取 Agent 访问 `/mcp` 所用的地址加 `/ui/`（TLS 或 `X-Forwarded-Proto: https` 时为 https）。经反向代理对外时请配置 `approval.reviewUrl`，以免链接指向内部地址。
- **飞书 / Lark 卡片**：`approval.lark`（`domain`、`appId`、`appSecret`、`receiveIdType`、`receiveId`）配合账户中绑定的飞书 Open ID。卡片 JSON 2.0 只显示计划 ID、工具、影响、发起人、会签进度和过期时间，不含参数；表单带 6 位 TOTP 输入。网关用自建应用的 WebSocket 长连接收回调，不需要公网地址。结果原地更新同一张卡片。不配置就不启动。
- **CLI**：`airlock approval list | view | approve | reject | break-glass | resolve`，令牌只从环境变量读取。

### TOTP

审批人从账户完成 TOTP 绑定后，批准和破窗请求必须带 `totp`。RFC 6238（HMAC-SHA1、6 位、30 秒），允许前后各偏一步。同一审批人同一时间步的验证码只能用一次，多副本经 Redis 共享。失败返回 `403 totp_invalid`，审计记 `totp_rejected`（不记验证码）。

**重置他人账户**：管理员在控制台「用户」页可以重置其他用户的密码或 TOTP，每次都要输入**管理员自己**当前的 TOTP 验证码（`POST /admin/users/<用户名>/reset-password` 与 `reset-totp`，请求体 `{"totp":"123456"}`；验证码一次有效）。验证码缺失或错误返回 403 `totp_invalid`，并记一条拒绝审计（`totp_rejected`）。这样仅凭泄露的会话 Cookie 或 API Token 无法重置审批人、接管其账户。这两个接口拒绝重置当前登录的账户（409）：管理员在「账户」页用旧密码修改自己的密码，丢失 TOTP 时用下面的 CLI 恢复。

**首个管理员的 setup token**：还没有管理员时，网关启动会生成一个 24 小时有效的一次性 token 写进日志，哈希存入审批库由所有副本共享（有效期内重启不会再生成）。打印它的副本已不在、日志已轮转或已过期时，执行 `airlock account setup-token` 生成新 token 并打印，旧 token 立即失效；先写审计（`account_setup_token`），已有管理员时拒绝执行。

**管理员恢复**：唯一的管理员忘记密码或丢失 TOTP 设备时，在能读取网关配置和审批库的机器上执行 `airlock account reset-password <用户名>`（打印临时密码，下次登录必须修改）或 `airlock account reset-totp <用户名>`（下次登录重新绑定）。两者都直接写审批库、立即结束该用户所有会话，并先写审计（`account_reset_password` / `account_reset_totp`，主体 `cli:$USER`），审计写入失败则不做任何修改。信任前提与 `setupToken` 相同：能访问服务器配置和数据库的人。SSO 用户的密码在身份提供方修改，服务账户不登录控制台。

### 限时提权窗口（JIT）

窗口只能为自己申请，主体就是认证后的申请人。入口有两个：控制台 JIT 页（任何 SSO 登录的 OIDC 用户，不需要 `approver` 角色，对应 `GET /access/options`、`POST /access`），以及 MCP 元工具 `gateway.access_options` / `gateway.request_access`（HTTP 模式下有写工具时出现，Token、证书、OIDC 身份的 Agent 都能为自己申请）。审批人不能再替别人开窗口。

可选值全部从现有配置推出，不新增配置项，服务端对每个请求重新校验：环境取 `environment`、路由目标和资产库中的环境，再与主体的可用环境取交集；upstream 取主体可见的写工具所在的 upstream；命名空间是 Kubernetes 概念，只在主体可见的写工具中有 `scope: namespace` 的工具时出现在选项的 `kubernetes` 字段下（否则窗口只按 upstream 划定范围，带命名空间的申请被拒绝），主体受限时只能从 账户允许的命名空间或 `oidc.groups.*.namespaces` 中选，不受限（为空或含 `"*"`）时可填任意合法名称（RFC 1123），`paramLocks` 固定的命名空间作为候选；时长 60 秒到 `approval.jitMaxSeconds`（默认 4 小时）。至少要选一个命名空间或 upstream。

另一名持 `approver` 角色的审批人批准（TOTP 规则同上），申请人自己不能批准，待批准申请 10 分钟失效；申请人可随时撤回自己的窗口（`POST /access/{id}/revoke`），审批人可吊销任何窗口。窗口内命中范围的写调用跳过逐条审批，但强制 `recordForensics`（未配置或写入失败即拒绝），审计带 `jit_grant`。窗口不放行策略拒绝，也不绕过两人以上会签。吊销或到期后立即恢复逐条审批，窗口内创建但未执行的计划需重新审批。

### 通知

`approval.notify[]` 支持通用 Webhook、飞书、钉钉、企微、Slack。事件：`approval_requested`、`break_glass`、`approved`、`rejected`、`expired`、`succeeded`、`failed`、`unknown`，每个渠道用 `events` 选择，默认只收 `approval_requested` 和 `break_glass`。过期每 30 秒扫描，多副本共享 SQL 存储时只通知一次。通知不含工具参数和执行结果。`secret` 加签：Webhook 用 `X-Airlock-Timestamp` + `X-Airlock-Signature: v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>`；飞书、钉钉按各自机器人加签规范；Slack 和企微不支持，配置 `secret` 报错。

### 存储

所有状态由一个 `storage` 块决定，三种模式：

| `storage.mode` | 持久数据（计划与 JIT 窗口、用户与 API Token、工具审核、审计事件） | 共享计数（限流、调用计数、漂移标记、TOTP 防重放、假名盐、死循环记录、按需激活的工具、临时查询结果） | 副本数 |
|---|---|---|---|
| `sqlite`（默认） | SQLite 文件 `storage.path`，默认 `$XDG_STATE_HOME/airlock/airlock.db`（即 `~/.local/state/airlock/airlock.db`） | 进程内存 | 1 |
| `postgres` | PostgreSQL（`storage.postgres.dsn`） | Redis（`storage.redis`） | 任意 |
| `memory` | 进程内存，重启清空；没有用户账号（不能用 HTTP 模式），规则工具不经审核直接暴露 | 进程内存 | 1，仅开发 |

```yaml
storage:
  mode: postgres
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
    tls: true                       # caFile 默认沿用顶层 tls.caFile；另可配 certFile / keyFile（mTLS）
```

`storage.postgres.password` 单独引用密码：URL 形式的 DSN 会按 URL 规则编码，`key=value` 形式会加引号转义，所以随机生成的密码不需要手工转义（Helm 内置 PostgreSQL 就是这样注入的）。`postgres` 必须同时配置 `postgres` 和 `redis`；`sqlite` / `memory` 不允许出现二者，`postgres` 不允许 `path`，避免「以为共享其实各存一份」。Helm Chart 在副本数大于 1 或开启 HPA 时要求 `mode: postgres`。

数据库结构由内置迁移器管理：`airlock_schema_migrations` 记录已应用的版本（从 v1 起），多副本同时启动时经 PostgreSQL advisory lock 串行迁移；数据库版本高于当前二进制时拒绝启动。已结束的计划与 JIT 窗口在过期 24 小时后由后台任务回收（请求路径不做删除）。`approval.encryptionKey`（32 字节，base64 或 hex，可用 `openssl rand -base64 32` 生成）开启落盘加密：每条记录独立盐经 HKDF-SHA256 派生子密钥，AES-256-GCM 加密，计划 ID 作附加认证数据；配置密钥后，只读取加密的计划文档。`approval.requireEncryption: true` 时无密钥不能启动。TOTP 绑定始终需要配置密钥，已有明文 TOTP 密钥需由管理员重置后重新绑定。

## 出口

- 返回给模型的信封只有 `kind`、`tool`、`traceId`、`data`；脱敏计数、截断和注入标记只在发生时出现。结果按行数和字节限制首尾截断。
- 脱敏 `standard` 档（默认）只拦截凭据、密钥、私钥、Token、DSN 密码和个人敏感信息（手机号、身份证、银行卡），保留集群内域名、内网 IP、`trace_id` 等排障信息；`strict` 档再隐藏主机名、IP 和邮箱，可配合会话假名化。`egress.customRules` 补充企业 Token 正则，`egress.allowKeys` 补充不做高熵检测的字段名。
- 提示词注入启发式检测（指令覆盖、角色伪装、诱导调用工具、索取凭据及其 base64 形式）：命中时信封带 `injectionSuspected: true`，信号名只记入审计；策略义务 `blockPromptInjection: true` 时直接扣留结果。

## 审计与可观测

- JSONL 默认写入配置目录下的 `audit.jsonl`，可启用 `audit.stderr`。事件记录参数数量和状态，不记原始参数和结果。默认写入失败即扣留结果；`audit.failure: warn` 改为放行并告警。
- `audit.hashChain` 防篡改链；`forensicsFile` + `forensicsPublicKeyFile` 用 HPKE（ML-KEM-768 + X25519）加密取证，网关只持公钥；ClickHouse、Syslog 外送；`logFile` 让日志同时写 stderr 和文件；`audit.flightRecorder` 在慢调用或异常结束时落盘运行轨迹。
- 日志只写 stderr：终端上默认彩色文本（`NO_COLOR` 去色），非终端自动 JSON；`--log-format=auto|text|json` 或 `AIRLOCK_LOG_FORMAT` 强制格式，`logFile` 始终 JSON。
- `telemetry: true` 启用 OTLP HTTP 指标和追踪（按 OpenTelemetry 环境变量配置）。`metrics: {listen, token}` 在独立端口提供 Prometheus `/metrics`；告警规则模板见 [deploy/monitoring/alerts.prometheus.yaml](../deploy/monitoring/alerts.prometheus.yaml)。
- 用 `GOEXPERIMENT=runtimesecret` 构建时，凭据签发在 `runtime/secret.Do` 中执行，返回后擦除用过的栈和寄存器。

## 共享状态

`storage.mode: postgres` 时，Redis 承载四维限流、会话假名盐、TOTP 已用记录、死循环计数、按需激活的工具、临时查询结果和描述漂移标记；`sqlite` 时这些都在进程内存。任一副本发现漂移，所有副本立即暂停该 upstream；批准新版本后恢复，或复核后调用 `POST /admin/upstreams/{upstream}/resume`。

## 共享 Agent 审批

在控制台「账户管理」中创建 `kind: service` 的服务账户，例如 `multica-agent`，明确授权环境和工具角色。服务账户只可调用与其角色显式匹配的导出工具。对于 Kubernetes 命名空间隔离，导出规则还需配置 `scope: namespace`。

管理员在服务账户行点击「签发令牌」，把一次性展示的令牌配置到 Multica 的 MCP HTTP 请求头。服务账户不能登录控制台、管理网关、审批或使用 JIT，写调用始终生成审批计划。配置控制台 URL 后，MCP 计划结果会返回 `review_url`：

```yaml
approval:
  reviewUrl: https://airlock.example/ui/
```

审批人登录 Airlock 后打开链接，按计划的环境、角色及会签要求输入自己的 TOTP。获批的服务账户计划自动执行，网关定期拾取仍处于已批准状态的计划。Agent 用 `gateway.plan_status` 查看结果。普通用户继续遵循原有 `autoExecute` 和 `alwaysReviewSubjects` 设置。

## 管理控制台（`serve --ui`）

默认不提供 Web 界面。`--ui` 在 HTTP 模式下挂载 `/ui`；不开启时 `/ui` 返回 404。

控制台源码在 `web/`（React 19 + TypeScript + Vite，Node.js 24 以上），`make build` / `make ui-build` 把它编译到 `internal/ingress/ui/dist` 并嵌入二进制。编译产物不进版本库；没有嵌入控制台的二进制会对 `/ui/` 返回 `503 console_not_built`。`/ui/assets/` 下的文件名带内容哈希，按 `immutable` 长期缓存，其他响应一律 `no-store`。开发时在 `web/` 里运行 `npm run dev`，它会把 API 请求代理到 `127.0.0.1:8080`。

导航按账户角色显示：审批中心需要 `approver` 或 `break-glass`，工具审核与 JIT 审批需要 `approver`，运行观测、审计和配置概览对 `admin` 和 `auditor` 开放（`auditor` 只读），YAML 生成和用户管理需要 `admin`；JIT 申请和个人中心对所有人开放。会话失效时只重新检查一次，不会循环弹窗；会话确认前显示启动页，不会闪出未登录内容。

- **审批中心**：计划统计、按状态筛选与搜索，详情抽屉含影响、会签进度、Dry-Run 差异、时间线和 6 位 TOTP 表单；持有 `break-glass` 的审批人可以填理由加 TOTP 紧急放行；执行结果未知的计划可由审批人对账（`succeeded` / `failed` 加 `executionId`）。提交期间按钮锁定，防止重复提交。`?plan=<id>` 深链直接打开计划。
- **JIT 窗口**：为自己申请（环境、upstream、命名空间只能从可选项中选，时长选项按 `approval.jitMaxSeconds` 生成）、查看与撤回自己的窗口；审批人看到申请理由、时长和到期时间后批准或吊销。
- **运行观测**：「重载配置」按钮调用 `POST /admin/reload`；各 upstream 的健康、熔断、漂移暂停（可一键解除）；所有 stdio upstream 的脱敏 stderr 按时间合并在一个面板，没有输出的 upstream 不显示，全部为空时面板隐藏。默认每 5 秒实时刷新（同一时刻只有一个请求，页面隐藏时暂停），按 `seq` 只追加新行，跳过的行显示为缺口，最多保留 500 行。
- **审计检索**：`GET /admin/audit?traceId=&tool=&subject=&outcome=&planId=&limit=`，返回最新的匹配事件（默认 100 条、最多 500 条）。审计事件同时写入存储库的 `airlock_audit` 表并从中检索，多副本共用 PostgreSQL 时任一副本都能查到全部事件；保留 `audit.retentionDays` 天（默认 90），每小时清理一次（`memory` 模式下随进程清空）。
- **配置与插件**：只读查看 upstream、导出工具（含参数锁）和插件；YAML 生成器只在浏览器本地生成片段供下载，**不写入网关**，改动仍走 Git 评审；规则匹配的下游工具在「工具审核」中审批。

安全约束：

- 控制台通过登录会话调用管理 API，服务端按账户角色校验权限。
- 响应带严格 CSP（`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'`）、`X-Frame-Options: DENY`、`nosniff`、`no-store`；编译产物里不能有内联脚本和样式，也不能引用外部来源（由 `TestUIBuildSelfContained` 保证）；`web/src` 里不能出现 `dangerouslySetInnerHTML`、`innerHTML`、`eval`、`localStorage`、`document.cookie`（由 `TestUISourceAvoidsDangerousSinks` 保证）。写接口一律经过 `http.CrossOriginProtection`。
- **SSO 登录**（示例：[snippets/oidc-console.yaml](../examples/snippets/oidc-console.yaml)）：配置 `oidc.ui`（`clientId`、`redirectUrl`，可选 `clientSecret`、`scopes`、`sessionKey`）后启用。网关作为 BFF 走 Authorization Code + PKCE（S256，带 `state`、`nonce`），校验 `id_token` 后把 access token 放进 AES-256-GCM 加密的 `HttpOnly; SameSite=Strict` Cookie（HTTPS 时 `Secure`，不超过 Token 的 `exp`）；浏览器脚本读不到 Token，`GET /ui/auth/me` 只返回 `subject` 与 `roles`。每个请求用 Cookie 中的 Token 重新走与 Bearer 相同的验签和角色过滤；Cookie 只对 `/approvals`、`/grants`、`/exports`、`/access`、`/account`、`/admin` 生效，`/mcp` 不接受。IdP 须签发 JWT access token，`aud` 含 `oidc.audience`，审批和管理需带 `approver` / `admin` 角色（为自己申请 JIT 窗口不需要）；回调地址仅 localhost 允许 http。未设 `oidc.ui.sessionKey` 时每次启动随机生成（重启需重新登录）。

## 工具市场（`GET /registry`）

工具市场是只读的：列出调用方可见的已上线工具，以及可以接入的 MCP Server 模板。任何已登录用户（控制台会话或个人 API Token，服务账户除外）都可以访问 `GET /registry`，控制台在「工具」菜单下的「工具市场」页签展示，可按协议（MCP HTTP / 进程 stdio / OpenAPI）、分类、风险和关键字筛选。

- **已上线工具**：调用方角色允许的工具（`roles` 为空的工具对所有人可见），带上游、协议、读写、是否需要审批、角色、所属团队和输入 Schema；管理员还能看到保留给其他角色的工具（标记为不可调用），页面直接链接到 JIT 窗口申请。风险由能力推出：只读为低，需审批的写为高，不需审批的写为严重。
- **接入模板**：内置 Kubernetes、Grafana、PostgreSQL、MySQL、GitLab、GitHub 和 OpenAPI 模板，各带风险等级、所需凭据、推荐的只读 / 写规则和可选的策略片段。`registryFile` 可以增加组织自己的模板（同 `id` 覆盖内置模板，`builtin: false` 去掉全部内置模板），并为运行中的上游登记团队和分类。模板的 `roles` 非空时只对这些角色（和管理员）可见。
- **只读预览**：市场不修改线上配置，也不写磁盘。模板在页面上支持填写远程地址并实时预览为 `upstreams.yaml` 和 `exports.yaml` 片段，复制进配置、重载后，发现的工具照常进入「工具」菜单下的「版本审核」。加载配置时每个模板的片段都按 `upstreams.yaml` / `exports.yaml` 的规则解码校验，无效的目录文件让配置加载失败；`registryFile` 的修改随 `POST /admin/reload` 生效。

```yaml
# registry.yaml（airlock.yaml 中 registryFile: registry.yaml）
upstreams:
  k8s: {team: platform, category: infrastructure}
templates:
  - id: billing
    title: Billing API
    category: api
    protocol: openapi        # http | stdio | openapi
    risk: high               # low | medium | high | critical
    team: payments
    roles: [sre]
    credentials: [BILLING_TOKEN]
    upstream:
      transport: openapi
      endpoint: https://billing.internal.example/v1
      secret: "${BILLING_TOKEN}"
      openapi:
        specFile: specs/billing.yaml
        operations: [{id: listInvoices, readOnly: true}]
    rules:
      - {name: billing-read, prefix: billing., match: [listInvoices], access: read, scope: upstream, roles: [readonly]}
```

## 插件

Upstream 插件、Pack 和进程外 gRPC Hook 的安装、签名与 CLI 见 [plugins.md](plugins.md)。`plugins.publicKeyFile`（Ed25519 PEM 或 ML-DSA-65）配合 `plugins.requireSignature: true` 时，安装、校验和启动都要求 `plugin.sig` 有效。

## 开发模式与初始化

- **`airlock dev`**：在 `--dir`（默认 `~/.config/airlock/dev`，权限 0700）里写出下面这些文件，然后带控制台启动网关：
  - `airlock.yaml`：`environment: development`，监听 `--listen`（默认 `127.0.0.1:8080`），使用 SQLite 和 Hash 链审计。
  - `dev.env`：随机生成的会话密钥和加密密钥（0600）。
  - `agent.token`：服务账户 `dev-agent`（角色 `dev`）的 API Token。
  
  上游用 `--upstream name=url` 或 `--stdio "name=command args"` 指定，可以重复。每个上游生成两条规则：`<name>-read` 只列出声明了 `readOnlyHint` 的工具名；`<name>-write` 匹配其余所有工具（包括以后新增的），必须审批。再次运行时如果不带上游参数，会复用目录里已有的配置和 Token。启动后打印 Claude Code 和 Cursor 的接入片段。
- **`dev.autoApproveRead`**（`--auto-approve-read`）：新发现的工具同时满足「声明了 `readOnlyHint`」和「命中的规则是 `access: read`」时，直接审核通过，其余照常进入待审核。配置了 `dev` 时，`storage.mode` 不能是 `postgres`，`listen`、`adminListen` 必须是回环地址，否则拒绝加载。`memory` 存储仍然会自动通过全部发现。
- **`airlock init`**：`--profile standalone|ha`、`--upstream name=url`（可重复）、`--dir`、`--environment`、`--offline`、`--force`。它会写出以下文件，生成后用 `airlock check` 校验：
  - `airlock.yaml`、`upstreams.yaml`、`exports.yaml`、`.env.example`（列出要填写的变量）。
  - 每个上游一条只读规则：能连上时列出声明为只读的工具名，连不上时写一个占位名，修改之前不会暴露任何工具。
  - 写规则只以注释示例给出。
  - `ha` 档还会在 `certs/` 下生成开发用的 CA 和客户端证书（私钥 0600）。上线前请换成自己的 CA，并把 `ca.key` 移出主机。
  
  已有文件时不会覆盖，除非加 `--force`。

## 运维命令

命令清单见 [examples/operations.md](../examples/operations.md)。

- `check`：一次检查配置、环境变量、凭据签发、策略编译与 `*_test.rego`、下游连通性与固定指纹、存储（SQLite / PostgreSQL 可连且已迁移、Redis 可达）、工具审核（已批准与待审核数量），以及审计、日志和取证路径是否可写；每个失败项附修复建议，有失败时非零退出，`--json` 供 CI 使用。
- `status`：调用 `GET /admin/status`，并行探测每个下游（MCP ping，3 秒超时），列出健康、熔断状态（`closed` / `open` / `half_open`）、漂移暂停、已锁定工具数、配置 / 策略版本、工具审核计数和 stdio stderr 尾部。
- `audit query`：按 `--trace`、`--tool`、`--subject`、`--outcome`、`--plan`、`--since` / `--until` 筛选，普通和 Hash 链格式都能读；只读不校验链（校验用 `audit verify`）。
- **热加载**：`kill -HUP`、修改配置文件（10 秒内生效，监视列表跟随最新配置）或 `POST /admin/reload`。可热加载：工具/资源/提示词与 `rules`、下游 `upstreams`、策略内容、工具审核结果、资产清单（`assetsFile`）、出口脱敏调优（`egress.customRules`/`allowKeys`）、粗粒度 `limits` 与 `agent.calls.composites`。重载“先编后切”：新运行时、策略编译全部成功后才原子切换，任一步失败则旧版本继续服务、零断流；旧下游留出宽限期后关闭。
- **需要重启的设置**：`listen`、`adminListen`、`trustedProxies`、`stdio`、`environment`、`logFile`、`tls`、`console`、`oidc`、`authorizationServer`、`secrets`、`storage`、`audit`、`approval`、`policy`（来源与密钥）、`plugins`、`telemetry`、`metrics` 及 `agent` 中除 `calls.composites` 以外的设置。修改它们的重载会被拒绝并在错误中列出字段名。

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

单副本落地见 [standalone 示例](../examples/standalone/README.md)。生产环境推荐按 [生产快速部署](../examples/kubernetes/README.md) 安装，配置文件、Helm values、Secret 创建与身份投射均有完整示例。默认部署 airlock、Kubernetes MCP 和 Grafana MCP，不依赖 Vault、OIDC、飞书或签名 Bundle 服务。

- 网关两副本必须共享 PostgreSQL 和 Redis，账户/工具审核/审批记录使用 PostgreSQL；配置共享的 `AIRLOCK_PLANS_KEY` 和 `AIRLOCK_CONSOLE_SESSION_KEY`。默认不开 HPA；数据库、Redis 的高可用、备份恢复与 TLS 由现有平台提供。
- 网关只监听明文 HTTP，Agent 和控制台的 HTTPS 由 Ingress（`ingress.tlsSecret`）或集群外的 Caddy 提供；8080/8081 只对代理和受控网络开放，由 NetworkPolicy 限制。到 MCP、PostgreSQL、Redis 的连接使用 TLS，证书和 trust bundle 通过 Secret 挂载。
- Kubernetes MCP 使用专用 ServiceAccount `mcp-system:k8s-ro`，只有 Pod、事件、Pod 日志和命名空间的只读权限，Token 自动轮换；可见的命名空间由 `exports.yaml` 的规则再收窄。写权限通过独立清单和配置显式启用。
- 管理端口 8081 仅允许受控运维网络，Agent 端口 8080 仅允许接入命名空间；不要将两者同时公开。初始化时用 `kubectl exec deploy/<release> -- airlock account setup-token` 生成 setup token（所有副本共享，端口转发到任一 Pod 都可用）。
- 日志通过 stderr 接入持久采集系统，Hash 链按进程而非跨副本建立。不要依赖容器临时文件保存审计或取证记录。
- [airlock Chart](../charts/) 是配置载体，部署必须提供环境实际 values；[MCP 部署说明](../deploy/mcp-servers/README.md) 提供第三方 MCP 上游 Chart 的直接安装命令，本仓库 `charts/` 只维护 airlock。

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

最小只读导出规则写入 `exports.yaml`：

```yaml
rules:
  - upstream: k8s
    match:
      - pods_get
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
`storage.mode: sqlite` 时使用有界内存，`postgres` 时存入 Redis；
Redis 每个会话最多保留八份临时结果。具备分块索引的数组按页读取，计数只读取索引。
传输层分别用 `airlock.mcp.http.response.bytes` 和 `airlock.mcp.stdio.message.bytes` 记录写出的响应体和消息字节数，包含协议分帧。
在 artifact 模式下，HTTP 初始化返回标准 `Mcp-Session-Id`。客户端须在后续工具调用和 `read_artifact` 中回传该 ID。
会话绑定已认证主体，空闲 30 分钟后过期，也可用 HTTP DELETE 结束。单机使用本地内存，
HA 使用 Redis 共享会话和临时结果，后续请求可以由任意副本处理。Redis 不可用时报错。
已有客户端可继续用 `X-Airlock-Session` 保持原会话范围。没有稳定会话且需要转存时返回工具错误。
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

## 模块化多协议网关（`a2a` 与 `llm`）

`a2a` 与 `llm` 均为可选独立协议层，未开启 `enabled: true` 时不挂载任何路由也不产生运行时开销，需要重启生效。

### A2A 协议网关（`a2a`）

暴露 `GET /.well-known/agent.json`（按主体角色/租户裁剪的聚合 Agent Card）与 `POST /a2a`（`tasks/send`、`tasks/sendSubscribe`、`tasks/get`、`tasks/cancel`），自动校验下游 Card 指纹漂移并维护不可变人类根主体的 `delegationChain`（防止委托循环与跳数越界）：

```yaml
a2a:
  enabled: true
  publicUrl: https://airlock.example
  maxHops: 4
  cardPollSeconds: 60
  agents:
    ops:
      endpoint: https://ops-agent.internal:8443
      secretRef: vault:a2a/ops#token
      roles: [sre]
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
      roles: [sre, eng]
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
