# airlock

airlock 是面向运维场景的通用 MCP 安全网关（Go 1.27）。任何标准 MCP 客户端都可以通过 stdio 或 Streamable HTTP 接入。网关对每个请求依次做身份认证、按角色和租户裁剪能力、参数校验、运维语言规范化（Shell、MySQL、K8s Manifest/Patch、PromQL/LogQL、Redis）、四层 OPA 决策、写操作两阶段审批、出口脱敏，并写入防篡改审计。

**网关只接 MCP Server**（stdio 或 Streamable HTTP），不内置任何原生驱动。Kubernetes、Linux 主机（SSH）、数据库、云 API、作业平台都通过各自独立的 MCP Server 接入，例如 `kubernetes-mcp-server`、Grafana MCP、SSH MCP Server。资源级权限由下游自己的最小权限身份兜底，网关只负责下游管不到的部分：Agent 和角色到 server 的路由、写操作人工审批、OPA 运维红线与变更窗口、出口脱敏与提示词注入检测、统一审计。

架构见 [docs/architecture.md](docs/architecture.md)，演进计划见 [docs/architecture-plan.md](docs/architecture-plan.md) 与 [docs/v2-plan.md](docs/v2-plan.md)。

## 3 步接入一个 MCP 后端

以集群内单实例 `kubernetes-mcp-server` 为例（部署清单见 [deploy/kubernetes-mcp](deploy/kubernetes-mcp/README.md)）。这个服务本身不持有任何凭据：只读调用使用 `k8s-ro` 账号的短期 Token，写调用在审批通过后才使用 `k8s-rw` 账号的短期 Token，均由 airlock 按调用签发。

1. **配 upstream**（`config/upstreams.k8s-mcp.example.yaml`）：

   ```yaml
   upstreams:
     k8s: {transport: http, endpoint: http://k8s-mcp.mcp-system.svc.cluster.local:8080/mcp}
   ```

2. **写规则**（`config/exports.k8s-mcp.example.yaml`）。用通配符批量暴露，不用逐个手写工具和 Schema：

   ```yaml
   rules:
     - {upstream: k8s, match: ["pods_exec", "resources_delete"], risk: unknown}   # 永不暴露
     - {upstream: k8s, match: ["resources_scale", "resources_create_or_update", "pods_delete", "pods_run"], risk: write, scope: upstream, secretRef: "exec:k8s-rw", roles: [sre], approval: true}
     - {upstream: k8s, match: ["*"], exclude: ["*secret*", "configuration_view"], risk: read, scope: upstream, secretRef: "exec:k8s-ro", roles: [observer, dev, sre]}
   ```

   暴露名为 `<upstream>.<下游工具名>`（可用 `prefix` 改）。同名的显式 `tools:` 条目优先；多条规则命中同一工具时，排在前面的规则生效（所以永不暴露和写工具的规则写在前面）；`risk: unknown` 表示永不暴露；没有被任何规则命中的工具一律隐藏。规则暴露的工具会拒绝 Schema 之外的参数。

3. **锁定下游描述**：

   ```sh
   airlock exports sync -c config/airlock.k8s-mcp.example.yaml          # 查看新增、变更、移除
   airlock exports sync -c config/airlock.k8s-mcp.example.yaml --write  # 审查后写入 exports.k8s-mcp.example.lock.yaml
   ```

   `sync` 调用下游的 `tools/list`，按规则筛选，记录每个工具的完整描述（名称、说明、注解、输入输出 Schema）及其 SHA-256，写入 `exports.yaml` 旁边的 `*.lock.yaml`。网关只暴露锁文件里记录的工具。启动时和运行时一旦发现下游描述与锁文件不一致，就拒绝启动或暂停该工具。手动改过的锁文件会因指纹不符被拒绝。CI 中可用 `sync --diff`：锁文件过期时返回非零退出码。

示例锁文件是用 `kubernetes-mcp-server` v0.1.3 实际生成的。换版本后请重新执行 `sync`。

## Headless 审批 API

审批不绑定任何 IM 厂商，三种方式可自由组合：

- **通知**（可选）：`approval.notify[]` 向通用 Webhook、飞书、钉钉、企微或 Slack 单向推送（支持 HMAC 加签），通知里带计划 ID 和直达链接 `review_url`。
- **Web 审批**：链接由 `approval.reviewUrl` 加上 `plan=<id>` 拼成（保留已有查询参数和 `#` 片段，已有的 `plan` 参数会被替换），一般指向管理端口上的控制台，如 `reviewUrl: https://airlock.example:9443/ui/` → `https://airlock.example:9443/ui/?plan=<id>`。`serve --ui` 打开该链接后自动切到审批中心并定位这条计划，展示影响范围、会签进度、Dry-Run 和 6 位 TOTP 表单；未登录时先 SSO 登录或填写 Reviewer Token，登录回来后继续定位。`plan` 只接受 UUID，其他值忽略。`reviewUrl` 必须是 http(s) 地址。
- **飞书卡片**（可选）：`approval.lark` 卡片 2.0 长连接，不配置就不启动，没有运行时开销。

也可以由上层编排平台直接调用 Headless API。审批方用独立的审批人凭据（Bearer、mTLS 或带 `approver` 角色的 OIDC）调用：

```sh
curl -H "Authorization: Bearer $REVIEWER_TOKEN" https://airlock.example/approvals/$PLAN_ID          # 查看计划、影响和 Dry-Run 差异
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" https://airlock.example/approvals/$PLAN_ID  # 批准（计入会签）
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" https://airlock.example/approvals/$PLAN_ID/reject
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" -d '{"reason":"SEV1"}' https://airlock.example/approvals/$PLAN_ID/break-glass
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" -d '{"state":"succeeded"}' https://airlock.example/approvals/$PLAN_ID/resolve
```

列出待审批或待对账的计划：`GET /approvals?state=planned&owner=&tool=&limit=50`（`limit` 为 1 到 200，默认 100）。也可以用自带的 CLI，令牌只从环境变量读取：

```sh
export AIRLOCK_URL=https://airlock.example AIRLOCK_REVIEWER_TOKEN=...
airlock approval list --state unknown
airlock approval view $PLAN_ID
airlock approval approve $PLAN_ID
airlock approval approve $PLAN_ID --totp 123456   # 开启 TOTP 时带上验证器 App 的当前 6 位码
airlock approval resolve $PLAN_ID --state succeeded
```

**TOTP 二次核验**：在 `reviewers[]` 上设 `totpSecret`（`${VAR}` 引用的 Base32 密钥，至少 80 位），该审批人的批准和破窗请求必须在请求体带 `"totp": "123456"`。`approval.requireTotp: true` 时所有审批人都必须带有效验证码，没有配置密钥的审批人（包括共享的 `approverToken`）无法批准。验证码按 RFC 6238 计算（HMAC-SHA1、6 位、30 秒步长），允许前后各偏一步；同一审批人在同一时间步的验证码只能用一次，多副本时通过 Redis 共享已用记录。验证码绑定审批人身份，只经过审批通道，不会进入 Agent 上下文。校验失败返回 `403 totp_invalid`，审计记一条 `totp_rejected`（不记录验证码）。只用 OIDC 登录的审批人可以只写 `subject` 和 `totpSecret`，不写 `token`。

**审批后自动执行与状态查询**：`approval.autoExecute: true` 时，计划一旦达到会签人数（或被破窗批准），网关就在后台以发起计划的身份执行它：重新走一遍策略、计划哈希校验、审计意图和 CAS 领取，所以即使 Agent 同时调用 `gateway.execute_plan` 或多个副本同时收到审批，一个计划也只执行一次。审批接口立即返回，不等待执行。Agent 用只读工具 `gateway.plan_status`（参数 `plan_id`）查询状态（`planned`、`approved`、`executing`、`succeeded`、`failed`、`unknown` 等）、已批准人数和脱敏后的结果摘要（最多 1 KB），只能查自己的计划；计划过期后不可再查。执行在领取前就被拒绝（如策略已变更）时，计划记为 `failed`，摘要里是拒绝原因码。终态都会触发 `succeeded` / `failed` / `unknown` 通知。

**限时提权窗口（JIT）**：故障处理时可以为某个 Agent 开一个限时、限范围的写窗口，窗口内它的写操作不再逐条审批。一名审批人发起（`POST /grants`，或 `airlock approval grant request --subject sre-bot --env production --namespace orders --ttl 1h --reason INC-42`），必须写明主体、环境和至少一个 `namespaces` 或 `upstreams`，时长 60 秒到 `approval.jitMaxSeconds`（默认 4 小时）。另一名持 `break-glass` 或 `jit-approver` 角色的审批人批准后窗口生效（`grant approve <id> --totp 123456`，TOTP 规则同计划审批）；发起人和窗口主体本人都不能批准。待批准的申请 10 分钟后失效。窗口内命中范围的写调用跳过逐条审批，但强制 `recordForensics`：没有配置 `audit.forensicsFile` 或取证写入失败时调用被拒绝；审计事件带 `jit_grant` 字段。窗口不会放行策略拒绝，也不会绕过要求两人以上会签的操作。`grant revoke <id>` 随时结束窗口；吊销或到期后立即恢复逐条审批，窗口内创建但尚未执行的计划也需要重新审批。窗口和计划存在同一个审批库里，多副本共享。

**飞书 / Lark 卡片审批**：配置 `approval.lark`（`domain` 为 `feishu`、`lark` 或私有部署的 https 地址，`appId`、`appSecret`，`receiveIdType` 为 `chat_id` 或 `open_id`，`receiveId`），并在 `reviewers[]` 上写 `larkOpenId`。新计划会发一张卡片 JSON 2.0 卡片，只显示计划 ID、工具、影响、发起人、会签进度和过期时间，不含工具参数；卡片里有一个表单，包含 6 位 TOTP 输入框（`totpCode`）和批准按钮，拒绝按钮在表单外。网关用自建应用的 WebSocket 长连接接收点击回调，不需要公网回调地址。点击者的 `open_id` 必须对应登记的审批人，批准时校验 TOTP，验证码只经过飞书和网关，不进入 Agent 上下文。审批结果和执行终态都会原地更新同一张卡片，表单在计划决定后消失。卡片上的点击和 HTTP 审批一样记审计。

返回码：`204` 成功；`400` 请求体不符合约定（含未知字段、超长 `reason`、非法 `state`），返回体为 `{"error":"invalid_request","message":...}`；`403` 自审、缺少审批角色、跨站请求或 TOTP 校验失败（`totp_invalid`）；`404` 计划不存在、已过期或 ID 不合法；`409` 状态不允许（如已批准或已执行）；`429` 超出频率限制。审批通过后，Agent 调用 `gateway.execute_plan` 执行计划。完整定义见 `api/openapi.yaml`。

无状态 HTTP 模式下，如果希望多次请求的假名保持一致，可以在 `/mcp` 请求中带上 `X-Airlock-Session: <8 到 128 位标识>`。会话按调用主体隔离；不带这个头时，每个请求使用独立的假名会话。

## stdio 单机示例

`config/airlock.example.yaml` 是最小用法：网关以子进程启动 Kubernetes MCP，只暴露 Pod 列表、Pod 详情和事件列表。完整生产配置见 `config/airlock.production.example.yaml`。

stdio 子进程的 `stderr` 由网关接管：每行截断到 4KB、按速率限流，再经 `egress` 标准 DLP 脱敏后写入 `slog`（`upstream` 标签）。每个 stdio upstream 保留最近 100 行脱敏输出，可在 `airlock status`（`--stderr-lines` 控制显示行数）与 `GET /admin/status` 中查看，便于排查 `npx`/`uvx`/脚本启动失败；`airlock check` 连接失败时也会附上最后几行。

## 运行

```sh
GOWORK=off go build -buildvcs=false -o ./bin/airlock .
./bin/airlock serve --config ./config/airlock.example.yaml
```

将示例中的二进制、子 MCP 配置和 kubeconfig 路径替换为部署路径。按目标命名空间为 Kubernetes MCP 配置专用的只读身份。建议只配置一个 kubeconfig 集群上下文。把网关二进制和 `--config` 参数填到所用 MCP 客户端的 stdio 配置中。也可以通过环境变量 `AIRLOCK_CONFIG` 指定入口配置。

- `config/airlock.example.yaml` 绑定身份、命名空间和审计配置。
- `config/upstreams.example.yaml` 声明本地子进程命令。通过 `passEnv` 显式传入需要的环境变量。
- `config/exports.example.yaml` 声明公开名称、后端、下游工具、风险和调用参数 Schema。新增 stdio 后端后更新两份配置并重启网关。
- JSONL 默认写入配置目录下的 `audit.jsonl`。可启用 `auditStderr` 供宿主采集。stdout 专用于 MCP 协议。审计事件记录参数数量和状态，省略原始参数和下游结果。默认写入失败时返回错误并扣留查询结果。`auditFailure: warn` 可允许查询结果返回并记录告警。

## 验证

```sh
make fix
make build
make vet
make policy-test
make test
make bench
```

集成测试启动假 stdio MCP 子进程，使用 MCP SDK 客户端调用网关并验证进程退出。测试无需 Kubernetes。Kubernetes 示例可单独运行，HTTP、Grafana 和审批见下文。

## HTTP 与 Grafana

使用 `config/airlock.http.example.yaml` 启动 HTTP 模式。通过环境注入独立的 Agent、审批人和 Grafana 凭据。监听地址默认由示例绑定环回。生产环境通过认证后的 TLS 入口代理 `/mcp`，审批接口仅向审批方的网络开放。网关内部以配置中的固定身份识别 Agent，一套 Agent Token 对应一个网关身份。

- `/mcp` 使用 Streamable HTTP，要求 Agent Bearer Token。
- `GET /healthz` 检查进程响应，`GET /readyz` 探测已连接的 MCP 下游。
- 远程 MCP 支持 HTTPS、Bearer、指定认证 header 和附加 CA。无凭据的受信网络可使用 HTTP。
- Kubernetes 继续使用命名空间级只读 RBAC。Grafana 的 `scope: upstream` 依赖下游只读身份划定数据范围。工具结果统一标为不可信数据，脱敏后按行数及字节限制截断。
- 读取可配置 `timeoutSeconds`、`retries`、`concurrency` 和 `ratePerSecond`。崩溃或超时会使当前会话失效，后续调用或探针按退避重新连接。超时会终止发生超时的本地子进程。
- 长耗时工具：Agent 在 `tools/call` 中带 `progressToken` 时，下游的 `notifications/progress` 会实时转发给 Agent。网关给下游另发一个自己的 token；进度消息经过与结果相同的脱敏和控制符清洗，单条最多 512 字节。

## 多集群路由（`routeByArg`）

一个暴露工具可以按参数路由到多个 upstream，例如同一组 Kubernetes 工具对应 dev 和 prod 两个集群：

```yaml
rules:
  - name: k8s-read
    prefix: "k8s."
    routeByArg:
      arg: cluster
      strip: true
      targets:
        dev:  {upstream: k8s-dev,  environment: dev,        secretRef: exec:k8s-dev-ro}
        prod: {upstream: k8s-prod, environment: production, secretRef: exec:k8s-prod-ro}
    match: ["*_get", "*_list", "*_log*", "events_*"]
    exclude: ["*secret*"]
    risk: read
    scope: upstream
```

- 网关把 `cluster` 作为必填枚举（`[dev, prod]`）注入暴露给 Agent 的 `inputSchema`，非法值在 Schema 校验阶段就被拒绝。
- OPA 看到的 `input.env` 取自命中目标的 `environment`，不采用调用方或模型给出的环境；路由信息同时记录在 `input.facts.route`。
- `strip: true` 时，转发前去掉 `cluster`，下游无需认识这个参数。
- `exports sync` 为每个目标 upstream 分别锁定指纹。同名工具在各目标上的描述必须完全一致，否则加载失败，提示先对齐下游版本。
- 路由规则必须设置 `prefix`；凭据写在各目标的 `secretRef` 上，不写在规则上。

## 参数锁（`paramLocks`）

`exports.yaml` 的 `tools[]` 与 `rules[]` 可以用一行声明把某些参数钉死，例如只允许查看 `production` 命名空间：

```yaml
rules:
  - name: k8s-prod-read
    prefix: "k8s."
    upstream: k8s-prod
    match: ["pods_get", "pods_list"]
    risk: read
    scope: namespace
    paramLockMode: reject     # reject（默认）| override
    paramLocks:
      namespace: production
    roles: [sre, dev]
```

- 暴露给 Agent 的 `inputSchema` 保留锁定字段并标注 `const`，模型无需试错。锁定值必须满足字段自身的 Schema，且不能锁定 `routeByArg` 的路由参数。
- 网关在 Schema 校验、`canonicalizer` 与 OPA 之前处理锁：`reject` 模式下传入其他值直接拒绝（拒因 `param_locked`），`override` 模式下强制覆写；两种模式下省略的字段都会自动补上锁定值。因此策略、审计和下游看到的都是真实生效的参数。
- 只收紧不放宽：OPA 义务 `forcedArgs` 与静态锁对同一字段给出不同值时，网关 Fail-Closed 拒绝（`forced_args_conflict`）。

## 两阶段执行

1. 调用写工具（如 `k8s.scale_deployment`）生成计划。Agent 只能传符合工具 Schema 的参数。
2. 审批人持独立凭据（`approverToken`、`reviewers` 或带 `approver` 角色的 OIDC 用户）通过 `GET /approvals/{id}` 检查计划（含 Dry-Run 差异），再用 `POST /approvals/{id}` 批准，或用 `POST /approvals/{id}/reject` 拒绝。请求人不能审批自己的计划；策略要求会签时需要多名不同审批人。持 `break-glass` 角色可用 `POST /approvals/{id}/break-glass` 紧急放行，所有通知渠道会收到复核提醒。生产写操作和显式要求审批的操作均需要审批。计划有效期为十分钟。
3. Agent 调用 `gateway.execute_plan`。网关重新校验参数、复核策略与审批，并校验 `plan_hash`（工具、规范化参数、目标指纹和策略版本）。参数、工具定义或策略版本变化后计划作废。随后先写审计意图，再原子领取计划并执行。已提交的计划返回原结果。状态不明的提交进入 `unknown` 状态，不自动重试。

`risk: write` 的工具直接指向 MCP server 的下游工具。写工具必须声明 `impact`、使用封闭参数 Schema，且不能重试。下游返回的 `executionId`（或 `jobId`、`operationId`、`id`）记为审计事件的 `execution_id`；声明了 `statusTool` 的工具由 Reconciler 查询最终状态。作业平台（如 AWX）也通过它自己的 MCP Server 接入，模板和 inventory 由下游固定。

计划的每次状态变化都可以推送到通知渠道：`approval_requested`、`break_glass`、`approved`、`rejected`、`expired`、`succeeded`、`failed`、`unknown`。每个渠道用 `events` 选择要接收的事件，不配置时只接收需要审批人处理的 `approval_requested` 和 `break_glass`。过期由后台每 30 秒扫描一次；多副本共享 SQL 存储时，同一计划的过期通知只发一次。通知内容不含工具参数和执行结果。每个渠道可以设 `secret`（`${VAR}` 引用的签名密钥）：通用 `webhook` 渠道附带 `X-Airlock-Timestamp`（Unix 秒）和 `X-Airlock-Signature: v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>`，接收方重算签名并拒绝过旧的时间戳；飞书和钉钉按各自自定义机器人的加签规范生成 `timestamp` 和 `sign`（飞书写在请求体，钉钉写在 URL 查询参数）。Slack 和企微的 Webhook 没有加签机制，配置 `secret` 会报错。

**审批库落盘加密**：计划文档里有待审批写操作的参数和执行结果摘要。设置 `approval.encryptionKey`（32 字节主密钥，base64 或 hex）后，SQLite / PostgreSQL 中 `airlock_plans.document` 列的每条记录用独立随机盐经 HKDF-SHA256 派生子密钥，再用 AES-256-GCM 加密，计划 ID 作为附加认证数据：篡改密文、把一条记录的密文挪到另一个计划、或换错主密钥都无法解密。已有的明文记录在加密开启后仍可读，之后写入的都是密文。`approval.requireEncryption: true` 时没有密钥无法启动，读到明文记录直接报错。生成密钥：`openssl rand -base64 32`。

默认的内存审批存储随进程重启清空，只适合单副本。多副本或要求跨重启恢复时，设置 `approval.store: sqlite`（单机持久化）或 `postgres`（多副本，CAS 原子领取）。stdio 模式适用于查询及无需审批的计划，人工审批入口在 HTTP 模式提供。

## 生产部署

`config/airlock.production.example.yaml` 展示了全部能力：

- **端口隔离**：`adminListen` 把管理面（`/approvals`、`/grants`、`/admin`、`/ui`）挪到独立监听，`listen` 只剩数据面 `/mcp` 与 `/healthz`、`/readyz`：数据面端口上访问管理路由返回 404，管理端口上访问 `/mcp` 也返回 404。两个端口共用 `tls` 证书，一起启动、一起优雅退出，任一端口出错两者都停。建议端口：开发 `listen: 127.0.0.1:8080` + `adminListen: 127.0.0.1:8081`，生产 TLS `listen: 0.0.0.0:8443` + `adminListen: 0.0.0.0:9443`（指标 `9464`）；`adminListen` 不能与 `listen`、`metrics.listen` 冲突（同端口且主机相同或任一为通配地址即视为冲突），也可用 `AIRLOCK_ADMIN_LISTEN` 覆盖。不配置时所有路由共用一个端口，便于单机开发；生产环境或非本机监听时，若配了 `adminToken`、审批人或 OIDC，`airlock check` 会告警。Helm Chart 默认开启 `8081` 管理端口，NetworkPolicy 分别用 `ingressNamespaces`（数据面）和 `adminNamespaces`（管理面）放行。
- **身份**：`identities`（每个 Agent 一个 Token 或证书 CN，带租户、角色、可用环境）、`oidc`（JWT + JWKS）、`tls.clientCaFile`（mTLS）。`tools/list` 只返回调用者可见的工具。
- **策略**：`policy.directory` 放自定义 Rego 和 `data.json`（封网窗口、夜间禁写、P0 会签、命令授权，示例见 `config/policy/`）；`policy.bundleUrl` 拉取签名 Bundle 并热切换；`policy.shadowDirectory` 灰度对比。
- **资产**：`assetsFile` 是可信资产库。工具用 `canonical.assetArg` 指向资产，环境和等级以资产库为准。
- **运维语言规范化**：工具用 `canonical: {kind, arg}` 声明哪个参数是命令或查询，网关把它解析成结构化事实交给 OPA，在请求到达下游 MCP 之前拦截：
  - `shell`：Shell 语法树（破坏性命令、管道到解释器、敏感重定向等）。
  - `sql`：MySQL 8.0 语法（TiDB parser，支持 CTE、窗口函数、JSON 操作符），只允许单条语句；无 `WHERE` 的写、生产 DDL、读工具执行写语句会被拒绝。`dialect` 默认 `mysql`，`postgres` 预留。
  - `k8s_manifest`：单/多文档 YAML、JSON、合并补丁和 JSON Patch；拒绝 `privileged`、`hostNetwork` / `hostPID` / `hostIPC`、敏感 `hostPath`（`/`、`/etc`、`/var/run/docker.sock` 等）和危险 capability（`SYS_ADMIN` 等）。
  - `promql` / `logql`：拒绝能匹配全部序列的选择器（如 `{__name__=~".+"}`）；时间窗超过 `maxQueryRangeSeconds`（默认 7 天）、子查询嵌套超过 `maxSubqueryDepth`（默认 1）、或不带 `namespace`/`service`/`job`/`app` 标签且时间窗超过 1 小时的查询也会被拒绝。`requiredLabels` 可改这组标签；上限写在策略数据 `settings.environment` 里。
  - `redis`：命令名大小写、多余空白和引号都会规范化；拒绝 `KEYS`、`FLUSHALL`、`FLUSHDB`、`CONFIG SET`、`EVAL`/`EVALSHA`/`FCALL`、`DEBUG`、`SHUTDOWN`、`REPLICAOF`、`MODULE`、`MONITOR` 等，以及读工具里的写命令；`GET`、`TTL`、`HGETALL`、`SCAN`、`INFO`、`CONFIG GET` 正常放行。
- **审批**：`approval.store: postgres` 支持多副本；`notify` 接飞书、钉钉、企微、Slack；`reviewers` 带角色（`break-glass` 可紧急破窗）。
- **死循环熔断**：`limits.maxCallsPerSession` 限制单个 MCP 会话的调用总数（会话最后一次调用 1 小时后计数清零；stdio 进程算一个会话；不带 `X-Airlock-Session` 的无状态 HTTP 请求没有会话预算）。`limits.repeatFailureLimit` 在同一会话里同一工具、同一组参数（与键顺序无关）连续失败达到阈值后，直接拒绝后续相同调用，不再到达策略和下游；成功一次即清零，失败计数 15 分钟无新失败后过期，换参数排障不受影响。Agent 收到 `repeated_failure` 或 `session_budget_exceeded`，审计结果为 `loop_blocked`。配置 `redis` 时计数在副本间共享，计数器不可用时拒绝调用。
- **共享状态**：`redis` 承载四维限流（`limits`）、会话假名盐和描述漂移标记。任一副本发现某个 upstream 的工具描述与锁定指纹不一致，所有副本立即暂停这个 upstream 的全部工具调用；更新锁文件并重载后恢复，或在复核后调用 `POST /admin/upstreams/{upstream}/resume` 解除。
- **凭据写法**：所有凭据字段（`authToken`、`approverToken`、`adminToken`、`identities[].token`、`reviewers[].totpSecret`、`oidc.uiClientSecret` / `uiSessionKey`、`approval.dsn` / `encryptionKey`、`approval.lark.appId` / `appSecret`、`approval.notify[].url` / `secret`、`redis.password`、`secrets.vault.token`、`audit.clickhouse.password`、`upstreams.*.secret`、`metrics.token`）只接受整值 `"${ENV_NAME}"` 环境变量引用，写明文、`$VAR`、`Bearer ${VAR}` 或旧的 `*Env` 键都会在加载时报错，避免密钥被提交进 Git。只有这些字段会解析 `${...}`，描述、正则、Schema 等其他字段里的 `$1`、`${foo}` 原样保留。凭据在内存中是 `SecretString`：日志、`%+v`、JSON 序列化和配置快照里一律显示 `[REDACTED]`。YAML 流式写法（`{token: ...}`）中必须加引号。`upstreams[].passEnv` 是 stdio 子进程的环境变量透传白名单，不是凭据，保持不变。
- **凭据**：`secretRef` 支持 `env:`、`exec:`（KMS / STS 助手，如 `kubectl create token`）、`vault:`（含动态租约撤销），按调用作为 Bearer Token 发给 HTTP MCP server。
- **审计**：`audit.hashChain` 防篡改链；`forensicsFile` + `forensicsPublicKeyFile` 用 HPKE（ML-KEM-768 + X25519）加密取证，网关只持有公钥；ClickHouse 和 Syslog 外送；`logFile` 让日志同时写入 stderr 和该文件。
- **传输安全**：HTTP server 可配 `certFile` / `keyFile` 做出站 mTLS（配合 `caFile`）；`redis` 支持 `tls`、`caFile`、`certFile`、`keyFile`。入站证书、出站客户端证书和 Redis 客户端证书在文件变化后的下一次握手自动重载，适配 cert-manager 轮换，无需重启。`tls.requireDownstreamTls` 让非本机的 `http://` server 成为加载错误，`tls.requireDownstreamMtls` 还要求每个非本机 server 配客户端证书；本机（`127.0.0.1`、`localhost`）server 不受这两条约束。`check` 会对非本机明文下游和明文 Redis 给出告警。原生不支持 mTLS 的社区 MCP Server 可以套 `deploy/mtls-sidecar` 的 nginx Sidecar。
- **下游**：只有 `transport: stdio | http` 两种 MCP server；stdio 子进程可配 `sandbox`。示例中的 `ssh` server 是独立的 SSH MCP Server，命令仍经过网关的 Shell 语法树规范化和 `command_grants.rego` 命令授权。
- **出口**：工具输出会做提示词注入启发式检测（指令覆盖、角色伪装、诱导调用工具、索取凭据，以及藏在 base64 里的同类内容）。命中时信封带 `injectionSuspected: true`，具体信号名只记入审计的 `injection` 字段，指标 `airlock_egress_injection_suspected_total` 计数。策略下发义务 `blockPromptInjection: true` 时直接扣留结果。
- **出口脱敏**：默认的 `standard` 档只拦截凭据、密钥、私钥、Token、DSN 密码和个人敏感信息（手机号、身份证、银行卡），保留集群内域名（如 `*.svc.cluster.local`）、内网 IP、`trace_id`、Pod UID、提交号和镜像摘要，方便排障；`strict` 档再隐藏主机名、IP 和邮箱，可配合假名化。内置规则覆盖 GitLab、Vault、Grafana、OpenAI / Anthropic 等运维常见 Token，以及 `Cookie` / `Set-Cookie` 和 kubeconfig 的 `client-key-data`。`egress.customRules` 可以补充企业内部 Token 的正则，`egress.allowKeys` 可以补充不做高熵检测的字段名。返回给模型的信封只有 `kind`、`tool`、`traceId`、`data`，脱敏计数、截断标记和注入标记只在发生时出现；估算 Token 数记入审计（`estimated_tokens`）和指标。
- **插件签名**：`plugins.publicKeyFile`（Ed25519 PEM 或 ML-DSA-65 base64 公钥）配合 `plugins.requireSignature: true`，安装、校验和启动时都要求 `plugin.sig` 有效；插件目录里任何文件或可执行位变化都会导致验签失败。

Kubernetes 部署使用 `deploy/helm/airlock`（网关 + 签名 Bundle 控制面、HPA、PDB、NetworkPolicy，可选 gVisor RuntimeClass）。OTel Collector 配置见 `deploy/otel-collector.yaml`。审批与管理接口见 `api/openapi.yaml`。

## 运维命令

```sh
airlock policy test internal/policy config/policy                    # Rego 测试（CI 门禁）
airlock policy build --dir policy --signing-key key.pem --out b.tar.gz # 签名 Bundle
airlock policy shadow -c airlock.yaml --candidate next/ --input inputs.jsonl
airlock audit verify audit.jsonl                                       # 校验 Hash 链，定位被改动的行
airlock audit query audit.jsonl --trace $TRACE_ID                      # 按信封里的 traceId 取出一次调用的全部记录
airlock audit query audit.jsonl --subject sre-bot --outcome denied --since 2h [--json]
airlock status --url https://airlock.example                           # upstream 健康、熔断、漂移暂停、锁文件版本、stdio stderr 尾部（AIRLOCK_ADMIN_TOKEN）
airlock audit keygen --out-dir /secure                                 # 生成取证密钥对（私钥离线保存）
airlock audit decrypt --private-key forensics.key forensics.jsonl [trace-id]
airlock policy mldsa-keygen --out-dir /secure                          # ML-DSA-65 Bundle 签名密钥
airlock exports pin -c airlock.yaml                                 # 查看下游描述指纹
airlock policy serve --dir policy --signing-key key.pem                # 签名 Bundle 服务
airlock check -c airlock.yaml [--json]                                # 上线前体检，有失败项时退出码非零
airlock plugin keygen --algorithm ed25519 --out-dir /secure            # 插件签名密钥（也可 ml-dsa-65）
airlock plugin sign --key /secure/plugin.ed25519.key ./my-plugin       # 打包前写入 plugin.sig
airlock plugin install github:acme/grafana_ext@v1.4.0 -c airlock.yaml  # 远程安装（需验签公钥或 --sha256）
airlock plugin upgrade ./grafana_ext-1.5.0.tar.gz -c airlock.yaml      # 原子升级，失败自动回滚
airlock plugin uninstall grafana_ext -c airlock.yaml                   # 仍启用时需先移除配置或 --force
airlock serve -c airlock.yaml --ui                                     # 开启内嵌管理控制台 /ui（仅 HTTP 模式）
```

`audit query` 支持按 `--trace`、`--tool`、`--subject`、`--outcome`、`--plan` 和时间段（`--since` / `--until`，RFC 3339 或"多久以前"如 `2h`）筛选，普通和 Hash 链格式的审计文件都能读，`--json` 输出匹配的事件（JSONL），只读不校验链（校验用 `audit verify`）。`status` 调用管理接口 `GET /admin/status`，并行探测每个下游（MCP ping，3 秒超时），列出健康状况、熔断器状态（`closed` / `open` / `half_open`）、是否因描述漂移暂停、已锁定的工具数，以及配置版本、策略版本和锁文件的 SHA-256。

`check` 一次检查配置、环境变量、凭据签发（env/exec/Vault）、策略编译与 `*_test.rego`、下游 MCP 连通性与锁文件指纹、非 MCP 后端的 TCP 连通、SQLite/Postgres/Redis，以及审计、日志和取证路径是否可写。每个失败项都附修复建议。

热加载：`kill -HUP`、修改配置文件（10 秒内生效），或 `POST /admin/reload`。工具、策略、锁文件和后端都可以热加载，旧连接会留出宽限期后再关闭；只有插件变更需要重启。

## 管理控制台（可选，`--ui`）

默认不提供任何 Web 界面。`airlock serve --ui` 在 HTTP 模式下额外挂载 `/ui`：页面是编译进二进制的原生 HTML/CSS/JS（`go:embed`，无 Node.js 构建、无外部 CDN），不开启时 `/ui` 返回 404。

- **审批中心**：查看待审批计划及详情，填写 6 位 TOTP 后同意或拒绝；申请、批准、吊销 JIT 窗口。
- **运行观测**：各 upstream 的健康、熔断、漂移暂停（可一键调用 `POST /admin/upstreams/{upstream}/resume`）和 stdio 脱敏 `stderr`。
- **审计检索**：调用只读接口 `GET /admin/audit?traceId=&tool=&subject=&outcome=&limit=`（读取 `auditFile`，返回最新的匹配事件，默认 100 条、最多 500 条；未配置本地审计文件时返回 501）。
- **配置与插件**：只读查看 upstream、导出工具（含参数锁）和已安装插件（`GET /admin/snapshot`）；YAML 生成器在浏览器本地生成 `upstreams.yaml` / `exports.yaml` 片段供下载，**不会写入网关**，改动仍走 Git 评审和 `exports sync`。

控制台本身不持有权限：所有操作都调用现有的鉴权接口。默认由操作者输入 Reviewer / Admin Token，只保存在当前标签页的 `sessionStorage`。

**SSO 登录（可选）**：在 `oidc` 下配置 `uiClientId` 后，页面右上角出现【SSO 登录】。网关作为 BFF 走 Authorization Code + PKCE（S256，带 `state` 与 `nonce`）：

```yaml
oidc:
  issuer: https://idp.example/realms/ops
  audience: airlock
  jwksUrl: https://idp.example/realms/ops/protocol/openid-connect/certs
  uiClientId: airlock-console                       # IdP 中的 Web 客户端
  uiClientSecret: "${AIRLOCK_UI_CLIENT_SECRET}"       # 可选；公共客户端可省略
  uiRedirectUrl: https://airlock.example/ui/auth/callback
  uiScopes: [profile]                               # 自动追加 openid
  uiSessionKey: "${AIRLOCK_UI_SESSION_KEY}"           # 32 字节 hex/base64；多副本必须共享
```

- IdP 侧注册回调地址 `https://<网关>/ui/auth/callback`（仅 localhost 允许 http），并确保签发的 **access token 是 JWT**、`aud` 含 `oidc.audience`、带 `rolesClaim` 中的 `approver` / `admin` 角色；IdP 的 discovery、授权与 token 端点须为 https。
- 网关后端兑换 Token、校验 `id_token` 的签名、`iss`、`aud` 与 `nonce`，再把 access token 放进 AES-256-GCM 加密的 `HttpOnly; SameSite=Strict` 会话 Cookie（HTTPS 时带 `Secure`，有效期不超过 Token 的 `exp`）。浏览器脚本读不到 Token，`GET /ui/auth/me` 只返回 `subject` 与 `roles`。
- 每个请求都用 Cookie 中的 Token 重新走与 Bearer 完全相同的 OIDC 验签和角色过滤：只有 approver 角色的会话访问 `/admin/*` 仍是 401，审批仍需 TOTP；请求带 `Authorization` 头时优先使用 Bearer。Cookie 只对 `/approvals`、`/grants`、`/admin` 生效，`/mcp` 不接受。配置 `adminListen` 时，`uiRedirectUrl` 要指向管理端口。
- `POST /ui/auth/logout` 与所有写接口一样经过 `http.CrossOriginProtection`，跨站请求返回 403。CSP 的 `connect-src 'self'` 不变，IdP 无需配置 CORS。
- 未设置 `uiSessionKey` 时每次启动随机生成密钥（重启后需重新登录）；未开 `--ui` 或未配 `uiClientId` 时 `/ui/auth/*` 返回 404。

`/ui` 响应带严格 CSP（`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'` 等，禁止内联脚本与外部资源）、`X-Frame-Options: DENY`、`nosniff` 和 `no-store`；所有写接口照常经过 `http.CrossOriginProtection`。

## 打包与可观测

`telemetry: true` 启用 OTLP HTTP 指标和追踪。`metrics: {listen: "127.0.0.1:9464", token: "${METRICS_TOKEN}"}` 在独立端口提供 Prometheus `/metrics`，可与 OTLP 同时启用；告警规则模板见 `deploy/alerts.prometheus.yaml`（描述漂移暂停、break-glass、审计写入失败、`unknown` 积压、熔断打开、拒绝激增）。用 `GOEXPERIMENT=runtimesecret` 构建时，凭据签发在 `runtime/secret.Do` 中执行，返回后擦除用过的栈和寄存器。按 OpenTelemetry 环境变量配置 Collector，例如 `OTEL_EXPORTER_OTLP_ENDPOINT`。日志只写 stderr（stdout 留给 stdio MCP 协议）：交互式终端上默认输出彩色文本（暗灰的完整日期时间（`2006-01-02 15:04:05.000`）与键名、`DBG`/`INF`/`WRN`/`ERR` 级别配色、`error` 值标红），设置 `NO_COLOR` 去掉颜色；容器、Kubernetes 和管道等非终端环境自动输出 JSON。全局参数 `--log-format=auto|text|json`（或环境变量 `AIRLOCK_LOG_FORMAT`）可强制指定格式，`logFile` 副本始终是 JSON。审计保持 JSONL。Dockerfile 构建单网关镜像。部署示例在 `deploy/kubernetes.example.yaml`，需要填入镜像、下游地址和已创建的 Secret。

更多边界和信任关系见 [架构说明](docs/architecture.md)。

同机开发，或由 MCP 客户端启动单个专用进程时，使用 stdio。跨机器或集中部署时使用 Streamable HTTP，通过 TLS 入口接入并按 Agent 分配凭据。HTTP 网关可以继续使用 stdio 连接同机 Kubernetes MCP。

Upstream、Pack 和进程外 gRPC Hook 的配置与 CLI 见 [插件说明](docs/plugins.md)。
