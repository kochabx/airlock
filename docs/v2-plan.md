# airlock V2 架构收口与生产增强计划

> **前置基线**：[architecture-plan.md](./architecture-plan.md)（`P1`–`P5`）与 [optimization-plan.md](./optimization-plan.md)（`O1`–`O20`）已落地并全量通过 `make test`。
>
> **V2 约定**：
> - **命名体系**：方案 B（`internal/broker` + `internal/capability`），配置层 `backends` 统一迁移为 **`servers`**（`serversFile` / `servers` / `server`）。
> - **工具链与框架基线**：**Go 1.27.0+**（`CGO_ENABLED=0`、`GOWORK=off`、`encoding/json/v2`、`uuid.NewV7()`、`os.OpenRoot`、`testing/synctest`、`goroutineleak`）、**Gin + `ShouldBind*`**、**Viper（`dc.TagName = "json"` + 全量小驼峰 Key + JSON Schema 大小写保真）**。
> - **架构边界**：彻底纯 MCP-First（零内置原生驱动，Linux 服务器操作统一通过独立 SSH MCP Server 接入）、Headless 纯 API 审批（无 Web UI、支持审批人 TOTP 二次核验、不绑定 Multica）。

---

## 1. 文档定位与 V2 收口目标

1. **架构收口与工程瘦身**：完成 `backends` → `servers` 命名统一、移除早期内置的 5 个原生驱动（`k8s`/`ssh`/`sql`/`cloud`/`awx`）、并将约 50KB 的网关编排与体检逻辑从 `cmd/airlock` 下沉回 `internal/app`，保持 `cmd/` 薄入口。
2. **生产实战能力增强**：支持单工具面下的多集群/多环境动态参数路由（`routeByArg`），以及长耗时运维工具的进度通知透传（`notifications/progress`）。
3. **零信任安全与多副本闭环**：补齐插件供应链签名验签（Ed25519 / `crypto/mldsa`）、出口 Prompt Injection 启发式检测、基于 Redis 的多副本漂移熔断同步、审批全生命周期 Webhook 回调，以及扩展运维 DSL 语义解析（K8s Manifest/Patch、PromQL/LogQL、Redis）。

---

## 2. 关键设计与契约示意

### 2.1 `servers` 配置与多集群动态参数路由（`routeByArg`）

```yaml
# servers.yaml
servers:
  k8s-dev:  {transport: http, url: https://k8s-mcp.dev.internal/mcp}
  k8s-prod: {transport: http, url: https://k8s-mcp.prod.internal/mcp}

# capabilities.yaml
rules:
  - name: k8s-read
    prefix: "k8s."
    routeByArg:
      arg: cluster
      strip: true
      targets:
        dev:  {server: k8s-dev,  environment: dev,        secretRef: exec:k8s-dev-ro}
        prod: {server: k8s-prod, environment: production, secretRef: exec:k8s-prod-ro}
    match: ["*_get", "*_list", "*_log*", "events_*"]
    exclude: ["*secret*"]
    risk: read
    scope: backend
    roles: [observer, dev, sre]
```

必须满足的 4 条路由与安全硬规则：
1. **Schema 自动注入**：网关自动将 `cluster`（`enum: [dev, prod]`、`required`）注入暴露给 Agent 的 `inputSchema`，非法目标值在 Schema 校验阶段直接拒绝。
2. **可信环境覆写**：`routeByArg` 命中的 `environment` 在进入 OPA 前写入 `call.Facts` 并覆盖环境上下文，绝不信任模型自报环境。
3. **参数透明剥离**：若 `strip: true`，转发下游 MCP 前自动剥离 `cluster` 参数，下游 MCP 工具无需感知路由字段。
4. **全目标锁指纹校验**：`capabilities.lock.yaml` 分别校验每个目标 `server` 上同名工具的 Descriptor 指纹，确保跨集群工具定义一致且防投毒。

### 2.2 多副本漂移同步与审批全生命周期事件模型

- **Redis 共享漂移熔断**：通过 `airlock:drift:<server>:<tool>` 共享状态与 Pub/Sub 通道广播；集群内任意副本触发 `descriptor_drift` 立即通知全集群将对应 `server` 置为 `paused`，仅在更新锁文件重载或显式解除后恢复。
- **审批全生命周期 `Notice.Event`**：在现有 `approval_requested`、`break_glass` 之外，扩展支持 `approved`、`rejected`、`expired`、`succeeded`、`failed`、`unknown`；所有通知体仍严格禁止携带原始工具敏感参数。

### 2.3 飞书 / Lark 卡片 2.0 审批设计（自建应用 + WebSocket 长连接）

```yaml
# gateway.yaml
approval:
  requireTotp: true
  lark:
    domain: feishu            # feishu (open.feishu.cn) | lark (open.larksuite.com) | <customUrl>
    appIdEnv: LARK_APP_ID
    appSecretEnv: LARK_APP_SECRET
    receiveIdType: chat_id    # chat_id | open_id
    receiveId: oc_xxxxxxxx

reviewers:
  - subject: alice
    roles: [sre]
    larkOpenId: ou_xxxxxxxx
    totpSecretEnv: ALICE_TOTP_SECRET
```

- **卡片 JSON 2.0 结构**：顶层 `schema: "2.0"`，顶部 `header` 状态色板，正文仅展示 `planId`、`tool`、`impact`、`owner`、`quorum` 与 `expires`（严禁原始工具敏感参数）；操作区内置 `tag: "form"` 表单容器（包含 `name: "totpCode"` 的 6 位 TOTP `input` 与批准提交按钮），并在表单外独立提供拒绝按钮。
- **长连接回调与状态位闭环的 4 条硬规则**：
  1. **零公网暴露**：基于 `github.com/larksuite/oapi-sdk-go/v3`（`larkws.NewClient` + `OnP2CardActionTrigger`，按 `domain` 自动切换 `open.feishu.cn` / `open.larksuite.com`）由网关内网主动建立 WebSocket 长连接。
  2. **强身份校验**：从回调 `Operator.OpenId` 映射 `reviewers[].larkOpenId` 与授权 `roles`，未登记或越权人员点击直接返回错误 Toast 拒绝。
  3. **TOTP 隔离核验**：从 `FormValue["totpCode"]` 读取 6 位 TOTP 码做 RFC 6238 + 单时间窗防重放校验，验证码绝不经过大模型上下文。
  4. **状态位 CAS 与原地更新**：在 `plans` 表持久化 `larkMessageId`，通过数据库版本 CAS 推进 `planned` → `approved` → `executing` → `succeeded`/`failed`/`unknown`（多副本严格幂等）；审批响应与执行终态均原地 `Patch` 更新卡片，移除交互表单并展示脱敏执行摘要。

---

## 3. 分阶段可执行任务清单（`V2-1` → `V2-26`）

### 阶段 A：架构收口与工程瘦身（先动地基与配置契约）

- [x] **V2-1 全仓配置命名迁移：`backends` → `servers`**
  - 涉及路径：`internal/controlplane/`、`internal/capability/`、`internal/plugin/`、`cmd/airlock/`、`config/`、`deploy/`、`docs/`
  - 交付物：将配置结构体、Viper `json` tag、YAML 示例、锁文件结构（`servers:` 替换 `backends:`）、规则字段（`server:` 替换 `backend:`）与 CLI 提示统一迁移为 `servers` / `serversFile` / `server`；旧 `backends` / `backendsFile` 键由 `UnmarshalExact` 拒绝。
  - 验收标准：全仓 `config/*.yaml`、`deploy/` 与单元测试全部迁移并通过 `make test` 与 `airlock check`。

- [x] **V2-2 彻底纯 MCP-First 瘦身：移除内置原生驱动**
  - 涉及路径：`internal/connector/`（移除 `kubernetes.go`、`ssh.go`、`database.go`、`cloud.go`、`awx.go` 及对应单测）、`internal/controlplane/config.go`、`cmd/airlock/`、`go.mod`
  - 交付物：连接器层彻底收敛为 `stdio` + `http` 标准 MCP；清理不再需要的原生驱动配置字段（`templates`/`driver`/`endpoints`/`impersonate`/`knownHostsFile` 等）及冗余依赖（`sqlparser` 保留给 `canonicalizer`、`pgx`/`sqlite` 仅留给 `approval.SQL`，移除无其他引用的原生驱动依赖）；补充独立 SSH MCP Server 接入示例配置（复用 `canonicalizer.Shell` + `command_grants.rego`）。
  - 验收标准：`go mod tidy` 干净，纯 MCP-First 链路支持 K8s MCP、Grafana MCP、SSH MCP 等所有运维后端。

- [x] **V2-3 薄化 `cmd/airlock`，核心编排逻辑下沉 `internal/app`**
  - 涉及路径：`internal/app/`（新增）、`cmd/airlock/`（`gateway.go`、`runtime.go`、`doctor.go`、`assemble.go`、`pin.go` 迁入 `internal/app`）
  - 交付物：将约 50KB 的网关装配、热重载、运行时与 `check` 体检核心迁移至 `internal/app`；`cmd/airlock` 仅保留极简 Cobra 子命令定义、参数绑定与错误退出处理。
  - 验收标准：`cmd/airlock` 仅含薄 CLI 胶水代码，所有原 `cmd/airlock` 集成/压测/热重载/体检测试在 `internal/app` 下全绿通过。

### 阶段 B：生产实战能力增强

- [x] **V2-4 多集群 / 多环境动态参数路由（`routeByArg`）**
  - 涉及路径：`internal/controlplane/rules.go`、`internal/capability/capability.go`、`internal/broker/`、`internal/policy/engine.go`、`internal/app/`
  - 交付物：实现 `rules[].routeByArg`（`arg`、`strip`、`targets: map[string]{server, environment, secretRef}`）；自动向暴露 `inputSchema` 注入枚举路由参数；运行时解析目标 `server`、`environment` 与 `secretRef`，将可信 `environment` 注入 OPA `input`，转发下游前按 `strip` 剥离路由参数；`capability sync` 对路由组下所有目标 `server` 逐一核验并锁定指纹。
  - 验收标准：单工具 `k8s.pods_list` 可通过 `cluster: "dev" | "prod"` 路由到不同集群 MCP，并分别命中对应环境的 OPA 策略与 `secretRef`；非法 `cluster` 值在 Schema 层直接拒绝。

- [x] **V2-5 长耗时工具进度透传（MCP `notifications/progress`）**
  - 涉及路径：`internal/connector/mcp.go`、`internal/broker/`、`internal/ingress/ingress.go`、`internal/egress/`
  - 交付物：在 `connector.MCP` 调用下游时透传上游 `progressToken` 并注册进度回调，将下游 `notifications/progress` 实时转发至上游 MCP Session；对进度消息文本应用基础控制符清洗与 DLP 脱敏，防止通过进度消息绕过出口脱敏。
  - 验收标准：集成测试模拟长耗时下游工具分阶段上报进度，上游 MCP Client 实时收到脱敏后的进度事件且无协程泄漏（`goroutineleak` 断言为零）。

### 阶段 C：零信任安全与多副本闭环

- [x] **V2-6 插件供应链签名验签（Ed25519 / Go 1.27 `crypto/mldsa`）**
  - 涉及路径：`internal/plugin/manifest.go`、`internal/plugin/install.go`、`internal/plugin/signature.go`（新增）、`internal/controlplane/config.go`、`cmd/airlock/plugin.go`
  - 交付物：补齐 [docs/plugins.md](./plugins.md) 预留的签名验证接口；支持为插件目录/归档生成与校验 Ed25519 或 ML-DSA 签名文件（`plugin.sig`）；提供配置开关（`plugins.publicKeyFile` / `plugins.requireSignature`），在 `plugin install`、`plugin validate` 与网关启动时强制验签，未签名或篡改的插件 Fail-Closed 拒绝加载。
  - 验收标准：合法签名插件安装启动正常；修改插件内任意文件（`plugin.yaml`、`policy.rego` 或二进制）均触发验签失败拒绝。

- [x] **V2-7 出口 Prompt Injection 启发式检测**
  - 涉及路径：`internal/egress/injection.go`（新增）、`internal/egress/egress.go`、`internal/broker/broker.go`、`internal/policy/engine.go`
  - 交付物：在 `internal/egress` Stage 4 增强轻量级启发式/规则型间接提示词注入检测（识别常见指令劫持、角色覆盖、越权诱导与编码隐藏载荷）；命中时在 `untrusted_tool_output` 信封中写入 `injectionSuspected: true` 与风险标记，记入审计日志与 Prometheus 指标；支持通过 OPA `Obligations`（如 `blockPromptInjection: true`）决定仅告警放行或直接扣留结果。
  - 验收标准：典型间接提示词注入样本在告警模式下准确打标并上报指标，在严格模式下被扣留；正常 K8s 日志与堆栈零误杀。

- [x] **V2-8 多副本安全状态同步（Redis 共享指纹漂移熔断）**
  - 涉及路径：`internal/connector/mcp.go`、`internal/connector/drift_redis.go`（新增）、`internal/app/`
  - 交付物：抽象 `DriftStore`（单机默认内存，配置 Redis 时启用分布式实现）；任意副本因 `list_changed` 或周期巡检发现 Descriptor 漂移时，写入 Redis 并通过 Pub/Sub 通知其他副本立刻将对应 `server` 置为 `paused`，在全集群秒级阻断后续调用；同步增加解除熔断机制（更新锁文件重载或重启后清除旧版本漂移标记）。
  - 验收标准：双副本测试中，副本 A 触发漂移后，副本 B 无需等待自身巡检即刻拒绝请求。

- [x] **V2-9 审批全生命周期 Webhook 回调**
  - 涉及路径：`internal/approval/notify.go`、`internal/approval/gate.go`、`internal/approval/sql.go`、`internal/approval/store.go`
  - 交付物：在现有 `approval_requested` 与 `break_glass` 之外，补齐 `approved`、`rejected`、`expired`、`succeeded`、`failed`、`unknown` 全生命周期 Webhook 通知（含后台过期扫描对超期 `planned` 计划标记 `expired` 并仅通知一次，支持按配置筛选订阅事件类型）；保持通知体不含原始工具敏感参数。
  - 验收标准：审批全流程状态变更均能稳定异步推送对应事件，且多副本下同一 `expired` 计划不会重复发送过期通知。

- [x] **V2-10 K8s Manifest / Patch 语义解析与容器逃逸拦截**
  - 涉及路径：`internal/canonicalizer/k8s_manifest.go`（新增）、`internal/canonicalizer/canonicalizer.go`、`internal/controlplane/config.go`、`internal/policy/platform.rego`、`internal/policy/platform_test.rego`
  - 交付物：新增 `canonical.kind: k8s_manifest`（兼容单/多文档 YAML、JSON Manifest 与 JSON Merge/Strategic Patch），提取 `kind`、`namespace`、`modifiedPaths[]` 及高危安全信号（`privileged`、`hostNetwork`、`hostPID`、`hostIPC`、`allowPrivilegeEscalation`、`addedCapabilities[]`、`hostPaths[]`、`readsSecret`）；在 `platform.rego` 默认拦截 `privileged: true`、`hostNetwork: true`、`hostPID: true` 与敏感 `hostPath`（如 `/`、`/etc`、`/var/run/docker.sock`）等容器逃逸配置。
  - 验收标准：通过第三方 K8s MCP 调用 `create_or_update` / `patch` 试图开启特权容器或挂载宿主机根目录时，在进下游前被 OPA 直接拒绝；正常无害副本数/镜像/注解更新不受影响。

- [x] **V2-11 PromQL / LogQL 查询语义保护（防监控库 OOM / 慢查询打挂）**
  - 涉及路径：`internal/canonicalizer/promql.go`（新增）、`internal/canonicalizer/canonicalizer.go`、`internal/controlplane/config.go`、`internal/policy/platform.rego`、`internal/policy/environment.rego`、`internal/policy/platform_test.rego`
  - 交付物：新增 `canonical.kind: promql` 与 `logql` 解析器，提取 `metricNames[]`、`matchers[]`（含是否含全量正则如 `__name__=~".*"`）、`hasRequiredLabels`、`maxRangeSeconds`（矩阵选择器时间窗，如 `[30d]`）、`subqueryDepth` 与 `unboundedRegex` 信号；在 OPA 策略中支持拦截无标签全量正则扫描、超大时间窗（如超过配置上限 `maxQueryRangeSeconds`）及深层嵌套子查询。
  - 验收标准：`{__name__=~".*"}[30d]`、无业务标签的高基数全量正则查询被 OPA 拦截；带明确 `namespace`/`service` 标签且时间窗合规的排障查询正常放行。

- [x] **V2-12 Redis 命令规范化解析与高危/阻塞命令拦截**
  - 涉及路径：`internal/canonicalizer/redis.go`（新增）、`internal/canonicalizer/canonicalizer.go`、`internal/controlplane/config.go`、`internal/policy/platform.rego`、`internal/policy/platform_test.rego`
  - 交付物：新增 `canonical.kind: redis` 解析器，将单条命令字符串或参数数组规范化为 `command`（大写动词）、`subcommand`、`keyPatterns[]`、`isWrite`、`isAdmin`、`isBlocking`、`hasWildcardKey`；在 `platform.rego` 默认拦截 `KEYS`（尤其 `KEYS *`）、`FLUSHALL`、`FLUSHDB`、`CONFIG SET`、`EVAL` / `EVALSHA` / `FCALL`、`DEBUG`、`SHUTDOWN`、`SLAVEOF` / `REPLICAOF`、`MODULE` 等高危或主线程阻塞命令，引导只读排障使用 `SCAN`/`GET`/`INFO`/`TTL`。
  - 验收标准：大小写变体（如 `flushAll`、`keys *`、`config set`）与带多余空白的高危 Redis 命令 100% 被 OPA 拦截；正常 `GET`、`TTL`、`HGETALL`、`SCAN` 放行。

- [x] **V2-13 升级 SQL 解析器为 `github.com/pingcap/tidb/pkg/parser` 并预留多方言扩展位**
  - 涉及路径：`go.mod`、`internal/canonicalizer/sql.go`、`internal/canonicalizer/canonicalizer.go`、`internal/canonicalizer/canonicalizer_test.go`、`internal/controlplane/config.go`
  - 交付物：
    - 使用独立子模块 `github.com/pingcap/tidb/pkg/parser`（纯 Go、`CGO_ENABLED=0`、不引入 TiDB 主仓重依赖）替换停更的 `github.com/xwb1989/sqlparser`，完整支持 MySQL 8.0+ 的 `WITH` CTE、窗口函数、JSON 操作符与多语句严格拦截；
    - 通过 `ast.Visitor` 精确提取 `statementType`、`tables[]`、`hasWhere`、`limit`、`readOnly`（原为 snake_case，已按命名约定统一为小驼峰，见第 4 节）；
    - 在 `canonical` 配置中新增可选小驼峰字段 `dialect`（默认 `mysql`，预留 `postgres` 扩展位以便后续按需接入 `github.com/bytebase/omni`）。
  - 验收标准：移除 `xwb1989/sqlparser` 依赖且 `CGO_ENABLED=0` 静态编译通过；MySQL 8.0 CTE / 窗口函数 / 无 `WHERE` 写拦截 / 多语句拼接拒绝及 `read_tool_mutates` 全部单测通过。

- [x] **V2-14 命令与配置命名收口：`check` → `check`、`capabilitiesFile` → `capabilitiesFile` 及 `cap` 别名**
  - 涉及路径：`cmd/airlock/ops.go`、`internal/app/doctor.go` → `internal/app/check.go`、`internal/app/doctor_test.go` → `internal/app/check_test.go`、`internal/controlplane/config.go`、`internal/controlplane/rules.go`、`config/`、`deploy/`、`README.md`、`docs/`
  - 交付物：
    - 将 CLI 子命令 `airlock check` 重命名为 `airlock check`（保留 `-c` / `--json` 选项与退出码语义），同步重命名 `internal/app` 中 `Doctor` 相关类型、函数与文件；
    - 将能力暴露配置文件及配置项从 `capabilitiesFile` / `capabilitiesLockFile` / `capabilities.yaml` / `capabilities.lock.yaml` 统一重命名为 `capabilitiesFile` / `capabilitiesLockFile` / `capabilities.yaml` / `capabilities.lock.yaml`（旧 `capabilitiesFile`/`capabilitiesLockFile` 键按 `UnmarshalExact` 拒绝），与 `servers.yaml`、`internal/capability` 及 `airlock capability sync` 形成完整闭环；
    - 为 `airlock capability` 子命令增加 Cobra 短别名 `cap`（`Aliases: []string{"cap"}`，支持 `airlock cap sync` / `airlock cap pin`）。
  - 验收标准：`airlock check -c gateway.yaml [--json]` 与 `airlock cap sync` 功能正常，全仓示例配置、锁文件与文档完成切换，`make fix && make build && make vet && make test` 全绿。

- [x] **V2-15 目录扁平化：`main.go` 移至仓库根目录，`cmd/` 去除 `airlock/` 子目录**
  - 涉及路径：`main.go`（根目录新增）、`cmd/`（原 `cmd/airlock/*.go` 扁平化为 `package cmd` 并移除 `cmd/airlock/` 子目录）、`Dockerfile`、`Makefile`、`.github/workflows/`、`README.md`、`docs/`
  - 交付物：
    - 在仓库根目录放置极简 `main.go`（`package main`，调用 `cmd.NewRoot(logger).ExecuteContext(ctx)`），直接支持 `go build .` 构建 `airlock`；
    - 将原 `cmd/airlock/` 下的 Cobra 命令文件（`root.go`、`ops.go`、`plugin.go`、`check.go`、`approval_cli.go` 及单测）直接平铺到 `cmd/`（`package cmd`），删除多余的 `cmd/airlock/` 子目录；
    - 同步更新 `Dockerfile`（`COPY main.go ./` + `go build ... -o /out/airlock .`）、`Makefile`（`policy-test` 改为 `go run .`、`bench` 同步指向 `internal/app/`）、CI 工作流与文档构建命令。
  - 验收标准：`go build .`、`make fix && make build && make vet && make test && make policy-test` 全绿，Docker 镜像构建与 CLI 全部子命令行为一致。

- [x] **V2-16 出口脱敏实战调优：分级对齐、运维 Token 补全、防排障误杀、规则可配置与隔离信封精简**
  - 涉及路径：`internal/egress/dlp.go`、`internal/egress/stages.go`、`internal/egress/egress.go`、`internal/egress/egress_test.go`、`internal/controlplane/config.go`、`docs/`
  - 交付物：
    - **分级调优**：将 `internal_host`（`*.internal`、`*.local`、`*.svc`、`*.corp`、`*.lan`、`*.cluster.local`）的 `minLevel` 从 `levelStandard` 调整为 `levelStrict`，与 `ipv4`/`ipv6`/`email` 对齐；默认 `standard` 仅拦截凭据/密钥/私钥/Token/DSN 密码及个人敏感 PII，保留 K8s 服务域名与内网 IP 以便排障，假名化保持默认关闭；
    - **运维凭据补全**：补齐高频运维/平台 Token（GitLab `glpat-`/`glrt-`、HashiCorp Vault `hvs.`/`hvb.`、Grafana `glsa_`/`glc_`、主流大模型 API Key `sk-proj-`/`sk-ant-`），在纯文本 `credential_assignment` 中覆盖 `Cookie` / `Set-Cookie`，并在结构化 `sensitiveKeys` 中覆盖 `clientkey`（拦截 `kubeconfig` 的 `client-key-data`）；
    - **防排障误杀**：为高熵赋值检测增加排障安全字段白名单（如 `trace_id`/`span_id`/`request_id`/`uid`/`commit`/`digest`/`sha256`/`image`），避免误打码链路 ID、Pod UID 与镜像摘要；为 `bank_card` 增加前导 BIN 段约束或上下文校验，减少对 13 位时间戳、雪花 ID 与订单号的误伤；
    - **规则可配置**：在 `gateway.yaml` 的 `egress` 配置下新增可选小驼峰字段 `customRules`（自定义正则脱敏规则）与 `allowKeys`（高熵检测豁免字段列表），支持企业按需扩展内部 Token 规则而无需改动源码；
    - **隔离信封精简与排障联动**：保留核心字段 `kind`（`untrusted_tool_output`）、`tool`、`data`，新增 `traceId`（透传入口 UUIDv7 `call.TraceID`，便于排障直查审计日志）；将 `redactionsApplied` 与 `truncated` 改为按需输出（仅非 0 / `true` 时出现）；将 `estimatedTokens` 移出信封（仅用于审计/指标），将 `injectionSignals` 仅记入审计日志而不回传模型上下文（模型侧仅保留 `injectionSuspected: true`）。
  - 验收标准：补齐并运行 `internal/egress` 与配置解析单测，验证默认 `standard` 保留 `.svc.cluster.local`/内网 IP/`trace_id`/镜像 `sha256`/雪花 ID，同时准确拦截新增运维 Token、`Cookie`/`Set-Cookie`、`client-key-data` 与自定义规则，`strict` 模式继续正常脱敏或假名化；且正常响应信封仅包含 `kind`/`tool`/`traceId`/`data`，触发截断/脱敏/注入时按需浮现对应字段且审计日志完整保留 `injectionSignals` 与估算 Token 信息。

- [x] **V2-17 `cmd/` 文件按子命令拆齐：拆分 `cmd/ops.go` 并简化 `approval_cli.go`**
  - 涉及路径：`cmd/ops.go`（删除）、`cmd/policy.go`（新增）、`cmd/audit.go`（新增）、`cmd/capability.go`（新增）、`cmd/root.go`、`cmd/approval_cli.go` → `cmd/approval.go`、`cmd/approval_cli_test.go` → `cmd/approval_test.go`
  - 交付物：
    - 将杂项文件 `cmd/ops.go` 按顶层子命令拆分为 `cmd/policy.go`（含 `policy` 与 `control-plane`）、`cmd/audit.go`（含 `audit`）与 `cmd/capability.go`（含 `capability` / `cap`），并将 6 行的 `sandboxCommand()`（隐藏内部辅助命令）与 `loadConfig` 辅助函数并入 `cmd/root.go`，删除 `cmd/ops.go`；
    - 将 `cmd/approval_cli.go` 与 `cmd/approval_cli_test.go` 重命名为 `cmd/approval.go` 与 `cmd/approval_test.go`，去除在 `cmd/` 包下的冗余 `_cli` 后缀，使 `cmd/` 下每个文件与顶层子命令一一对应。
  - 验收标准：纯文件重组，CLI 子命令与参数行为零变化，`make fix && make build && make vet && make test` 全绿。

- [x] **V2-18 传输层安全强化：出站 mTLS、证书热加载、Redis TLS 与明文下游防护**
  - 涉及路径：`internal/controlplane/config.go`、`internal/connector/mcp.go`、`internal/app/`、`deploy/`、`docs/`
  - 交付物（严格小驼峰新契约，不做旧配置兼容）：
    - **出站 mTLS**：在 `servers.yaml` 的 `Server`（`transport: http`）新增 `certFile` 与 `keyFile`（强校验成对出现，`transport: stdio` 时拒绝），配合 `caFile` 构成完整出站双向 mTLS；
    - **Redis TLS / mTLS**：为 `redis` 配置新增可选 `tls`、`caFile`、`certFile`、`keyFile`（成对校验，复用统一 TLS/mTLS 构造与证书热加载），覆盖多副本限流、漂移熔断、TOTP 防重放与会话计数链路；
    - **证书动态热加载**：入站服务端证书（`tls.certFile`/`tls.keyFile`）、出站客户端证书（`server.certFile`/`server.keyFile`）与 Redis 客户端证书均通过 `GetCertificate` / `GetClientCertificate` 动态读取并在文件变更时无缝重载，适配 `cert-manager` 证书自动轮换不重启网关；
    - **明文下游防护与强约束开关**：在 `airlock check` 体检中对非本机（非 `127.0.0.1`/`localhost`）明文 `http://` 下游（尤其配了 `secretRef`/`secretEnv` 的）输出安全告警；在 `tls` 配置下提供严格开关 `requireDownstreamTls` 与 `requireDownstreamMtls`，开启后配置加载阶段直接 Fail-Closed 拒绝不符合要求的 HTTP 下游；
    - **通用 MCP Sidecar 模板**：在 `deploy/` 提供极简 mTLS Sidecar 示例配置（监听 `:8443` 校验 `airlock` 客户端证书后反代至 `127.0.0.1`），用于零改造包装原生不支持 mTLS 的社区 MCP Server。
  - 验收标准：补齐出站 mTLS 握手、Redis TLS/mTLS 配置校验与连接、证书文件轮换热加载、`requireDownstreamTls`/`requireDownstreamMtls` 拒绝明文或无证书下游，以及 `airlock check` 明文告警单测，`make fix && make build && make vet && make test` 全绿。

- [x] **V2-19 审批 Webhook 通知加签与防重放（HMAC-SHA256）**
  - 涉及路径：`internal/controlplane/config.go`、`internal/approval/notify.go`、`internal/approval/notify_test.go`、`internal/app/`、`docs/`
  - 交付物：
    - 在 `approval.notify[]` 配置中新增可选小驼峰字段 `secretEnv`（从环境变量读取加签密钥，不落明文配置）；
    - 通用 `webhook` 渠道在发送时附加时间戳头 `X-Airlock-Timestamp`（Unix 秒）与签名头 `X-Airlock-Signature: v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>`，便于接收方验签与防重放；
    - 飞书（`feishu`）与钉钉（`dingtalk`）渠道在配置 `secretEnv` 时，分别按官方自定义机器人加签规范生成 `timestamp` + `sign`（飞书写入 JSON Body，钉钉写入 URL Query），未配置 `secretEnv` 时保持现有无签名发送行为。
  - 验收标准：补齐通用 `webhook`、飞书与钉钉三种加签单测（验证签名向量、时间戳参与计算及未配密钥时行为不变），`make fix && make build && make vet && make test` 全绿。

### 阶段 D：生产 Day-2 运维增强与审批安全闭环

- [x] **V2-20 审批 TOTP 二次核验（RFC 6238）**
  - 涉及路径：`internal/controlplane/config.go`、`internal/approval/totp.go`（新增）、`internal/approval/gate.go`、`internal/approval/http.go`、`cmd/approval.go`、`docs/`
  - 交付物：在 `reviewers[]` 新增 `totpSecretEnv`（Base32 密钥从环境变量读取）并在 `approval` 配置新增 `requireTotp` 强制开关；审批 HTTP API（`approve` 与 `break-glass`）校验 6 位 RFC 6238 TOTP 码（30s 时间步、±1 步容差、单时间窗一次性防重放，支持内存与 Redis）；`airlock approval approve` CLI 支持 `--totp`；校验失败 Fail-Closed 拒绝并记入审计日志。
  - 验收标准：有效 TOTP 通过，错误/过期/重放 TOTP 拒绝，`requireTotp: true` 时未配密钥或未带码一律拒绝，`make test` 全绿。

- [x] **V2-21 Agent 死循环与重复失败熔断保护**
  - 涉及路径：`internal/controlplane/config.go`、`internal/broker/`、`internal/app/`、`docs/`
  - 交付物：在 `limits` 新增会话级调用预算 `maxCallsPerSession` 与同会话重复失败阈值 `repeatFailureLimit`（连续相同 `tool` + 规范化参数哈希失败达到阈值直接短路拒绝并提示 Agent 调整策略），支持内存与 Redis 多副本共享计数。
  - 验收标准：单会话超调用上限或连续相同参数失败被拦截并审计，正常不同参数排障不受影响。

- [x] **V2-22 审批体验闭环：数据库状态位驱动异步执行、`plan_status` 查询与飞书/Lark 卡片 2.0 长连接审批**
  - 涉及路径：`internal/approval/lark.go`（新增）、`internal/approval/lark_test.go`（新增）、`internal/approval/`、`internal/broker/`、`internal/ingress/`、`internal/controlplane/config.go`、`internal/app/`、`go.mod`、`docs/`
  - 交付物：
    - **状态位驱动与审批后自动异步执行**：以关系型数据库（PostgreSQL / SQLite）中的 `plan` 状态位（`planned` → `approved` → `executing` → `succeeded`/`failed`/`unknown`）作为唯一真相源，通过版本 CAS 保证多副本下同一 `planId` 至多执行一次；审批接口通过（含 TOTP 核验）后不挂起客户端长连接，网关后台直接异步拉起执行并在终态写入脱敏结果摘要、触发 `succeeded`/`failed`/`unknown` Webhook 回调；
    - **只读状态查询**：暴露只读 `plan_status(planId)` MCP 工具（与 `GET /approvals/{planId}` 一致），Agent 或外部系统随时按 `planId` 查询状态位与脱敏后的执行摘要，全程无连接粘性；
    - **飞书 / Lark 卡片 2.0 原生集成（WebSocket 长连接）**：新增 `approval.lark` 配置（`domain` 同时支持 `feishu`、`lark` 与自定义 URL），使用 `oapi-sdk-go/v3` 构造 Card JSON 2.0 卡片（含 `tag: "form"` 表单 + `totpCode` 输入框 + 批准/拒绝按钮）并记录 `larkMessageId`；通过 `larkws` 长连接消费 `OnP2CardActionTrigger`，校验 `Operator.OpenId` → `reviewers[].larkOpenId` 身份与 TOTP 后触发 CAS 异步执行，并在审批与终态原地 `Patch` 更新卡片结果。
  - 验收标准：单元测试覆盖 `feishu`/`lark` 域名切换、Card JSON 2.0 结构生成、授权/未授权 `OpenId` 拦截、TOTP 校验、多副本 CAS 幂等、终态卡片原地更新及 `plan_status` 返回脱敏摘要，`make fix && make build && make vet && make test` 全绿。

- [x] **V2-23 故障应急限时提权窗口（JIT Access）**
  - 涉及路径：`internal/approval/`、`internal/policy/`、`internal/broker/`、`cmd/approval.go`、`docs/`
  - 交付物：支持经独立审批（含 TOTP 核验）签发限时、限作用域（`subject` + `environment` + `namespace`/`server` + 严格 TTL）的临时写授权窗口；窗口期内免逐条审批但强制开启加密取证（`recordForensics: true`），支持随时提前吊销（revoke）。
  - 验收标准：作用域内写操作免逐条审批且强制落取证，越界/过期/吊销后立即恢复逐条审批。

- [x] **V2-24 网关运行状态观测与审计日志快速检索（`status` + `audit query`）**
  - 涉及路径：`cmd/audit.go`、`cmd/status.go`（新增）、`internal/app/`、`internal/audit/`、`docs/`
  - 交付物：新增只读 Admin 状态接口与 `airlock status`（查看各下游连接健康、熔断状态、指纹漂移暂停状态与锁版本）；新增 `airlock audit query <audit.jsonl>`，支持按 `--trace`（联动信封 `traceId`）、`--tool`、`--subject`、`--outcome` 与时间段筛选输出。
  - 验收标准：可按 `traceId` 秒级检索完整审计记录，且 `status` 准确反映下游熔断与漂移暂停状态。

- [x] **V2-25 审批库敏感数据落盘加密（每记录 HKDF + AES-256-GCM AEAD）**
  - 涉及路径：`internal/controlplane/config.go`、`internal/approval/sql.go`、`internal/approval/crypto.go`（新增）、`internal/approval/store_test.go`、`docs/`
  - 交付物：在 `approval` 配置新增 `encryptionKeyEnv`（32 字节主密钥，环境变量读取）与严格开关 `requireEncryption`；使用每记录独立随机 Salt + `crypto/hkdf` 派生子密钥 + `AES-256-GCM`（绑定 `planId` 作为 AAD）加密 `airlock_plans.document` 列（含待审批写参数与执行结果摘要）；未配置密钥且未开严格模式时兼容开发态明文读写，开启 `requireEncryption: true` 时强制加密 Fail-Closed。
  - 验收标准：SQLite/PG 单测验证落盘密文不可明文还原、篡改 `document` 或替换 `planId`（AAD 不匹配）解密失败、换错主密钥失败，`make test` 全绿。

- [x] **V2-26 代码结构治理：拆分大文件并统一内部 `Backend` → `Server` 命名**
  - 涉及路径：`internal/connector/`、`internal/app/`、`docs/`
  - 交付物：
    - 将 888 行的 `internal/connector/mcp.go` 按职责拆分为 `mcp.go`（连接器主结构与执行转发）、`mcp_transport.go`（HTTP/TLS/mTLS 与 stdio 传输）、`mcp_session.go`（会话连接、退避重连与进度透传）、`mcp_drift.go`（Descriptor 指纹校验与漂移熔断）；
    - 将 661 行的 `internal/app/gateway.go` 按装配阶段拆分为清晰子文件（如服务装配、HTTP 路由与生命周期启动）；
    - 清理 `internal/connector` 与 `internal/app` 内部残留的历史 `Backend` 结构体/字段命名，统一收口为 `Server`（不影响外部 OPA 策略契约 `scope: backend`）。
  - 验收标准：纯内部重构与命名收口，对外行为与配置零变更，`make fix && make build && make vet && make test` 全绿。

---

## 4. 实现说明（2026-12-02）

- **V2-1**：除计划所列外，插件清单同步改为 `kind: Server` / `spec.server` / 能力 `server`，熔断指标改为 `airlock_server_circuit_state{server=...}`。`scope: backend` 是 OPA `input.scope` 的取值，属于策略契约，保持不变。
- **V2-2**：删除 `kubernetes.go`、`ssh.go`、`database.go`、`cloud.go`、`awx.go` 及其测试；配置字段 `templates`、`driver`、`endpoints`、`impersonate`、`knownHostsFile`、`user`，以及工具上的 `template`、`target` 一并删除（`target` 原本只服务原生驱动，策略输入里的 `target` 字段也随之去掉）。只被原生驱动使用的凭据类型 `impersonate` 和 `vault-ssh:` 也已删除。`go mod tidy` 后 `golang.org/x/crypto` 降为间接依赖；`pgx`、`sqlite` 只剩 `approval.SQL` 使用，`sqlparser` 只剩 `canonicalizer` 使用。生产示例改为 Grafana、Kubernetes、SSH、订单库四个 MCP server，其中 `ssh` 是独立的 SSH MCP Server（地址为示例域名），命令仍经过 Shell 语法树规范化与 `command_grants.rego`。
- **V2-3**：`internal/app` 承接网关装配、运行时与热重载、指纹与锁同步、`check`、策略 Shadow 对比和 Bundle 服务；`cmd/airlock` 只剩 Cobra 命令（`approval` 审批 CLI 的 HTTP 客户端仍在 `cmd`，它本身就是 CLI 胶水）。依赖规则测试已加入 `app`：它是唯一可以导入任意内部包的包，且没有包导入它。
- **V2-4**：路由参数注入为必填枚举；命中目标的 `environment` 写入 `call.Facts["route"]`，OPA `input.env` 优先采用它（高于资产库和调用方环境）。同名工具在各目标上的锁定描述必须一致，否则加载失败。路由规则必须设置 `prefix`，凭据只能写在目标上。端到端测试用两个 stdio server 验证了路由、参数剥离，以及策略看到的是目标环境。
- **V2-5**：go-sdk 会先交付响应、后执行排在它前面的通知处理器，所以下游 token 在调用结束后保留 2 秒，并用不随请求取消的上下文（5 秒超时）把这几条进度发给 Agent。进度消息先脱敏，再压成一行，最多 512 字节；脱敏器不可用时（如假名盐不可用）丢弃该条进度。`goroutineleak` 断言为零。
- **V2-6**：`Verifier` 接口改为校验整个插件目录（原先只看 `plugin.yaml`）。签名摘要覆盖每个文件的路径、可执行位和内容。ML-DSA 签名使用独立的上下文串 `airlock plugin v1`，与策略 Bundle 的签名不能互换。新增 `airlock plugin keygen` 和 `airlock plugin sign`。
- **V2-7**：信封字段为 `injectionSuspected` / `injectionSignals`，OPA 义务为 `blockPromptInjection`。信封与义务的字段名已统一为小驼峰：信封 `redactionsApplied`、`estimatedTokens`；义务 `approvalQuorum`、`approverRoles`、`dryRunFirst`、`planTtlSeconds`、`redactProfile`、`pseudonymize`、`maxOutputBytes`、`maxOutputLines`、`forcedArgs`、`recordForensics`、`blockPromptInjection`、`requiredUnknowns`。旧的 snake_case 义务键被视为未知义务，决策 Fail-Closed（有测试覆盖）。绑定指纹里的 `canonical` 字段也改为 `assetArg`、`namespaceArg`、`nameArg`，升级后旧绑定指纹变化，升级前创建、尚未执行的计划需要重新创建。检测在预算截断之前进行，覆盖英文与中文的常见句式和 base64 隐藏载荷，只报告信号名，不回显命中的文本。误报样例集覆盖 kubectl describe、Java / Go / Python 堆栈、API 403、访问日志和证书 base64。扣留时 Agent 收到 `response_withheld`，审计结果为 `injection_withheld`。
- **V2-8**：漂移后暂停整个 server，而不再只是单个工具。标记记录它针对的锁定指纹：锁文件更新后旧标记作废并清除；同一锁版本下重启不会清除标记，需要管理员调用 `POST /admin/servers/{server}/resume`。双副本测试用 miniredis 验证：A 发现漂移后，B 在自身校验仍通过的情况下立即拒绝调用；之后新启动的副本也处于暂停状态。
- **V2-9**：通知渠道新增 `events` 过滤，默认只接收 `approval_requested` 和 `break_glass`（与原行为一致），需要全生命周期时显式列出。内存存储不再在读取时把计划改成 `expired`，过期统一由后台每 30 秒执行的 `Store.Expire` 完成；SQL 实现逐条做版本 CAS，双连接并发扫描测试确认每个计划只报告一次。
- **V2-10**：事实挂在 `input.facts.k8s_manifest`。信号按字段名在整棵对象树里查找，所以 Pod、Deployment 模板、CronJob 和局部补丁都能命中；JSON Patch 先按路径还原成对象再扫描，`hostPath` 路径会先规范化（`/etc/../` 视为 `/`）。平台层在所有环境拒绝 `privileged_container`、`host_namespace`（hostNetwork/hostPID/hostIPC）、`sensitive_host_path`（`/`、`/etc`、`/root`、`/home`、`/boot`、`/dev`、`/proc`、`/sys`、`/var/run`、`/run`、`/var/lib/kubelet`、`/var/lib/docker`、`/var/lib/containerd`、`/var/log`、`/usr`、`/bin`、`/sbin`、`/lib` 及其子路径）和 `dangerous_capability`（`ALL`、`SYS_ADMIN`、`SYS_PTRACE`、`NET_ADMIN` 等）。`allowPrivilegeEscalation` 和 `readsSecret` 只作为事实提供，默认不拦。`modifiedPaths` 按字母序给出，最多 500 条。
- **V2-11**：PromQL 用 Prometheus 官方解析器（`github.com/prometheus/prometheus/promql/parser`）；LogQL 没有引入 Loki 依赖，而是在引号外找出 `{...}` 选择器交给同一个解析器、找出 `[...]` 时间窗。Prometheus 自身会拒绝 `{__name__=~".*"}`（能匹配空集），这类查询在规范化阶段就被拒绝（`canonicalize_rejected`）；`{__name__=~".+"}` 能通过解析，由平台层的 `unbounded_query` 拒绝。环境层新增 `query_range_too_large`（默认上限 7 天）、`query_subquery_too_deep`（默认最多 1 层）、`query_missing_scope_labels`（没有业务标签且时间窗超过 1 小时）；上限在 `data.settings.environment` 的 `maxQueryRangeSeconds`、`maxSubqueryDepth`、`unscopedQueryMaxRangeSeconds` 中配置。Agent 收到的拒因码是 `query_too_expensive`。
- **V2-12**：事实挂在 `input.facts.redis`。字符串按 redis-cli 规则拆分（支持双引号转义和单引号），带换行的输入视为多条命令直接拒绝；也接受参数数组。容器类命令（`CONFIG`、`CLIENT`、`CLUSTER`、`ACL`、`SCRIPT`、`FUNCTION`、`MODULE`、`DEBUG` 等）的子命令中，只有已知只读的（如 `CONFIG GET`、`CLIENT LIST`、`SLOWLOG GET`）不算管理命令，未知子命令一律按管理命令处理。平台层拒绝 `redis_dangerous_command`、`redis_admin_command`、`redis_blocking_command`，读工具里的写命令沿用 `read_tool_mutates`。
- **V2-13**：TiDB parser 的最新版本要求 Go 1.27.3，`go.mod` 的 `go` 指令因此从 1.27.0 升到 1.27.3，Dockerfile 基础镜像同步为 `golang:1.27.3-alpine`。限制条数和解析值需要 `test_driver` 包（TiDB 解析器独立使用时的标准做法）。`input.facts.sql` 的取值保持不变（字段名后来按命名约定改为小驼峰）；新增识别 `SELECT ... INTO OUTFILE` 和 `EXPLAIN ANALYZE` 为非只读，`REPLACE` 单独报告。`dialect: postgres` 在加载时报错（保留位），不会在运行时静默拒绝。
- **V2-14**：`internal/app` 中的 `Diagnose` 改为 `Check`，原来的结果条目类型 `Check` 改为 `Finding`。示例文件改为 `config/capabilities*.example.yaml`，锁文件为 `capabilities.k8s-mcp.example.lock.yaml`。纯内联配置的默认锁文件仍是 `gateway.lock.yaml`。
- **V2-15**：`cmd` 包现在是 `package cmd`，根目录 `main.go` 只负责信号和退出码；`make policy-test` 改为 `go run . policy test`，`make bench` 指向 `internal/app`。
- **V2-16**：`bank_card` 改为先校验发卡行前缀和长度（Visa、Mastercard、Amex、银联、JCB、Discover、Diners）再做 Luhn 校验，以 1 开头的毫秒时间戳和雪花 ID 不再命中。高熵检测的豁免字段内置 `trace_id`、`span_id`、`request_id`、`uid`、`commit`、`digest`、`sha256`、`image` 等，`egress.allowKeys` 可追加。`egress.customRules` 的正则在启动时编译，非法正则或能匹配空串的规则会让网关拒绝启动。估算 Token 数记入审计事件的 `estimated_tokens` 字段（审计日志沿用 snake_case）和指标 `airlock_egress_estimated_tokens_total`。
- **V2-17**：`cmd/` 现在是 `root.go`（含 `serve`、隐藏的沙箱辅助命令和 `loadConfig`）、`policy.go`（`policy`、`control-plane`）、`audit.go`、`capability.go`、`plugin.go`、`approval.go`、`check.go`，每个文件对应一个顶层子命令。`plugin.go` 里两处重复的"读配置"代码改为复用 `loadConfig`，报错文案不变。
- **命名约定（V2 收尾）**：按"给谁看"分层统一。小驼峰：YAML 配置、返回给 Agent 的结果信封、OPA `input`（含 `allowedEnvs`、`principalEnv`）、全部 `input.facts.*`（如 `facts.sql.statementType`、`hasWhere`、`readOnly`，`facts.shell.pipesToInterpreter`、`redirectTargets`、`positionalArgs`，`facts.asset.ownerTeam`）、策略义务，以及策略数据（`data.airlock.allowedTools`，`data.settings.commandGrants`，授权模板的 `assetGlob`、`argPatterns`、`longFlags`，环境设置的 `criticalQuorum`、`nightWriteBlock.startHour/endHour`）。snake_case：审计日志、Prometheus 指标与标签、Webhook 通知体，这些面向 SIEM / ClickHouse / 告警管道。拒因码（如 `night_write_block`、`unbounded_query`）是稳定的取值而非字段名，保持不变；Rego 规则名和包名（如 `airlock.custom.command_grants`）也不变。已有的自定义 Rego、`data.json` 和 `policy shadow` 用的历史输入 JSONL 需要按新字段名迁移。
- **V2-18**：证书由 `broker.KeyPair` 统一加载：每次握手最多每秒检查一次文件的修改时间和大小，变化后重新读取；新证书解析失败时继续使用上一对有效证书，不中断服务。入站监听、出站 mTLS（`servers[].certFile`/`keyFile`）和 Redis 客户端证书共用这套逻辑。`requireDownstreamTls`/`requireDownstreamMtls` 对回环地址（`127.0.0.1`、`::1`、`localhost`）的 HTTP 下游豁免，这样 Sidecar 后面的明文监听仍可使用；stdio 下游不受影响。`check` 对非回环的明文下游和未开 TLS 的非回环 Redis 给出 WARN。Sidecar 模板在 `deploy/mtls-sidecar/`（nginx，`:8443` 校验客户端证书后转发到 `127.0.0.1`）。
- **V2-19**：每次发送时用当前时间戳重新计算签名。通用 `webhook` 的签名输入为 `timestamp + "." + body`，接收方应拒绝与本地时间相差超过 5 分钟的请求。飞书的签名以 `timestamp + "\n" + secret` 为 HMAC 密钥、对空串计算；钉钉以 `secret` 为密钥、对毫秒时间戳 `+ "\n" + secret` 计算，结果做 URL 编码后放入 Query，两者都按官方规范实现，测试向量用独立实现交叉验证。`slack`、`wecom` 渠道没有官方的请求加签机制，配置 `secretEnv` 会在加载时报错，避免让人误以为请求已签名。
- **V2-20**：审批 HTTP 接口实际位于 `internal/ingress/http.go`（计划中写的 `internal/approval/http.go` 不存在）。防重放以 `subject:时间步` 为键：未配置 Redis 时存在内存里，配置了 Redis 时用 `SetNX`（键前缀 `airlock:totp:`，过期时间覆盖容差窗口），多副本共享。校验失败时 HTTP 返回 403 `totp_invalid`，审计结果记为 `totp_rejected`，不区分错码、过期、重放还是未配置密钥。使用 OIDC 身份的审批人可以不配 `tokenEnv`，只配 `totpSecretEnv`。CLI 的 `--totp` 是一次性验证码，不属于"令牌只从环境变量读取"约束的范围。
- **V2-21**：调用预算按会话计数，会话空闲 1 小时后计数清零。重复失败的计数键是"工具名 + 参数的确定性摘要"，在 15 分钟窗口内累计，成功一次即清零；被限流或被本保护拦截的调用不计入失败；换参数排障不受影响。stdio 会话没有 SessionID，整个进程视为一个会话；无状态 HTTP 的临时会话（`EphemeralSession`）不计调用预算，重复失败按主体计数。计数器不可用时 Fail-Closed（`loop_guard_unavailable`）。审计结果为 `loop_blocked`，Agent 收到 `session_budget_exceeded` 或 `repeated_failure`。
- **V2-22**：后台自动执行需要显式开启 `approval.autoExecute`，默认关闭，仍由 Agent 调用 `gateway.execute_plan`。开启后，审批通过的计划由网关以 `plan.requester`（创建时记录的身份，不含会话）身份重新走完整流水线：重新鉴权、校验哈希、CAS 认领，因此多副本下同一计划至多执行一次，策略在审批后变更同样生效。`gateway.plan_status` 只允许计划创建者查询；已过期并被清理的计划查不到。返回状态和不超过 1 KB 的脱敏摘要。Lark 卡片每次都按计划的当前状态重新渲染后原地 Patch，消息乱序到达也不会显示错误状态。卡片上的拒绝按钮在表单外，不需要 TOTP。`larkMessageId` 只存在计划里，不写入 Webhook 通知体。
- **V2-23**：窗口只免除单人审批：策略要求多人会签（`approvalQuorum > 1`）或直接拒绝的调用，在窗口内依旧会签或拒绝。审批窗口需要 `break-glass` 或 `jit-approver` 角色，必须带 TOTP，且审批人不能是申请人或窗口主体。待审批的申请 10 分钟后失效；窗口时长上限由 `approval.jitMaxSeconds` 配置，默认 4 小时。窗口状态在每次调用时检查，吊销或到期后立即恢复逐条审批，包括窗口期内创建但尚未执行的计划。窗口内的调用在审计事件中带 `jit_grant`。窗口记录不加密（不含参数），存放在 `airlock_grants` 表，同样用版本 CAS。
- **V2-24**：`GET /admin/status` 并行对各下游发送 MCP `ping`，单个下游超时 3 秒，返回健康状态、熔断状态、漂移暂停、锁定条数，以及锁文件路径和 SHA-256。`airlock status` 从 `AIRLOCK_ADMIN_TOKEN` 读取令牌；它和审批 CLI 共用 `cmd/client.go` 里的 HTTP 客户端。`audit query` 逐行流式扫描 JSONL，跳过损坏的行；时间可以写 RFC 3339 或相对时长（如 `2h`）；`--json` 按行输出匹配事件的 JSON（哈希链记录输出其中的 `event` 部分）。
- **V2-25**：只加密计划的 `document` 列（参数、Dry Run 结果、执行结果）。存储格式为 `v1:` + base64(salt ‖ nonce ‖ 密文)，HKDF 的 info 为 `airlock plan document v1`，AAD 为 `planId`。主密钥支持 base64 或 hex 编码的 32 字节。未开 `requireEncryption` 时，历史明文行可以继续读取，下次写入时自动加密；开启后遇到明文行直接报错。PostgreSQL 测试需要设置 `AIRLOCK_TEST_POSTGRES_DSN` 才运行，未设置时跳过；SQLite 测试始终运行。
- **V2-26**：`internal/connector/mcp.go` 拆成 `mcp.go`（结构体、工具调用、执行与转发）、`mcp_transport.go`（stdio/HTTP 传输、TLS/mTLS、凭据租约、响应体限长）、`mcp_session.go`（连接、退避、失效与关闭）、`mcp_drift.go`（指纹、漂移暂停与巡检）。进度透传放在 `Call` 里，没有单独拆出。`internal/app/gateway.go` 拆为 `gateway.go`（结构体、`New`、生命周期）、`setup_policy.go`、`setup_state.go`（存储、Redis、通知、TOTP、Lark）、`background.go`（漂移巡检、Lark 长连接、恢复暂停）和 `handlers.go`（流水线回调）。内部命名统一为 Server：`connector.Backend` → `connector.Server`，`backendSettings` → `serverSettings`，`runtime.backends`/`stopBackend` → `servers`/`stopServer`，`capability.Tool/Resource/Prompt.Backend` → `Server`，`capability.Spec.Backends` → `Servers`，`plugin.ToolRef.Backend` → `Server`，`app.Pin.Backend` → `Server`。OPA 的 `scope: backend` 和面向用户的报错文案不变。顺带修复了 `check` 的一个既有问题：原先每个下游的失败行都会附带所有下游的错误，现在只显示该下游自己的错误。

## 5. 统一验收门禁

```sh
PATH="/usr/local/go/bin:$PATH" go version  # 必须 >= go1.27.0
PATH="/usr/local/go/bin:$PATH" make fix    # 含 CI: go fix -diff ./...
PATH="/usr/local/go/bin:$PATH" make build  # CGO_ENABLED=0 全量静态编译
PATH="/usr/local/go/bin:$PATH" make vet    # Go 静态检查
PATH="/usr/local/go/bin:$PATH" make test   # go test -race ./... 全包通过
```

V2 专项回归验证：
1. `servers` 小驼峰配置全量切换与 `airlock check` 体检通过；
2. `routeByArg` 跨集群路由、可信环境注入 OPA 与路由参数剥离验证；
3. `notifications/progress` 进度透传 + DLP 脱敏 + `goroutineleak` 零泄漏断言；
4. 插件签名篡改拒绝、Prompt Injection 检出/扣留、Redis 多副本漂移同步与审批全生命周期回调幂等性验证；
5. 运维 DSL 语义拦截回归：验证 K8s Manifest/Patch 容器逃逸字段（`privileged` / `hostNetwork` / `hostPath: /`）、PromQL/LogQL 无标签大跨度正则（`{__name__=~".*"}[30d]`）、Redis 高危阻塞命令（`KEYS *` / `FLUSHALL` / `CONFIG SET` / `EVAL`）及 MySQL 8.0 CTE / 多语句 SQL 解析均在进入下游 MCP 前被 OPA 正确处理。
