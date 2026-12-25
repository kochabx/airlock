# 网关架构

airlock 是通用的 MCP 安全网关，位于 AI Agent 与下游 MCP Server / OpenAPI 服务之间，自身不内置原生驱动。所有请求经统一洋葱管道（`broker.Pipeline`）治理，能力目录、策略与凭据由控制面管理。配置与接口规范见 [configuration.md](configuration.md) 与 [api/openapi.yaml](../api/openapi.yaml)。

## 设计原则

1. **默认拒绝、最小权限**：未注册、未声明 `access`、`access: deny`、角色不匹配或策略未放行的能力均不可见、不可调。
2. **凭据零透传**：下游凭据按调用以租约注入，不进入 Prompt、参数、审计或结果。
3. **先规范化再决策**：命令与查询先解析为结构化事实再交 OPA 评估，不对原始字符串做正则放行。
4. **策略单调收紧**：下层策略与插件只能收紧；冲突或未知必填义务 Fail-Closed。
5. **控制面与数据面解耦**：单机（SQLite + 本地 YAML；memory 仅开发）与集群（PostgreSQL + Redis + 签名 Bundle + Vault）共用同一套领域接口。
6. **MCP-First**：上游对接标准 MCP 客户端，下游只接 MCP Server，扩展能力无需修改网关代码。

## 数据面管道

| 顺序 | 中间件 | 包 | 职责 |
|---|---|---|---|
| 1 | 观测 | audit | OTel Span、指标、审计 `trace_id` 关联与可选 FlightRecorder |
| 2 | Fail-Closed 审计 | audit | 每次调用记一条事件；`audit.failure: block` 时写失败即扣留结果 |
| 3 | 粗粒度配额 | connector | 全局、租户、主体三维限流，早于解析、策略与数据库操作 |
| 4 | 计划装载 | approval | 将 `gateway.execute_plan` 还原为计划内调用 |
| 5 | 能力解析 | binding | 按角色视图解析能力；校验并补齐 `paramLocks` 与参数 Schema |
| 6 | 工具配额 | connector | 按工具限流 |
| 7 | 规范化 | canonicalizer | 解析 Shell/MySQL/K8s/PromQL/LogQL/Redis 为结构化事实并补全资产元数据 |
| 8 | 策略决策 | policy | 附加会话调用摘要（`facts.history`），执行四层 OPA 单调合并与 Obligations |
| 9 | 取证 | audit | 策略要求时以 HPKE 封装原始参数写入取证库 |
| 10 | 风险闸门 | approval | 写操作生成带 `plan_hash` 的计划（可附 Dry Run）；执行时校验哈希、会签与 CAS 领取 |
| 11 | 出口治理 | egress | 结构化脱敏、DLP、假名化、控制符清洗、注入检测与信封、预算截断、`post_call` Hook |
| 12 | 读调用合并 | connector | 合并同主体/凭据/参数的只读调用并在 TTL 内复用 |
| 13 | 执行控制 | connector | 超时、只读重试、并发控制 |
| 终端 | 连接器 | connector | 按调用申请/释放凭据租约并调用下游 |

## 包与依赖

- **组装根**：`internal/app` 是唯一组装根，其余包仅依赖 `broker` 端口接口；`cmd` 仅负责 CLI 绑定。
- **依赖方向**（`internal/broker/architecture_test.go` 强制校验 `internal/**` 与 `cmd/`）：
  - `broker` 仅依赖标准库；`broker/*` 仅依赖标准库与 `broker`。
  - `storage/sqldb` 不导入内部包；其余 `storage/*` 仅依赖 `broker`、`broker/*` 与 `storage/*`；仅 `storage` 可导入 `go-redis`。
  - `controlplane/manage` 仅依赖 `broker`、`broker/*` 与纯能力端口（严禁导入 `storage/*`、`ingress/*`、`app`、`cmd`）。
  - `ingress/*` 仅依赖 `broker`、`broker/*` 与 `ingress/*`。
  - `app` 可导入任意包但禁止被导入；`cmd` 只能经 `app` 使用存储。
- **网络与容器隔离**：出站拨号统一拒绝云元数据、链路本地、组播与未指定地址并关闭环境代理；远程插件与 OAuth 元数据额外拒绝环回、私网及 CGNAT。Runner `isolated` 网络按显式出口规则放行，HTTP 工作负载不可见控制面令牌，stdio 经独立认证 bridge 接入。

## 核心机制

- **配置叠加**：静态 YAML 为不可变基线，`controlplane/manage` 通过 `OverlayPipeline` 叠加动态配置（`roles`、`upstreams`、`governance`），同名冲突返回 `409 Conflict`；`Reconciler` 统一去抖重试，失败保留旧快照。
- **工具审核与防漂移**：暴露策略（显式 `tools:` > 通配 `rules` > 默认隐藏，`access: deny` 永不暴露）与审批库中的 SHA-256 指纹审核状态同时满足才暴露。下游变更进入待审核（不自动批准），运行期指纹漂移立即暂停整个 upstream 并经 Redis 广播至全副本。
- **策略四层单调合并**：平台红线（`guardrails.rego`）→ 资产策略（`assets.rego`）→ 租户 RBAC（`tenant.rego`）→ 自定义与插件 Rego；取最严格决策，支持签名 Bundle（RS256 + 可选分离式 ML-DSA-65）与 Shadow 对比。
- **两阶段审批**：`planned → approved / rejected / expired → executing → succeeded / failed / unknown`。`plan_hash` 绑定工具、规范化参数、目标指纹与策略版本；禁止自审，支持会签、破窗与 Dry Run；`unknown` 不自动重试，通过 `statusTool` 或人工 `resolve` 收敛；SQL 版本号 CAS 防止多副本重复执行。
- **接入与连接器**：HTTP 层基于 Gin（严格 `encoding/json/v2` 绑定，路由与错误码由 OpenAPI 测试强校验），按平面隔离数据面（`/mcp`、内置 OAuth 2.1）、管理面与控制台（`/ui`）。MCP 连接器提供指纹缓存、进度脱敏转发、三态熔断器、按次凭据覆盖与响应大小上限。

## 信任边界与密码学

- **隔离与信封**：HTTP 按请求鉴权，Vault 动态租约用毕即撤；下游输出一律视为不可信数据，超阈值转为 Artifact 句柄，元数据随 `_meta.airlock` 传递。
- **原子快照与平滑重载**：`internal/app/runtime.go` 经 `atomic.Pointer` 整体切换运行态，单次请求固定一代快照；新连接与插件 Hook 预建就绪后切换，旧资源保留宽限期。
- **密码学**：取证库采用 HPKE（ML-KEM-768 + X25519 / AES-256-GCM，网关仅持公钥）；假名按实体类型用会话盐经 HKDF 派生密钥；ID 采用 UUIDv7；支持 `GOEXPERIMENT=runtimesecret` 擦除凭据签发栈与寄存器。

## 已知边界

- 默认单测仅跑 SQLite，`make test-pg` 起临时 Docker PostgreSQL 验证并发 CAS。
- 不转发下游 elicitation（无状态 HTTP 与共享下游会话无法安全路由追问）。
- Vault、OIDC、ClickHouse、飞书等外部系统以协议级假服务测试；KMS / STS 经 `secrets.exec` 或 `secrets.oauth` 接入，不内置云厂商 SDK。
- 会话历史（`facts.history`）在 `postgres` + Redis 下跨副本共享，单机模式存进程内存。
- `StreamScrubber` 已接入 LLM（`/v1/*`）与 A2A（`/a2a`）SSE 流式脱敏；控制台经 `/events` SSE 订阅变更。
