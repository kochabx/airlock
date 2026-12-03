# airlock 生产优化与 Gin HTTP 现代化改造计划

> **文档分工**：[architecture-plan.md](./architecture-plan.md) 作为主架构蓝图记录总体设计与 Phase 1–5 演进；本文档聚焦**代码审计发现的生产硬伤、Gin + `ShouldBind` HTTP 层改造规范、性能/安全加固以及 Go 1.27 特性完整兑现**，按优先级独立推进与验收。

---

## 1. 文档定位与约束前提

### 1.1 为什么拆分为独立文档
- 主蓝图 `docs/architecture-plan.md` 已超过 600 行，主要承载六边形架构、OPA/Egress/2PC 规范与 Phase 1–5 实施路线。
- 将本次**生产级性能瓶颈修复、HTTP 接入层框架化重构（Gin + `ShouldBind`）、安全边界加固与测试补齐**拆分为独立优化清单，能够避免主文档过度膨胀，同时便于按 `P0 → P1 → P2` 逐项跟踪验收。

### 1.2 延续的架构与工程红线
- **工具链基线**：**Go 1.27.0+**（`CGO_ENABLED=0`、`GOWORK=off`、`go fix -diff ./...` 零差异）。
- **命名体系**：**方案 B（`internal/broker` + `internal/capability`）**。
- **网关边界**：**MCP-First 纯通用安全网关**、**Headless 纯 API 审批**（无 Web UI、无 TOTP、不绑定 Multica）。
- **HTTP 层选型**：迁移至 **`github.com/gin-gonic/gin`** + **`c.ShouldBind*`**（`ShouldBindUri` / `ShouldBindJSON` / `ShouldBindQuery`），同时严格保留现有安全基线（拒绝未知 JSON 字段、不泄漏内部错误、不污染 stdout）。
- **配置层统一**：全仓所有配置文件读取（`gateway.yaml`、`servers.yaml`、`tools.yaml`、`tools.lock.yaml`、`assets.yaml`、`plugin.yaml`）统一收敛至 **`github.com/spf13/viper`**；通过 `viper.DecoderConfigOption` 将解码标签统一自定义为 **`dc.TagName = "json"`**（配置结构体只保留一套小驼峰 `json:"camelCase"`，禁止混写 `mapstructure` / `yaml` 冗余 tag）；全仓 YAML 配置文件 Key 全面采用**小驼峰（`camelCase`）**，环境变量通过显式双参 `BindEnv` 保持 `AIRLOCK_*` 大写下划线风格；并通过自定义 Codec 保障 JSON Schema 与指纹字段大小写无损（取代 ADR 0001 中针对 `tools.yaml` 的旧约定）。

---

## 2. HTTP 层 Gin + `ShouldBind` 改造规范（专项设计）

### 2.1 引擎与日志初始化规范
- 必须使用 `gin.SetMode(gin.ReleaseMode)` + `gin.New()`，显式挂载 `gin.Recovery()` 与基于 `log/slog` 的结构化访问日志中间件。
- **严禁使用 `gin.Default()`**：防止 Gin 默认 Logger 向 `stdout` 输出非结构化文本，污染统一日志采集或干扰 `stdio` 协议通道。

### 2.2 路由分组与中间件架构
| 路由分组 | 路径 | 挂载中间件 | 职责与安全要求 |
|---|---|---|---|
| **Public 探针组** | `GET /healthz`<br/>`GET /readyz` | `Recovery` + `slog` | 进程存活与下游/Redis 探活（1s 超时） |
| **MCP 协议组** | `ANY /mcp` | Agent `AuthN` → 1MB Body 限制 → 剥离原始 `Authorization` | 将已认证 `broker.Principal` 注入 `context`，无缝挂载官方 SDK `mcp.NewStreamableHTTPHandler` |
| **Headless 审批组** | `GET /approvals`<br/>`GET /approvals/:id`<br/>`POST /approvals/:id`<br/>`POST /approvals/:id/reject`<br/>`POST /approvals/:id/break-glass`<br/>`POST /approvals/:id/resolve` | Reviewer `AuthN` + `http.NewCrossOriginProtection()` 适配 + 独立限流器 + `Cache-Control: no-store` | `ShouldBindQuery` 校验列表筛选参数（`state`/`limit`/`owner`/`tool`），`ShouldBindUri` 校验 `:id`，`ShouldBindJSON` 校验请求体，先写 `review_intent` 审计再流转状态 |
| **控制面管理组** | `GET /admin/snapshot`<br/>`POST /admin/reload` | Admin `AuthN` + `http.NewCrossOriginProtection()` 适配 + 独立限流器 + `Cache-Control: no-store` | 查看当前快照版本、触发无停机原子重载；失败返回脱敏错误，内部细节仅写 `slog` |

### 2.3 `ShouldBind` 参数校验与安全防坑契约

```go
package ingress

// PlanURI 统一绑定并校验审批路径参数。
type PlanURI struct {
	ID string `uri:"id" binding:"required,uuid"`
}

// ReviewActionRequest 用于 approve / reject（允许空 Body，非空时严格校验）。
type ReviewActionRequest struct {
	Reason string `json:"reason" binding:"omitempty,max=500"`
}

// BreakGlassRequest 用于紧急破窗，强制要求提供原因。
type BreakGlassRequest struct {
	Reason string `json:"reason" binding:"required,min=1,max=500"`
}

// ResolveRequest 用于人工对账收敛 Unknown 状态。
type ResolveRequest struct {
	State       string `json:"state" binding:"required,oneof=succeeded failed"`
	ExecutionID string `json:"execution_id" binding:"omitempty,max=128"`
}
```

必须落地的 4 条防坑守则：
1. **严格拒绝未知字段（防止安全回退）**：Gin 默认 `ShouldBindJSON` 会静默忽略未知 JSON 字段。改造时必须设置 `binding.EnableDecoderDisallowUnknownFields = true`（或封装基于 Go 1.27 `encoding/json/v2` + `json.RejectUnknownMembers(true)` 的自定义 JSON Binder），保持严防参数走私基线。
2. **区分可选与必填 Body**：`POST /approvals/:id` 与 `/reject` 允许空 Body（读到 `io.EOF` 放行），非空则走 `c.ShouldBindJSON`；`/break-glass` 与 `/resolve` 强制 `c.ShouldBindJSON`。
3. **统一脱敏错误响应**：`ShouldBind*` 校验失败禁止将 Go 结构体名、底层 `validator` 细节或 `json` 解析内部栈透出给客户端，统一返回脱敏格式 `400 {"error":"invalid_request","message":"..."}`（`PlanURI` 校验失败返回 `404` 保持原有行为）；`/admin/reload` 失败返回脱敏 `422` 并将完整错误写入 `slog`。
4. **依赖收敛与静态编译**：接入 `github.com/gin-gonic/gin` 时复用仓库已有的 `github.com/go-playground/validator/v10`，更新 `go.mod` / `go.sum` 后必须验证 `CGO_ENABLED=0` 静态编译通过。

---

## 3. 分优先级优化任务清单（`O1` → `O20`）

### P0：生产高并发性能与核心安全硬伤（优先修复）

- [x] **O1 消除热路径每次 MCP 调用重拉全量 `tools/list`**
  - 涉及文件：[internal/connector/mcp.go](file:///root/workspace/airlock/internal/connector/mcp.go)
  - 问题根因：`Call()`（L221–L231）每次调用 pinned 工具都会同步调用 `schemaHashes()` 拉取全量 `tools/list` 并重算全部工具指纹，导致每次调用平白增加 1 次网络 RTT，高并发下极易打爆下游 MCP。
  - 优化方案：引入指纹校验 TTL 缓存 + 监听 MCP `notifications/tools/list_changed` 通知主动失效 + `singleflight` 合并并发校验 + 后台低频巡检；保持发现漂移立即 `paused` 熔断语义。
  - 验收标准：同一 TTL 周期内高频并发调用只触发 1 次校验，`list_changed` 通知或巡检发现漂移立即阻断。

- [x] **O2 解除 `MCP.slots` 8 并发硬编码并修复单次错误误杀共享会话**
  - 涉及文件：[internal/connector/mcp.go](file:///root/workspace/airlock/internal/connector/mcp.go)、[internal/controlplane/config.go](file:///root/workspace/airlock/internal/controlplane/config.go)
  - 问题根因：`slots` 硬编码容量 8（L51）限制多 Agent 共享单个 HTTP MCP 吞吐；且任意调用报错都会执行 `s.invalidate(session, err)` 直接关闭共享 `session`（L232–L236），误杀并发在途请求。
  - 优化方案：将并发槽位改为可配置项（带合理默认值）；严格区分**传输层断连 / stdio 超时**与**单次工具业务错误**，仅在真正断连或超时强杀子进程时重建会话。
  - 验收标准：并发调用中单次工具报错不影响其他在途请求，连接真正断开后按指数退避自动恢复。

- [x] **O3 前置粗粒度限流，防 AST / OPA / DB CPU 放大攻击**
  - 涉及文件：[cmd/airlock/gateway.go](file:///root/workspace/airlock/cmd/airlock/gateway.go)、[internal/connector/quota.go](file:///root/workspace/airlock/internal/connector/quota.go)
  - 问题根因：当前 `QuotaMiddleware` 位于 `approval.Load`、`capability`、`canonicalizer`、`policy`、`Forensics` 之后（L156–L167），高频刷请求会先消耗数据库、Shell/SQL AST 解析与 OPA 算力。
  - 优化方案：拆为两级限流——`Global / PerTenant / PerPrincipal` 粗粒度限流前置至管道最外层（紧跟遥测与审计之后），`PerTool` 细粒度限流保留在 `capability` 解析之后。
  - 验收标准：超限请求在进入 `canonicalizer` 与 `policy` 前即被拦截，压测下恶意高频请求不放大 OPA/DB 负载。

- [x] **O4 打通 MCP 连接器按请求注入动态 `SecretLease`（支撑单实例 K8s MCP 方案一）**
  - 涉及文件：[internal/connector/mcp.go](file:///root/workspace/airlock/internal/connector/mcp.go)
  - 关联任务：与 [architecture-plan.md](./architecture-plan.md) 中的 `P5-1`（`rules[].secretRef` → `BindingMeta.SecretRef`）及 `P5-4`（单实例 `kubernetes-mcp-server` 部署模板）联动，是“单实例 K8s MCP + 按规则动态注入 RO/RW 短 Token”的核心数据面支撑。
  - 问题根因：`Invoke` / `Execute` 直接忽略 `broker.SecretLease`（L331–L342），导致纯 MCP-First 模式下远程 HTTP MCP 无法使用 `secrets.Broker`（Vault / STS / exec）签发的动态短期 Token。
  - 优化方案：在 HTTP MCP Transport 支持从请求 `context` 读取并注入当次调用的 `SecretLease` 凭据到 `Authorization: Bearer`（或配置的认证头，优先于静态 `secretEnv`）；严格控制凭据生命周期：`read` 规则仅租用只读 SA Token，`write` 规则仅在审批通过进入 `Execute` 瞬间租用受限写 SA Token（创建 `Plan` 阶段不获取写凭据，若启用 `dry_run` 则在预览后立即释放）。
  - 验收标准：多租户/多角色或读/写规则并发调用同一 HTTP MCP 时，各自携带独立的动态短期凭据且零串号风险，调用结束立即释放租约。

### P1：HTTP 层 Gin + `ShouldBind` 重构与安全边界补强

- [x] **O5 HTTP 接入层与控制面迁移至 Gin + `ShouldBind`，补齐 CSRF / 限流 / 错误脱敏**
  - 涉及文件：`go.mod`、[internal/ingress/http.go](file:///root/workspace/airlock/internal/ingress/http.go)、[internal/ingress/http_test.go](file:///root/workspace/airlock/internal/ingress/http_test.go)、[internal/controlplane/controlplane.go](file:///root/workspace/airlock/internal/controlplane/controlplane.go)、[cmd/airlock/serve.go](file:///root/workspace/airlock/cmd/airlock/serve.go)
  - 优化方案：按第 2 节规范全面迁移至 `gin.New()`（ReleaseMode）+ `ShouldBindUri` / `ShouldBindJSON` + 严格拒绝未知字段 + `http.NewCrossOriginProtection()` 中间件 + `/approvals` 与 `/admin` 独立限流 + 统一脱敏错误响应 + 无缝挂载 `StreamableHTTPHandler`。
  - 验收标准：所有审批与管理接口通过 `ShouldBind*` 校验；非法 UUID、未知 JSON 字段、空/超长 `reason`、非法 `state`、跨站伪造请求均返回准确状态码且不泄露内部错误细节；HTTP 测试全绿并覆盖绑定/CSRF 专项用例。

- [x] **O6 补强 `internal/egress` 三处真实边界漏洞**
  - 涉及文件：[internal/egress/stages.go](file:///root/workspace/airlock/internal/egress/stages.go)、[internal/egress/egress.go](file:///root/workspace/airlock/internal/egress/egress.go)、[internal/ingress/http.go](file:///root/workspace/airlock/internal/ingress/http.go)、[internal/connector/mcp.go](file:///root/workspace/airlock/internal/connector/mcp.go)
  - 优化方案：
    1. 多文档 YAML（多个 `---` 分隔）改用 `yaml.NewDecoder` 逐文档循环解码与结构化脱敏，避免遗漏后续文档的 `Secret.data`；
    2. 给下游响应读取施加有界上限保护，结合流式 Head+Tail 采样防止大日志 OOM；
    3. 补齐 HTTP 请求级/会话级 `SessionID` 传递（或显式客户端会话头约束）并使用 `crypto/hkdf` 做会话与实体域密钥派生，避免 `Stateless` 模式下长期共用同一假名盐。
  - 验收标准：多文档 K8s YAML 全部文档的 Secret 均被脱敏；超大响应不触发内存暴涨；不同会话假名映射彻底隔离。

- [x] **O7 增强热重载并消除 `gw.controls` 每次调用拼接分配与内存累积**
  - 涉及文件：[cmd/airlock/gateway.go](file:///root/workspace/airlock/cmd/airlock/gateway.go)、[internal/capability/capability.go](file:///root/workspace/airlock/internal/capability/capability.go)
  - 问题根因：`gw.controls` 每次调用 `fmt.Sprintf("%s/%+v", name, b.Limits)` 且旧 `*connector.Control` 永不回收（L515–L520）；修改锁指纹或后端配置时 `rebuild()` 直接拒绝重载（L464–L479）。
  - 优化方案：将 `*connector.Control` 预构建并挂入不可变 `capability.Catalog` 快照，随 `atomic.Pointer` 切换自动 GC（热路径零分配）；支持热重载刷新锁指纹（重新核验后生效）及对新增/变更 MCP 后端做增量建连与旧连接优雅 Drain。
  - 验收标准：压测下 `control()` 零字符串分配；更新 `tools.lock.yaml` 或新增 MCP 后端后 `POST /admin/reload` 可零停机生效。

- [x] **O11 全仓配置文件统一迁移至 Viper（自定义 `json` Tag + 全量小驼峰 Key + JSON Schema 大小写保真）**
  - 涉及文件：[internal/controlplane/config.go](file:///root/workspace/airlock/internal/controlplane/config.go)、[internal/controlplane/rules.go](file:///root/workspace/airlock/internal/controlplane/rules.go)、[internal/canonicalizer/canonicalizer.go](file:///root/workspace/airlock/internal/canonicalizer/canonicalizer.go)、[internal/plugin/manifest.go](file:///root/workspace/airlock/internal/plugin/manifest.go)、[internal/policy/source.go](file:///root/workspace/airlock/internal/policy/source.go)、`config/*.yaml`、`deploy/*.yaml` 及对应单测
  - 统一范围：`gateway.yaml`、`servers.yaml`、`tools.yaml`、`tools.lock.yaml`、`assets.yaml`、`plugin.yaml` 与策略 YAML 全部统一经 `os.OpenRoot` + 公共 `viper.NewWithOptions(...)` 加载器读取（注：[internal/egress/stages.go](file:///root/workspace/airlock/internal/egress/stages.go) 对下游响应体做流式多文档 YAML 脱敏属于数据面内容处理而非配置加载，继续保留 `yaml.NewDecoder`）。
  - 必须落地的 5 项设计规范：
    1. **Viper 自定义 `json` Tag + 全量小驼峰（`camelCase`）Key**：统一在 `UnmarshalExact` 传入 `func(dc *mapstructure.DecoderConfig) { dc.TagName = "json" }`；所有配置结构体仅维护一套小驼峰 `json:"camelCase"` tag（移除 `mapstructure` 与冗余 `yaml` tag），覆盖全部 YAML 配置文件 Key（如 `serversFile`、`toolsFile`、`toolsLockFile`、`assetsFile`、`auditFile`、`auditFailure`、`authTokenEnv`、`secretRef`、`secretEnv`、`inputSchema`、`outputSchema`、`schemaSha256`、`redactFields`、`timeoutSeconds`、`ratePerSecond`、`maxBytes`、`maxLines`、`schemaCheckSeconds`、`maxConcurrency`、`maxResponseBytes` 等，含 `O1`/`O2`/`O4` 新增配置项）。`tools.lock.yaml` 写回同步按小驼峰输出（`inputSchema`、`outputSchema`、`sha256`）。
    2. **环境变量显式双参绑定**：所有环境变量覆写改为双参 `v.BindEnv("auditFile", "AIRLOCK_AUDIT_FILE")`、`v.BindEnv("authTokenEnv", "AIRLOCK_AUTH_TOKEN_ENV")` 等，保持 YAML 小驼峰与 POSIX 大写下划线环境变量互不冲突。
    3. **JSON Schema / Descriptor 大小写保真**：通过 `viper.WithCodecRegistry` 注册自定义 YAML Codec，在解码期将 `inputSchema`、`outputSchema`、`annotations` 等大小写敏感子树封装为不透明具名字节类型（绕过 Viper v1.21.0 `insensitiviseMap` / `insensitiviseVal` 递归压小写），再于 `UnmarshalExact` 阶段经 `mapstructure.DecodeHookFunc` 精确还原为原始大小写的 `map[string]any`。
    4. **单文档与未知字段强校验**：自定义 Viper YAML Codec 内保留单文档检查（拒绝多文档拼接），全量调用 `UnmarshalExact` 拒绝未知字段（旧 `snake_case` 键一并作为未知字段拦截，避免静默忽略）。
    5. **边界清晰**：本项仅将 YAML 配置文件 Key 统一为小驼峰；MCP 协议保留名（如 `notifications/tools/list_changed`）、下游工具名（如 `pods_delete`）、既有 OPA `input` / `audit.jsonl` / HTTP API 协议字段保持契约稳定不变。
  - 验收标准：全仓所有配置文件均经统一 Viper（`TagName="json"`）加载且全为小驼峰 Key；配置结构体无 `mapstructure` tag；`AIRLOCK_*` 环境变量覆写正常；`additionalProperties: false`、驼峰参数名与 `tools.lock.yaml` SHA-256 指纹校验 100% 大小写无损；旧 `snake_case` 未知键与多文档 YAML 均被严格拒绝。

- [x] **O12 审批队列列表 API（`GET /approvals`）与轻量运维审批 CLI**
  - 涉及文件：[internal/ingress/http.go](file:///root/workspace/airlock/internal/ingress/http.go)、[internal/ingress/http_test.go](file:///root/workspace/airlock/internal/ingress/http_test.go)、[internal/approval/store.go](file:///root/workspace/airlock/internal/approval/store.go)、[cmd/airlock/ops.go](file:///root/workspace/airlock/cmd/airlock/ops.go)
  - 优化方案：在 `/approvals` Gin 路由组新增 `GET /approvals`，定义 `ListPlansQuery` DTO 使用 **`c.ShouldBindQuery`** 校验 `state`（8 态枚举）、`limit`（`1..200`）、`owner`、`tool`，复用已有 `approval.Store.List`（补齐筛选字段）；同步新增 `airlock approval list / view / approve / reject / resolve` CLI 子命令。
  - 验收标准：上层编排平台可直接拉取待审批与 `unknown` 对账队列；非法查询参数经 `ShouldBindQuery` 脱敏返回 `400`。

- [x] **O13 通用 MCP 写工具的声明式 `DryRun` 映射与异步对账扩展**
  - 涉及文件：[internal/controlplane/config.go](file:///root/workspace/airlock/internal/controlplane/config.go)、[internal/controlplane/rules.go](file:///root/workspace/airlock/internal/controlplane/rules.go)、[internal/capability/capability.go](file:///root/workspace/airlock/internal/capability/capability.go)、[internal/connector/mcp.go](file:///root/workspace/airlock/internal/connector/mcp.go)
  - 优化方案：在 `tools.yaml` 的 `rules` 与 `tools` 支持可选小驼峰配置 `dryRunTool`、`dryRunArgs`（如给第三方 K8s MCP 写工具自动注入 `{"dryRun": "All"}` 或路由至配套预检工具）及可选 `statusTool`；让 `connector.MCP` 实现 `broker.DryRunner` 与可选 `broker.StatusChecker`，释放纯 MCP-First 场景下 OPA `dry_run_first: true` 预览能力。
  - 验收标准：配置 `dryRunArgs`/`dryRunTool` 的第三方 MCP 写工具在创建计划时自动产出预览结果并通过 `dry_run_first` 门禁；未配置且策略强制要求时保持 Fail-Closed 拒绝。

- [x] **O14 对齐单实例 K8s MCP + 动态 Token 透传部署清单（补齐 `P5-4` 方案一交付）**
  - 涉及文件：`deploy/kubernetes-mcp/`、[config/servers.k8s-mcp.example.yaml](file:///root/workspace/airlock/config/servers.k8s-mcp.example.yaml)、[config/tools.k8s-mcp.example.yaml](file:///root/workspace/airlock/config/tools.k8s-mcp.example.yaml)、[config/gateway.k8s-mcp.example.yaml](file:///root/workspace/airlock/config/gateway.k8s-mcp.example.yaml)
  - 优化方案：将当前停留在双实例（`k8s-ro`/`k8s-rw`）的清单升级为**方案一单实例部署模板**：目标集群仅部署 1 个 `kubernetes-mcp-server`（Streamable HTTP + Bearer 透传、`automountServiceAccountToken: false`、零静态 `kubeconfig`），配套 `k8s-ro` / `k8s-rw` 两套最小权限 `ServiceAccount + RoleBinding` + `ValidatingAdmissionPolicy` 及 Vault/`TokenRequest` 短期签发示例，示例配置全面使用小驼峰 Key + `rules[].secretRef`。
  - 验收标准：单实例清单与小驼峰示例配置校验通过，端到端演示“只读 SA Token 直通 + 写 SA Token 审批执行”零冗余闭环。

- [x] **O15 监听下游 MCP 主动推送 `notifications/tools/list_changed` 秒级联动**
  - 涉及文件：[internal/connector/mcp.go](file:///root/workspace/airlock/internal/connector/mcp.go)、[internal/connector/schema_test.go](file:///root/workspace/airlock/internal/connector/schema_test.go)
  - 优化方案：为 MCP SDK Client 注册 `ToolListChangedHandler`，收到下游 `notifications/tools/list_changed` 通知时立即失效指纹缓存并触发 `singleflight` 复核；若指纹漂移立即 `paused` 熔断并写告警审计，无需等待下一次 `schemaCheckSeconds` 周期。
  - 验收标准：模拟下游推送 `list_changed` 并篡改工具描述时，网关秒级触发漂移阻断。

- [x] **O16 下游 MCP 后端三态熔断器（Circuit Breaker）**
  - 涉及文件：[internal/connector/control.go](file:///root/workspace/airlock/internal/connector/control.go)、[internal/connector/mcp.go](file:///root/workspace/airlock/internal/connector/mcp.go)、[internal/controlplane/config.go](file:///root/workspace/airlock/internal/controlplane/config.go)
  - 优化方案：为下游后端引入可配置三态熔断器（`Closed / Open / Half-Open`，小驼峰配置 `circuitBreaker: {failureThreshold, openSeconds, halfOpenMaxCalls}`）；仅统计传输断连、超时与 5xx 故障（排除业务参数错），触发后快速失败（Fast-Fail）并在冷却期后半开探活自动恢复。
  - 验收标准：下游 MCP 挂死时快速失败不占满并发槽位；通过 `testing/synctest` 确定性验证三态流转与恢复且零协程泄漏。

### P2：测试修复与 Go 1.27 特性完整兑现

- [x] **O8 修复 `TestNamespaces` 在受限容器内核 `ENOSYS` 下误报失败**
  - 涉及文件：[internal/connector/sandbox_test.go](file:///root/workspace/airlock/internal/connector/sandbox_test.go)
  - 问题根因：第 76 行仅跳过 `syscall.EPERM`，当前受限容器返回 `syscall.ENOSYS`（`function not implemented`）导致 `make test` 失败。
  - 优化方案：补充识别并跳过 `syscall.ENOSYS` / `syscall.EINVAL`（同时保留对真实功能异常的失败检测）。
  - 验收标准：在当前容器/CI 沙箱内 `make test` 全包零失败通过。

- [x] **O9 补齐 Go 1.27 特性落地与 OPA 评估热路径优化**
  - 涉及文件：全仓 `uuid` 调用处、`internal/audit/`、`internal/egress/`、[internal/policy/engine.go](file:///root/workspace/airlock/internal/policy/engine.go)、`cmd/airlock/`
  - 优化方案：
    1. 将 `TraceID`、`PlanID`、`AuditEventID` 从 `uuid.New()` 升级为时间有序的 `uuid.NewV7()`；
    2. 落地 `log/slog.NewMultiHandler`、`crypto/hkdf`、`crypto/hpke`（取证信封加密，含 `MLKEM768X25519`）及 `crypto/mldsa`（Bundle 签名预留）；
    3. 优化 `internal/policy/engine.go` 中 `parseLayer()` 的结构解析，减少每次请求二次 `json.Marshal` + `json.Unmarshal` 分配开销。
  - 验收标准：`go fix -diff ./...` 零差异；基准测试显示策略评估单次分配与耗时显著下降。

- [x] **O10 同步文档状态与压测对比基线**
  - 涉及文件：[docs/architecture-plan.md](file:///root/workspace/airlock/docs/architecture-plan.md)、[docs/optimization-plan.md](file:///root/workspace/airlock/docs/optimization-plan.md)、[cmd/airlock/bench_test.go](file:///root/workspace/airlock/cmd/airlock/bench_test.go)
  - 优化方案：核对并更新 Phase 5 实际完成状态；用 `testing.B.Loop()` 补齐优化前后核心热路径（HTTP Gin 入口 + `broker.Pipeline` + `MCP.Call` + `egress`）基准对比。
  - 验收标准：所有优化项勾选完结，留存可复现的基准数据。

- [x] **O17 对 Agent 友好的安全结构化拒因与大日志智能摘要**
  - 涉及文件：[internal/broker/errors.go](file:///root/workspace/airlock/internal/broker/errors.go)、[internal/ingress/ingress.go](file:///root/workspace/airlock/internal/ingress/ingress.go)、[internal/egress/egress.go](file:///root/workspace/airlock/internal/egress/egress.go)、[internal/egress/stages.go](file:///root/workspace/airlock/internal/egress/stages.go)
  - 优化方案：在不泄露内部 Rego 规则或敏感数据的前提下，返回标准化安全拒因码与指引（如 `change_freeze`、`requires_approval`、`namespace_not_allowed`、`schema_validation_failed`），防止 AI Agent 盲目死循环重试；为 `egress` 补充估算 Token 预算（`maxTokens`）与 `ERROR`/`FATAL`/`panic`/`Exception` 关键行优先保留策略。
  - 验收标准：Agent 可准确区分参数错、封网期、需审批与越权；日志裁剪优先保留关键错误上下文且不泄露策略内部细节。

- [x] **O18 单文件内联配置模式（与多文件外链互斥兼容）**
  - 涉及文件：[internal/controlplane/config.go](file:///root/workspace/airlock/internal/controlplane/config.go)、[internal/controlplane/config_test.go](file:///root/workspace/airlock/internal/controlplane/config_test.go)
  - 优化方案：允许在主配置 `gateway.yaml` 内直接内联 `servers` 与 `rules`/`tools`/`resources`/`prompts`（小驼峰 Key，走同一 Viper `TagName="json"` 加载），与 `serversFile`/`toolsFile` 互斥二选一（同时指定则校验拒绝），兼顾本地轻量 1 文件启动与生产多文件 GitOps。
  - 验收标准：单文件内联配置支持完整启动与热重载；内联与外链混写时返回明确校验错误。

- [x] **O19 上线前一键体检命令 `airlock doctor`**
  - 涉及文件：[cmd/airlock/ops.go](file:///root/workspace/airlock/cmd/airlock/ops.go)、`cmd/airlock/doctor.go`
  - 优化方案：新增 `airlock doctor -c gateway.yaml [--json]`，一次性体检 Viper 小驼峰配置合法性、环境变量/Vault/exec 凭据可达性、OPA 编译与 `*_test.rego` 测试、下游 MCP 连通性与 `tools.lock.yaml` 指纹、SQLite/Postgres/Redis 及审计路径可写性，并按结果返回明确退出码以对接 CI/CD。
  - 验收标准：任意前置依赖异常均精准报告故障项与修复建议，支持文本与 JSON 双输出。

- [x] **O20 Prometheus `/metrics` 端点、安全告警规则与 `runtime/secret.Do` 内存擦除加固**
  - 涉及文件：[internal/audit/telemetry.go](file:///root/workspace/airlock/internal/audit/telemetry.go)、[internal/ingress/http.go](file:///root/workspace/airlock/internal/ingress/http.go)、`deploy/alerts.prometheus.yaml`、[internal/secrets/secrets.go](file:///root/workspace/airlock/internal/secrets/secrets.go)、`internal/secrets/erase_secret.go`
  - 优化方案：新增受内网保护的 Prometheus `/metrics` Pull 端点（与现有 OTLP Push 共存）及生产安全告警规则模板（覆盖 `schema_paused`、`break_glass`、`audit_write_failed`、`unknown` 积压、熔断器打开）；为 `internal/secrets` 增加 `//go:build goexperiment.runtimesecret` 可选构建路径，用 Go 1.27 `runtime/secret.Do` 包裹短期凭据签发自动擦除栈与寄存器（默认构建平滑降级为显式内存清零）。
  - 验收标准：`/metrics` 正确导出指标；默认构建与 `GOEXPERIMENT=runtimesecret` 构建均通过 `make build && make test`。

---

## 4. 实现说明（2026-12-01）

- **O1/O2**：新增 `schema_check_seconds`、`max_concurrency`、`max_response_bytes` 三个后端配置项。O6 第 2 点的"有界读取"在连接器的 HTTP 传输层实现（`max_response_bytes`）；出口层另外只扫描首尾窗口。截断点优先落在换行或空白处，避免把一个密钥切成两半而漏检。
- **O3**：粗粒度配额放在审计之后、计划装载之前；工具配额放在能力解析之后。测试中，超额请求在审计里的原因是 `quota_principal`，而不是 `canonicalize_rejected`，说明它在命令解析之前就被拒绝了。
- **O4**：规则新增 `secret_ref`。计划中提到"P5-4 单实例 kubernetes-mcp-server 部署模板"，但 P5-4 实际交付的是双实例方案；单实例按规则切换凭据的数据面能力已经实现并有测试，单实例的部署清单没有另外提供。
- **O5**：控制面原来的 `controlplane.Admin` 处理器已删除，`/admin` 路由统一由 Gin 提供，并通过 `ingress.AdminAPI` 接口接入。
- **O6 第 3 点**：无状态 HTTP 模式使用 `X-Airlock-Session` 头。不带这个头时，每个请求使用一次性会话，不再共用同一个长期盐值。
- **O7**：插件变更仍需重启，因为 Hook 是独立进程。
- **O9**：`crypto/hpke` 用于取证封装，网关只持有公钥，满足 architecture-plan P4-3"仅离线私钥可解"的要求。`crypto/mldsa` 用作 Bundle 的第二重签名（`.mldsa` 分离签名），与 OPA 的 RS256 签名同时校验。`parseLayer` 的提升约 10%，没有达到"显著"：剩余耗时主要在 OPA 求值本身。

## 5. 实现说明（2026-12-02，O11–O20）

- **O11**：公共加载器在 [internal/controlplane/loader.go](file:///root/workspace/airlock/internal/controlplane/loader.go)。大小写敏感子树除 `inputSchema`、`outputSchema`、`annotations` 外，还包括 `dryRunArgs`、`backends`、`assets`、`grant`、`credentials`、`env`、`exec`、`endpoints`、`labels`、`redact`，因为这些子树的键是名字或数据，不是配置项。策略数据 YAML 整体作为不透明文档解码。`assets.yaml` 的 `ownerTeam` 进入 OPA 时仍是 `owner_team`（OPA `input` 契约不变）。
- **O12**：列表默认 100 条、最多 200 条，按创建时间正序（最早的在前）。SQL 存储在数据库里按 `state`、`owner` 过滤，`tool` 在内存中过滤。CLI 为 `airlock approval list|view|approve|reject|break-glass|resolve`，审批令牌只从环境变量读取（默认 `AIRLOCK_REVIEWER_TOKEN`），不接受命令行参数。
- **O13**：`dryRunTool` 优先于 `dryRunArgs`。预览结果同样经过出口脱敏后才写入计划。`statusTool` 返回的结构化字段 `state`/`status` 映射为 `succeeded`、`failed` 或 `running`。
- **O14**：单实例清单在 `deploy/kubernetes-mcp/`。Token 由 `token-helper.sh` 调用 `kubectl create token` 签发（`exec:k8s-ro`/`exec:k8s-rw`），网关自己的 ServiceAccount 只能为这两个 SA 申请 Token。镜像 `quay.io/containers/kubernetes_mcp_server:v0.1.3` 已在 Quay 核对；示例锁文件由该版本实际生成。端到端演示需要真实集群，仓库内只验证了清单格式与 `capability sync`。
- **O15**：收到 `list_changed` 后立即复核指纹，漂移时暂停整个后端，并写一条 `descriptor_drift` / `schema_paused` 审计事件（供告警规则使用）。
- **O16**：传输失败、超时和 HTTP 5xx 计入熔断；go-sdk 把 5xx 报告为 JSON-RPC 错误码 `-32005`，这类错误计入熔断但不废弃会话。下游正常返回的工具错误不计入。熔断只作用于 `tools/call`；`resources/read` 和 `prompts/get` 不受熔断约束。`failureThreshold: -1` 关闭熔断。
- **O17**：结构化拒因放在工具结果的 `structuredContent`，字段为 `error`、`message`、`hint`、`retryable`（见 `api/openapi.yaml` 的 `ToolError`）。日志摘要保留头部、尾部和中间的错误关键行；`maxTokens` 按每 Token 4 字节估算。
- **O18**：内联与外链按字段组分别互斥：`servers` 与 `serversFile`，`tools`/`rules`/`resources`/`prompts` 与 `toolsFile`。纯内联配置的锁文件默认是同目录的 `gateway.lock.yaml`。
- **O19**：`airlock doctor` 不会在第一个失败处停止，一次列出全部问题。状态有 `ok`、`warn`、`skip`、`fail`，只有 `fail` 使退出码非零。凭据检查会真实签发并立即释放一次；非 MCP 后端只做 TCP 连通检查；远程策略 Bundle 不在体检时拉取（启动时会拉取并验签）。
- **O20**：`metrics.listen` 启用独立的 `/metrics` 监听，可用 `metrics.tokenEnv` 加 Bearer 保护；指标注册在私有 Registry，不暴露 Go 运行时默认指标。告警规则在 `deploy/alerts.prometheus.yaml`，未用 `promtool` 校验（环境中没有该工具）。`runtime/secret.Do` 只在 `GOEXPERIMENT=runtimesecret` 构建且 linux/amd64、linux/arm64 上擦除内存；默认构建只清零网关自己持有的字节缓冲（Helper 输出、Vault 响应、SSH 私钥）。Go 的 `string` 不可变，已经转成字符串的凭据值无法原地清零。
- **命名调整**：按 MCP 生态习惯（`mcpServers` / `servers`），配置中的下游统一称为 server：`backends` → `servers`，`backendsFile` → `serversFile`（示例文件为 `servers*.example.yaml`），工具、规则、资源和提示词中的 `backend` → `server`，锁文件顶层 `backends` → `servers`，插件 `kind: Backend` / `spec.backend` / 能力 `backend` → `kind: Server` / `spec.server` / `server`，熔断指标为 `airlock_server_circuit_state{server=...}`。旧键作为未知字段直接报错。`scope: backend` 是 OPA `input.scope` 的取值，属于策略契约，保持不变。

## 6. 统一验收门禁

```sh
PATH="/usr/local/go/bin:$PATH" go version  # 必须 >= go1.27.0
PATH="/usr/local/go/bin:$PATH" make fix    # 含 CI: go fix -diff ./...
PATH="/usr/local/go/bin:$PATH" make build  # CGO_ENABLED=0 全量静态编译
PATH="/usr/local/go/bin:$PATH" make vet    # Go 静态检查
PATH="/usr/local/go/bin:$PATH" make test   # go test -race ./... 全包通过
```

专项回归验证：
1. **Gin + `ShouldBind` 边界回归**：非法 UUID、未知 JSON 字段、空/超长字段、非法状态枚举、CSRF 跨站拦截、无内部错误栈泄漏。
2. **并发确定性与防泄漏**：时间相关并发状态机通过 `testing/synctest`；网关停机/连接断开/超时强杀路径通过 `goroutineleak` 零泄漏断言。
3. **Viper 全量配置（`TagName="json"` + 小驼峰 Key）回归**：验证全仓 YAML 小驼峰配置经 Viper（`TagName="json"`）加载与双参 `BindEnv` 环境变量覆写正常；`tools.yaml` / `tools.lock.yaml` / `plugin.yaml` 中 `additionalProperties`、驼峰参数名与全量 SHA-256 指纹无小写破坏；旧 `snake_case` 未知字段与多文档 YAML 均被拒绝。
4. **运维闭环与韧性回归**：验证 `GET /approvals` `ShouldBindQuery` 分页/筛选、MCP 声明式 `DryRun` 预览、`list_changed` 秒级漂移熔断、三态熔断器（`testing/synctest`）、`airlock doctor` 体检退出码及 `GOEXPERIMENT=runtimesecret` 构建兼容。
