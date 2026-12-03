# airlock V3 增强与体验优化计划

> **前置基线**：[architecture-plan.md](./architecture-plan.md)（`P1`–`P5`）、[optimization-plan.md](./optimization-plan.md)（`O1`–`O20`）与 [v2-plan.md](./v2-plan.md)（`V2-1`–`V2-26`）已全量落地，模块名已统一为 `module airlock`。
>
> **V3 约定**：
> - **工具链与框架基线**：**Go 1.27.3+**（`CGO_ENABLED=0`、`GOWORK=off`、`encoding/json/v2`、`uuid.NewV7()`、`os.OpenRoot`、`testing/synctest`、`goroutineleak`）、**Gin + `ShouldBind*`**、**Viper（`dc.TagName = "json"` + 全量小驼峰 Key + JSON Schema 大小写保真）**。
> - **架构边界**：坚持 **Headless + GitOps 声明式配置 + 纯 MCP-First**（无 Web UI、支持审批人 TOTP 二次核验与飞书/Lark 卡片 2.0 长连接审批）；Streamable HTTP 保持现有 `Stateless: true` 无状态模式（多副本零 Sticky Session，限流/漂移/会话预算/TOTP 防重放已共享 Redis），不引入冗余 `sessionStore`；保持单入口 `/mcp` + `routeByArg` 多集群参数路由 + 按角色裁剪工具面，不引入多路径 `routes[]`；**明确不做**简易 Web 在线安装 MCP 或在线勾选工具白名单/修改配置，避免绕过变更审计与 `exports.lock.yaml` 防投毒闭环。

---

## 1. V3 增强目标

1. **网关命名最终定型（`servers` → `upstreams`、`url` → `endpoint`、`gateway.yaml` → `airlock.yaml`、`capabilities` → `exports`、`scope: backend` → `scope: upstream`）**：消除“网关自身 MCP Server 与被代理上游 MCP”的语义歧义，保留 `map` 结构、全小驼峰风格与 `prefix` 留在 `exports.yaml` 的职责边界，让主配置文件与二进制同名，并形成 `upstreams`（上游接入）↔ `exports`（对外导出）的对偶结构。
2. **`stdio` 运行排障可观测**：接管本地 `stdio` 子进程 `stderr`，通过回调注入 `egress` 默认 DLP 脱敏，实现有界日志采集与脱敏环形缓冲透出，快速定位 `npx`/`uvx`/脚本启动异常。
3. **声明式参数锁（`paramLocks`）**：在 `exports.yaml` 层面支持 1 行声明静态参数锁，自动写入 `inputSchema` 的 `const` 约束并在进入 `canonicalizer`/OPA 前拒绝或覆写越权入参。

---

## 2. 关键配置与契约示意

```yaml
# upstreams.yaml
upstreams:
  k8s-prod:
    transport: http
    endpoint: https://k8s-mcp.prod.svc:8443/mcp
    timeoutSeconds: 30
    caFile: /etc/airlock/certs/ca.crt

# exports.yaml
rules:
  - name: k8s-prod-read
    prefix: "k8s."
    upstream: k8s-prod
    match: ["pods_get", "pods_list"]
    risk: read
    scope: namespace
    paramLockMode: reject     # reject（默认，传非锁定值直接拒绝）| override（强制覆写）
    paramLocks:
      namespace: production
    roles: [sre, dev]
```

必须满足的 2 条硬规则：
1. **参数锁只收紧不放宽**：静态 `paramLocks` 与 OPA 义务 `forcedArgs` 同时存在时，若同一字段锁定值冲突，网关直接 Fail-Closed 拒绝；锁定字段在暴露给 Agent 的 `inputSchema` 中保留并自动标注 `const`，且在进入 `canonicalizer` 与 OPA 之前完成 `reject` 校验或 `override` 覆写。
2. **`stderr` 有界脱敏与零耦合**：本地 `stdio` 子进程 `stderr` 输出必须经过单行长度截断、速率限制与 `Scrub` 回调（由 `internal/app` 注入 `egress` 默认标准 DLP 脱敏，保持 `connector` 与 `egress` 零直接依赖）后才进入 `slog.Warn`、环形缓冲与 `airlock status`。

---

## 3. 可执行任务清单（`V3-0` → `V3-2`）

- [x] **V3-0：网关命名定型：`servers` → `upstreams`、`url` → `endpoint`、`gateway.yaml` → `airlock.yaml`、`capabilities` → `exports`、`scope: backend` → `scope: upstream`（不做旧键兼容）**
  - 涉及路径：`internal/controlplane/`、`internal/capability/` → `internal/exports/`、`internal/connector/`、`internal/broker/`、`internal/policy/`、`internal/app/`、`internal/plugin/`、`cmd/capability.go` → `cmd/exports.go`、`cmd/`、`config/`、`deploy/`、`docs/`、`README.md`
  - 交付物：
    - 配置层统一迁移为 `upstreamsFile` / `upstreams`（保持 `map[string]Upstream` 结构）/ `upstream`、`upstreams.yaml` 与 `endpoint`（替代上游的 `url`），旧 `serversFile`/`servers`/`server`/`url` 键按 `UnmarshalExact` 拒绝，不做兼容；
    - 同步将示例与文档主配置文件名从 `gateway*.yaml` 统一改为 `airlock*.yaml`（纯内联配置默认锁文件随之改为 `airlock.lock.yaml`，`-c` / `AIRLOCK_CONFIG` 仍支持指定任意路径）；
    - 将能力暴露层统一迁移为 `exportsFile` / `exportsLockFile` / `exports.yaml` / `exports.lock.yaml`、内部包 `internal/capability` → `internal/exports`、CLI 子命令 `cmd/capability.go` → `cmd/exports.go`（`airlock exports sync` / `pin`，去掉旧 `cap` 别名），旧 `capabilitiesFile`/`capabilitiesLockFile` 键按 `UnmarshalExact` 拒绝；`prefix` 与 `paramLocks` 留在 `exports.yaml`；
    - 同步将规则与 OPA 策略契约中的 `scope: backend` 统一改为 `scope: upstream`（含 `internal/policy/*.rego` 与测试）；
    - 同步更新 `exports.yaml`（`tools[].upstream`、`rules[].upstream`、`routeByArg.targets[].upstream`）、`exports.lock.yaml`（`upstreams:`）、插件清单（`kind: Upstream` / `spec.upstream`）、Admin API（`/admin/upstreams/{name}/resume`）、Prometheus 指标（`airlock_upstream_circuit_state`）、Redis 漂移 Key 前缀及内部结构体命名（`Upstream`）；
    - 同步更新全仓 `config/`、`deploy/`、`README.md` 与单测。
  - 验收标准：`make fix && make build && make vet && make test` 与 `airlock check` 全绿，全仓示例配置与锁文件切换完毕。

- [x] **V3-1：`stdio` 子进程 `stderr` 有界采集与运行排障增强**
  - 涉及路径：`internal/connector/stderr.go`（新增）、`internal/connector/mcp_transport.go`、`internal/connector/mcp_session.go`、`internal/app/`、`cmd/status.go`
  - 交付物：
    - 接管本地 `stdio` MCP 子进程的 `cmd.Stderr`，通过 `connector` 暴露的 `Scrub func(string) string` 回调（由 `internal/app` 注入 `egress` 默认标准 DLP 脱敏，保持 `connector` 与 `egress` 零直接依赖）进行凭据脱敏，按行转发至 `slog.Warn`（带 `upstream` 标签、单行 4KB 截断 + 速率限制，防止异常刷屏）；
    - 为每个 `stdio` upstream 维护最近 100 行脱敏后的 `stderr` 内存环形缓冲，并透出到只读 Admin 状态接口与 `airlock status`，方便排查 `npx`/`uvx`/脚本启动崩溃；
    - 保留并回归验证现有 `Setpgid: true` + `Pdeathsig: SIGKILL`、清空 `cmd.Env` 隔离与指数退避重启机制。
  - 验收标准：模拟 `stdio` 子进程异常输出（含凭据/Token）与高频刷屏压测，日志与 `airlock status` 均可准确观测脱敏结果，架构依赖测试通过且无内存或协程泄漏（`goroutineleak` 断言为零）。

- [x] **V3-2：声明式参数锁（`paramLocks`）与 Schema 自动约束**
  - 涉及路径：`internal/controlplane/config.go`、`internal/controlplane/rules.go`、`internal/exports/`、`internal/broker/`
  - 交付物：
    - 在 `exports.yaml` 的 `tools[]` 与 `rules[]` 新增小驼峰字段 `paramLocks: map[string]any` 与 `paramLockMode: "reject" | "override"`（默认 `reject`）；
    - 自动在暴露给 Agent 的 `inputSchema` 中保留锁定字段并标为 `const`，减少模型无效试错；
    - 运行时在进入 `canonicalizer` 与 OPA 之前按 `paramLockMode` 完成 `reject` 校验或 `override` 覆写，使 OPA 策略与审计日志看到的均是真实生效参数；与 OPA `forcedArgs` 遵循只收紧不放宽原则（冲突时 Fail-Closed 拒绝）。
  - 验收标准：单测覆盖 `reject` 拒绝、`override` 强制覆写、Schema `const` 注入、OPA/审计入参一致性及与 OPA `forcedArgs` 冲突 Fail-Closed。

---

## 4. 统一验收门禁

```sh
PATH="/usr/local/go/bin:$PATH" go version  # 必须 >= go1.27.3
PATH="/usr/local/go/bin:$PATH" make fix    # 含 CI: go fix -diff ./...
PATH="/usr/local/go/bin:$PATH" make build  # CGO_ENABLED=0 全量静态编译
PATH="/usr/local/go/bin:$PATH" make vet    # Go 静态检查
PATH="/usr/local/go/bin:$PATH" make test   # go test -race ./... 全包通过
```
