# airlock V3 增强与体验优化计划

> **前置基线**：[architecture-plan.md](./architecture-plan.md)（`P1`–`P5`）、[optimization-plan.md](./optimization-plan.md)（`O1`–`O20`）与 [v2-plan.md](./v2-plan.md)（`V2-1`–`V2-26`）已全量落地，模块名已统一为 `module airlock`。
>
> **V3 约定**：
> - **工具链与框架基线**：**Go 1.27.3+**（`CGO_ENABLED=0`、`GOWORK=off`、`encoding/json/v2`、`uuid.NewV7()`、`os.OpenRoot`、`testing/synctest`、`goroutineleak`）、**Gin + `ShouldBind*`**、**Viper（`dc.TagName = "json"` + 全量小驼峰 Key + JSON Schema 大小写保真）**。
> - **架构边界**：坚持 **Headless + GitOps 声明式配置 + 纯 MCP-First**（默认 Headless，支持通过 `airlock serve --ui` 显式开启单二进制 `go:embed` 内嵌管理 Web，挂载 `/ui`，仅包含审批/观测/审计检索/只读配置与导出 YAML，不直接在线改盘，保持 GitOps 与 `exports.lock.yaml` 防投毒闭环；不强制绑定任何 IM 厂商，默认以独立 `adminListen` 端口的 `/ui` Web 页、Headless API 与 CLI 作为通用审批面，IM Webhook 通知与可选的飞书/Lark 卡片 2.0 长连接审批均可按需自由开关）；Streamable HTTP 保持现有 `Stateless: true` 无状态模式（多副本零 Sticky Session，限流/漂移/会话预算/TOTP 防重放已共享 Redis），不引入冗余 `sessionStore`；保持单入口 `/mcp` + `routeByArg` 多集群参数路由 + 按角色裁剪工具面，不引入多路径 `routes[]`；**明确不做**简易 Web 在线安装 MCP 或在线勾选工具白名单/修改配置，避免绕过变更审计与 `exports.lock.yaml` 防投毒闭环。

---

## 1. V3 增强目标

1. **网关命名最终定型（`servers` → `upstreams`、`url` → `endpoint`、`gateway.yaml` → `airlock.yaml`、`capabilities` → `exports`、`scope: backend` → `scope: upstream`）**：消除“网关自身 MCP Server 与被代理上游 MCP”的语义歧义，保留 `map` 结构、全小驼峰风格与 `prefix` 留在 `exports.yaml` 的职责边界，让主配置文件与二进制同名，并形成 `upstreams`（上游接入）↔ `exports`（对外导出）的对偶结构。
2. **`stdio` 运行排障可观测**：接管本地 `stdio` 子进程 `stderr`，通过回调注入 `egress` 默认 DLP 脱敏，实现有界日志采集与脱敏环形缓冲透出，快速定位 `npx`/`uvx`/脚本启动异常。
3. **声明式参数锁（`paramLocks`）**：在 `exports.yaml` 层面支持 1 行声明静态参数锁，自动写入 `inputSchema` 的 `const` 约束并在进入 `canonicalizer`/OPA 前拒绝或覆写越权入参。
4. **可选内嵌 Web 控制台（`--ui`）**：默认关闭零暴露，开启后提供单二进制零依赖的审批中心（含 TOTP）、运行观测台、审计检索与 YAML 配置生成器。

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

## 3. 可执行任务清单（`V3-0` → `V3-9`）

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

- [x] **V3-3：可选内嵌管理 Web 界面（`airlock serve --ui`）**
  - 涉及路径：`cmd/root.go`、`internal/ingress/http.go`、`internal/ingress/ui.go`（新增）、`internal/ingress/ui/`（新增 `go:embed` 静态资源）、`internal/app/`、`docs/`
  - 交付物：
    - **显式开关与单二进制交付**：在 `airlock serve` 新增 `--ui` 布尔标志（默认 `false`）；未开启时不注册 `/ui` 路由，零额外攻击面；开启后通过 `go:embed` 内嵌极简原生 HTML/CSS/JS（零 Node.js 构建或外部运行时依赖，保持 `CGO_ENABLED=0` 单文件二进制）挂载 `/ui`；
    - **4 大核心模块（直调现有 Gin API）**：
      1. **审批中心**：查看待审批队列与计划详情、输入 6 位 TOTP 点击【同意】/【拒绝】、管理 JIT 临时提权窗口（申请/批准/吊销）；
      2. **运行观测台**：展示各 `upstream` 健康状态、熔断器、指纹漂移暂停状态（支持一键调用 Resume 解除）及 `stdio` 最近脱敏 `stderr` 日志；
      3. **审计检索台**：新增只读 Admin 审计查询接口（复用 `internal/audit` 查询逻辑），支持在界面按 `traceId` / `tool` / `subject` / `outcome` 快速检索；
      4. **配置与插件只读视图 + YAML 导出**：只读查看当前配置快照与已安装/启用插件状态，提供表单辅助生成并导出 `upstreams.yaml` / `exports.yaml` 片段（**绝不直接在线改写本地配置文件**，保持 GitOps 审核闭环）；
    - **前端安全基线**：复用现有 Reviewer/Admin Token（`sessionStorage` 内存态，不写 Cookie 避免 CSRF 持久化）、强制 `http.CrossOriginProtection` 与严格 `Content-Security-Policy`（禁止 inline script / 外部 CDN 加载）、TOTP 仅通过审批表单直调审批 API。
  - 验收标准：未传 `--ui` 时访问 `/ui` 返回 404；开启 `--ui` 后 `/ui` 正常渲染且携带严格 CSP 头，审批/TOTP/状态观测/审计查询均走鉴权 API 并有完整单测，`make fix && make build && make vet && make test` 全绿。

- [x] **V3-4：插件生命周期完善（`uninstall`、原子 `upgrade` 与受控远程安装）**
  - 涉及路径：`cmd/plugin.go`、`internal/plugin/install.go`、`internal/plugin/install_test.go`、`internal/plugin/remote.go`（新增）、`docs/plugins.md`
  - 交付物：
    - **安全卸载（`airlock plugin uninstall <name>`）**：移除已安装插件目录；默认拦截卸载仍在 `plugins.enabled` 中的活跃插件（需先从配置移除或显式传 `--force`），操作受目录文件锁保护；
    - **原子升级（`airlock plugin upgrade <directory|archive.tar.gz|https://...|github:org/repo@tag>`）**：先解压至 staging 目录完成全目录验签（Ed25519 / ML-DSA-65）与 Rego 预编译，再以备份 + 原子替换完成升级，任意阶段失败自动回滚保留旧版本；
    - **受控远程安装（HTTPS / GitHub Release）**：支持 `https://.../*.tar.gz` 及语法糖 `github:<owner>/<repo>@<tag>`（强制固定版本 tag，拒绝浮动 `latest`/`main`）；强制 TLS 1.2+、512MB 流式体积上限、下载后复用 `os.OpenRoot` 安全解压 + 强制验签或 `--sha256` 校验（不执行 `git clone` 或任意构建脚本），未通过校验 Fail-Closed 拒绝。
  - 验收标准：单测覆盖活跃插件防误删卸载、升级成功与验签失败自动回滚、HTTPS/GitHub Release 固定版本拉取、非法浮动版本/篡改归档拒绝及离线本地安装回归，`make fix && make build && make vet && make test` 全绿。

- [x] **V3-5：Web UI OIDC BFF 一键登录（Authorization Code + PKCE + `HttpOnly` 加密 Cookie）**
  - 涉及路径：`internal/controlplane/config.go`、`internal/ingress/ui_auth.go`（新增）、`internal/ingress/ui_auth_test.go`（新增）、`internal/ingress/ui.go`、`internal/ingress/http.go`、`internal/ingress/ui/`、`internal/app/`、`docs/`
  - 交付物：
    - **配置扩展**：在 `oidc` 下新增可选小驼峰字段 `uiClientId`、`uiClientSecretEnv`（可选）、`uiRedirectUrl`、`uiScopes` 与 `uiSessionKeyEnv`（AES-256-GCM 加密会话 Cookie 密钥；多副本显式配置，单机未配时自动生成启动随机密钥）；
    - **BFF 后端登录流（仅 `--ui` 且配了 `uiClientId` 时启用）**：
      - `GET /ui/auth/login`：生成 PKCE（S256）+ `state` + `nonce`，写入短期加密事务 Cookie 后 302 跳转至 OIDC `authorization_endpoint`；
      - `GET /ui/auth/callback`：校验 `state`/`nonce`，由 `airlock` 后端向 IdP `token_endpoint` 换取 Token 并经现有 `ingress.OIDC` 验签，签发 `HttpOnly; Secure(HTTPS 时); SameSite=Strict` 加密会话 Cookie（TTL 不超过 JWT `exp`）并跳转回 `/ui/`；
      - `POST /ui/auth/logout`（受 `http.CrossOriginProtection` 保护）清会话，`GET /ui/auth/me` 仅返回当前 `subject` / `roles` 摘要（绝不回传原始 JWT）；
    - **零前端 Token 暴露与安全不降级**：`/approvals/*`、`/grants/*`、`/admin/*` 在 `--ui` 下兼容加密 `HttpOnly` Cookie 鉴权（强制叠加 `http.CrossOriginProtection` 防 CSRF，保留 `Authorization: Bearer` 并存、TOTP 校验与角色隔离完全不变）；`uiCSP` 保持 `connect-src 'self'` 不放宽、无需给 IdP 配 CORS；UI 界面自动展示【SSO 登录】/【退出】按钮。
  - 验收标准：单测覆盖模拟 OIDC IdP 的完整 PKCE 登录/回调、`state`/`nonce`/篡改 Cookie 拒绝、跨站 CSRF 拦截、过期失效、未开 `--ui` 时 `/ui/auth/*` 返回 404 及 CSP 头未放松，`make fix && make build && make vet && make test` 全绿。

- [x] **V3-6：凭据配置语法升级为 `${VAR}` + `SecretString` 安全类型（去 `*Env` 后缀，不做旧键兼容）**
  - 涉及路径：`internal/controlplane/secret.go`、`internal/controlplane/config.go`、`internal/controlplane/loader.go`、`internal/app/`、`config/`、`deploy/`、`docs/`
  - 交付物：
    - **专用安全类型 `SecretString`**：封装环境变量引用与受控读取能力；实现 `String()`、`GoString()`、`MarshalJSON()`、`MarshalText()` 始终输出 `[REDACTED]`，从类型系统杜绝日志、`%+v` 与 `/admin` 配置快照泄露明文密钥；
    - **定向 `mapstructure` DecodeHook**：仅针对 `SecretString` 字段解析 `${ENV_NAME}`（正则 `^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`），绝不对整份 YAML 做全局 `os.ExpandEnv` 以免误伤正则/描述/模板；**默认拒绝不带 `${...}` 的明文值**，从加载阶段阻断明文密钥提交进 Git；
    - **全量去除凭据字段 `*Env` 后缀（不做旧键兼容）**：将全仓 18 处凭据配置键统一收口为自然字段名（`authToken`、`approverToken`、`adminToken`、`token`、`totpSecret`、`uiClientSecret`、`uiSessionKey`、`dsn`、`encryptionKey`、`appId`、`appSecret`、`url`、`secret`、`password`，旧 `*Env` 键由 `UnmarshalExact` 拒绝）；注意 `upstreams[].passEnv` 为 `stdio` 子进程透传白名单，**保持 `passEnv` 不变**；
    - 同步更新 `config/`、`deploy/`、`internal/app/check.go` 错误提示、文档与全部单测。
  - 验收标准：单测验证合法 `${VAR}` 正常解析、明文字符串直接被加载器拒绝、旧 `*Env` 键被 `UnmarshalExact` 拒绝、`SecretString` 序列化/格式化输出均为 `[REDACTED]`、YAML 中其他字段的 `$1`/`${foo}` 不被误展开，`make fix && make build && make vet && make test` 全绿。

- [x] **V3-7：TTY 感知彩色终端日志（`tint` 风格零依赖 `slog.Handler`）**
  - 涉及路径：`main.go`、`cmd/log.go`（新增）、`cmd/log_test.go`（新增）、`cmd/root.go`
  - 交付物：
    - 实现零外部依赖的 `tint` 风格彩色 `slog.Handler`（支持 `WithAttrs`、`WithGroup`、`slog.LogValuer`、并发写互斥锁、暗灰时间戳、`DBG`/`INF`/`WRN`/`ERR` 级别配色、暗灰 `key=` 与红色 `error`/`err` 高亮）；
    - 默认按 `os.Stderr` 是否为交互式终端（`os.ModeCharDevice`）及 `NO_COLOR` 环境变量自动切换：TTY 且未设 `NO_COLOR` 时输出彩色文本，非 TTY（容器/K8s/管道）自动切回 `slog.NewJSONHandler`；
    - 支持全局标志 `--log-format=auto|text|json`（及环境变量 `AIRLOCK_LOG_FORMAT`）显式覆盖，且始终仅输出至 `os.Stderr`（严禁写 `os.Stdout`，保护 `stdio` MCP 管道）。
  - 验收标准：单测覆盖 TTY 彩色输出、`NO_COLOR` 禁用 ANSI、非 TTY 自动切 JSON、`--log-format` 强制覆盖、`WithGroup`/`WithAttrs`/`error` 标红与并发写竞态（`-race`），`make fix && make build && make vet && make test` 全绿。

- [x] **V3-8：数据面与管理/审批/UI 面端口物理隔离（`adminListen`）**
  - 涉及路径：`internal/controlplane/config.go`、`internal/ingress/http.go`、`internal/app/serve.go`、`internal/app/check.go`、`config/`、`deploy/`、`docs/`
  - 交付物：
    - **新增独立管理监听配置**：在 `airlock.yaml` 新增小驼峰字段 `adminListen`（`validate:"omitempty,hostname_port"`），推荐端口约定为开发 `127.0.0.1:8081`、生产 TLS `0.0.0.0:9443`（与数据面 `8080`/`8443`、指标面 `9464` 零冲突），配置校验确保 `adminListen` 与 `listen`、`metrics.listen` 互不重复；
    - **Gin 引擎物理拆分**：将 `internal/ingress/http.go` 拆分为数据面路由（`/mcp`、`/healthz`、`/readyz`）与管理/审批/UI 面路由（`/approvals`、`/grants`、`/admin`、`/ui`）；配置了 `adminListen` 时分别在两个独立 HTTP/TLS Server 上监听并同步优雅退出（数据面端口彻底不暴露 `/admin`、`/approvals`、`/grants`、`/ui`）；未配置 `adminListen` 时保留单端口共用以便单机快速开发；
    - **体检告警与部署更新**：`airlock check` 在生产环境未配置 `adminListen`（尤其配了 `adminToken`、`reviewers` 或开启 `--ui`）时输出安全告警；同步更新 `config/airlock.production.example.yaml` 与 `deploy/`（Helm Service / NetworkPolicy 分端口隔离）。
  - 验收标准：单测验证配置 `adminListen` 后，数据面端口访问 `/admin`/`/approvals`/`/ui` 一律返回 404，管理面端口访问 `/mcp` 返回 404，双监听优雅关闭无协程泄漏（`goroutineleak` 为零），`make fix && make build && make vet && make test` 全绿。

- [ ] **V3-9：通用独立 Web 审批直达（`/ui/?plan=<id>`）与可选 IM 通知解耦**
  - 涉及路径：`internal/approval/notify.go`、`internal/ingress/ui/`、`config/`、`docs/`
  - 交付物：
    - **不强制绑定 IM 厂商，自由开关**：保留已实现的通用单向通知 `approval.notify[]`（`webhook` / `feishu` / `dingtalk` / `wecom` / `slack` + HMAC-SHA256 加签，可用于审批提醒与告警通知）与可选的 `approval.lark` 卡片 2.0 长连接（不配置即不启用，零运行时开销）；
    - **`reviewUrl` 直达链接规范化**：将 `Notice.ReviewURL` 拼装为 `<reviewUrl>?plan=<planId>`（兼容已有 query），方便所有 IM 通知渠道一键跳转到独立管理端口的审批页；
    - **`/ui/` 审批直达定位**：前端 `/ui/` 解析 `?plan=<planId>` 参数，鉴权后自动切换至审批中心并高亮展开对应待审批计划（展示 DryRun、影响范围与 6 位 TOTP 表单），实现不依赖任何特定 IM 厂商的通用 Web 审批闭环。
  - 验收标准：单测验证 `reviewUrl` 拼装（含无 query / 已有 query 场景）、`/ui/?plan=<id>` 定位逻辑，以及不配置 `approval.lark` 时纯 Webhook + Web 审批闭环正常，`make fix && make build && make vet && make test` 全绿。

---

## 4. 统一验收门禁

```sh
PATH="/usr/local/go/bin:$PATH" go version  # 必须 >= go1.27.3
PATH="/usr/local/go/bin:$PATH" make fix    # 含 CI: go fix -diff ./...
PATH="/usr/local/go/bin:$PATH" make build  # CGO_ENABLED=0 全量静态编译
PATH="/usr/local/go/bin:$PATH" make vet    # Go 静态检查
PATH="/usr/local/go/bin:$PATH" make test   # go test -race ./... 全包通过
```
