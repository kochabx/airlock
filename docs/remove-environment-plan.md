# Airlock 移除一等 Environment 概念设计与任务清单

> 本文档为**不考虑向后兼容**的零包袱清理与重构方案：基于当前工作区已进行的改动（已移除 `internal/policy/environment.rego` 与 `environment_test.rego`、迁入 `internal/policy/assets.rego`，并在 `internal/policy/compile.go` 拒绝 `settings.environment`、在管理面移除 `/governance/environment` 接口），彻底清理剩余的一等 `environment` 概念。
>
> **文档范围**：仅包含架构设计与分阶段任务清单，具体代码修改将在后续阶段按清单逐项实施。

---

## 一、背景与目标

### 1.1 为什么要彻底移除一等 `environment`？

当前代码库中，`environment` / `environments` 承担了过重且互相耦合的职责：
1. **一词四用、职责耦合**：同时充当实例启动身份（`Config.Environment` 必填）、安全护栏开关（匹配 `"prod"` / `"production"` 魔法字符串）、授权与 JIT 审批边界（`AllowedEnvs` / `Environments`）以及资产库必填字段（`airlock_assets.environment TEXT NOT NULL`）。
2. **魔法字符串存在 Fail-Open 风险**：依赖 `lower(input.env) in {"prod", "production"}` 决定是否启用 7 条高危护栏与默认写审批；一旦部署配置误填 `prd`、`online`、`prod-us-east`，或在非生产实例托管敏感资源，安全护栏与审批会**静默失效**。
3. **与现有控制维度重叠**：权限隔离已由 `upstream` + `scopes`（如 `namespace`、`database`）更精确地表达；风险分级已由资产 `criticality`（P0/P1/P2）+ 工具 `approval` / `impact` 直接刻画。
4. **与单实例单信任域部署冲突**：持有上游高危凭据的网关通常按信任域独立部署，强制处处填写 `environment` 会给配置、CLI、MCP 工具与管理台带来大量冗余样板与必填校验。

### 1.2 已完成的前置清理（当前工作区状态）

- 已删除 `internal/policy/environment.rego` 与 `internal/policy/environment_test.rego`。
- 已新增 `internal/policy/assets.rego` 与 `internal/policy/assets_test.rego`，承接 P0 资产会签、变更冻结、夜间写窗口与监控查询预算。
- 已在 `internal/policy/compile.go` 拒绝 `data.settings.environment`，避免旧限制被静默丢弃。
- 已从 `internal/controlplane/manage/governance_settings.go` 与 `internal/ingress/admin/governance.go` 移除 `/governance/environment` 读写接口。

### 1.3 本次重构目标

1. **全量移除一等环境字段与逻辑**：清理 `environment`、`environments`、`allowedEnvs`、`IsProduction`、`EnvProduction`、`SettingEnvironment` 等全部残留。
2. **护栏与默认审批显式化、默认严格（Fail-Closed）**：将 `internal/policy/guardrails.rego` 中原仅对 `prod` 生效的 7 条高危规则，以及 `internal/policy/tenant.rego` 中写操作默认审批规则，改为**全部默认开启，并提供显式配置开关**。
3. **网关宿主侧安全注入 OPA**：通过网关保留文档 `data.airlock` 注入开关值，使外部 Policy Bundle 或自定义 `data.json` 无法覆盖运维配置，且开关变更自动触发 `Compiled.Version()` 指纹轮换。
4. **授权与 JIT 收敛至 `upstream` + `scopes`**：账号、OIDC 群组、审批人范围与 JIT 写窗口统一按 `upstream` 和资源 `scopes` 管控。
5. **保留可选 `labels` 元数据**：资产库的 `labels`（`labels_json`，如 `labels.env: prod`）继续保留，供展示、过滤与自定义 Rego 策略读取。

---

## 二、目标配置与策略设计

### 2.1 `airlock.yaml` 配置变更

- **移除**：顶层必填项 `environment`，以及 `oidc.groups.*.environments`。
- **新增**：
  - `policy.guardrails`：7 个显式开关字段（`*bool`，省略或为 `nil` 时默认 `true`）。
  - `approval.defaultRequireApproval`：写操作默认需要审批开关（`*bool`，省略或为 `nil` 时默认 `true`）。

#### YAML 配置示例

```yaml
policy:
  directory: ./policy
  guardrails:
    destructiveCommand: true   # 默认 true：拦截破坏性 Shell 命令 (rm/dd/mkfs 等)
    interpreter: true          # 默认 true：拦截 Shell 解释器调用
    envOverride: true          # 默认 true：拦截 Shell 环境变量覆写
    sqlDDL: true               # 默认 true：拦截 SQL DDL 语句
    sqlPrivilegeChange: true   # 默认 true：拦截 SQL 权限/管理变更
    clusterRBACChange: true    # 默认 true：拦截 K8s ClusterRole/Binding 等集群 RBAC 变更
    redisWildcardWrite: true   # 默认 true：拦截 Redis 通配符写操作

approval:
  defaultRequireApproval: true # 默认 true：所有 write 工具默认需审批（设为 false 时仅 approval: true 工具或 P0 资产需审批）
```

#### Go 结构体与默认值约定

沿用仓库现有 `*bool` 默认开启约定（参考 `internal/controlplane/manage/exports_config.go` 的 `Enabled *bool`），在 `internal/controlplane/config.go` 中定义：

```go
type Guardrails struct {
	DestructiveCommand *bool `json:"destructiveCommand,omitempty"`
	Interpreter        *bool `json:"interpreter,omitempty"`
	EnvOverride        *bool `json:"envOverride,omitempty"`
	SQLDDL             *bool `json:"sqlDDL,omitempty"`
	SQLPrivilegeChange *bool `json:"sqlPrivilegeChange,omitempty"`
	ClusterRBACChange  *bool `json:"clusterRBACChange,omitempty"`
	RedisWildcardWrite *bool `json:"redisWildcardWrite,omitempty"`
}

func boolDefault(v *bool, fallback bool) bool {
	if v == nil {
		return fallback
	}
	return *v
}
```

在 `Policy` 结构体中新增 `Guardrails Guardrails`，在 `Approval` 结构体中新增 `DefaultRequireApproval *bool`。

> **重载语义**：`policy` 与 `approval` 在当前架构中均属于需要重启生效的配置块（见 `docs/configuration.md`），修改 `policy.guardrails` 或 `approval.defaultRequireApproval` 后重启网关即可生效；若未来需要热重载支持，可为其补充 `sync:"hot"` 并在热重载路径重新触发 `policy.Compile`。

---

### 2.2 OPA 注入与 Fail-Closed 契约

```mermaid
flowchart LR
    CFG["airlock.yaml<br/>policy.guardrails.*<br/>approval.defaultRequireApproval"] -->|"Resolve (*bool -> bool, nil => true)"| COMP["policy.Compile(..., opts...)"]
    BUNDLE["Custom Bundle / data.json<br/>(禁止定义 data.airlock / settings.environment)"] --> COMP
    COMP -->|"写入保留文档 store['airlock']<br/>并计入 Compiled.Version() SHA-256"| OPA["OPA PreparedEvalQuery"]
    OPA -->|"object.get(..., true) Fail-Closed"| L1["Layer 1: guardrails.rego"]
    OPA -->|"object.get(..., true) Fail-Closed"| L3["Layer 3: tenant.rego"]
```

1. **扩展 `policy.Compile`（`internal/policy/compile.go`）**：
   - 将签名扩展为 `Compile(ctx context.Context, tools []string, src Source, opts ...CompileOption) (*Compiled, error)`，提供：
     - `WithGuardrails(GuardrailOptions)`
     - `WithDefaultRequireApproval(bool)`
   - 未传入选项时，7 项护栏与 `defaultRequireApproval` 全部默认为 `true`。
   - 将解析后的布尔值写入网关保留的 `store["airlock"]`（与 `allowedTools` 同级）：
     ```json
     {
       "airlock": {
         "allowedTools": ["..."],
         "defaultRequireApproval": true,
         "guardrails": {
           "destructiveCommand": true,
           "interpreter": true,
           "envOverride": true,
           "sqlDDL": true,
           "sqlPrivilegeChange": true,
           "clusterRBACChange": true,
           "redisWildcardWrite": true
         }
       }
     }
     ```
   - `internal/policy/compile.go` 已禁止 `src.Data["airlock"]` 并对整个 `store` 计算 SHA-256 指纹：外部 Bundle 无法篡改开关，且任一开关翻转都会自动更新 `Compiled.Version()`（联动使既有计划和缓存失效）。
   - 继续保留 `compile.go` 中对 `settings.environment` 的拒绝校验。
2. **Rego 侧 Fail-Closed 读取**：
   - 在 `internal/policy/guardrails.rego` 中移除 `prod` 规则，改用：
     ```rego
     guardrail_enabled(name) if {
         object.get(object.get(object.get(data, "airlock", {}), "guardrails", {}), name, true)
     }
     ```
   - 在 `internal/policy/tenant.rego` 中移除 `env_not_allowed`、`environment_allowed` 与 `allowed_envs`，并将默认写审批改写为：
     ```rego
     approval_required if input.approval == true
     approval_required if object.get(object.get(data, "airlock", {}), "defaultRequireApproval", true)
     ```
   - 使用 `object.get(..., true)` 确保即使通过 `airlock policy test internal/policy` 独立运行 Rego 单测（未注入完整 `data.airlock`），所有安全限制依然默认开启。
3. **精简 OPA 输入文档（`internal/policy/engine.go`）**：
   - 从 `policy.Input(call)` 中移除 `"env"`、`"principalEnv"` 与 `"allowedEnvs"`。

---

### 2.3 7 条 Guardrails 规则与 Reason 重命名映射表

去掉 `prod_` 前缀，使审计与拒绝对话原因与全局开关语义一致，并同步补齐原 `internal/broker/explain.go` 中漏配的 `sql_privilege_change`：

| 原 Reason | 新 Reason | 配置开关 (`policy.guardrails.*`) | 默认值 | 备注 |
|---|---|---|---|---|
| `prod_destructive_command` | `destructive_command` | `destructiveCommand` | `true` | Shell 破坏性命令（`rm`、`dd`、`mkfs` 等） |
| `prod_interpreter` | `shell_interpreter` | `interpreter` | `true` | Shell 解释器调用 |
| `prod_env_override` | `env_override` | `envOverride` | `true` | Shell 环境变量覆写 |
| `prod_ddl` | `sql_ddl` | `sqlDDL` | `true` | SQL DDL 语句 |
| `prod_sql_privilege_change` | `sql_privilege_change` | `sqlPrivilegeChange` | `true` | SQL 权限/管理语句（补齐 `explain.go` `byReason` 映射） |
| `cluster_rbac_change` | `cluster_rbac_change` | `clusterRBACChange` | `true` | K8s 集群级 RBAC 变更（保持原名） |
| `redis_wildcard_write` | `redis_wildcard_write` | `redisWildcardWrite` | `true` | Redis 通配符写操作（保持原名） |

同时更新 `internal/broker/explain.go`：
- 修改 `guardrail.hint`：移除 `" in this environment"`，改为 `"This operation is never allowed through the gateway; do not retry it."`。
- 从 `byReason` 移除 `"env_not_allowed"`。
- 将 `prod_*` 键名替换为新 Reason，并加入 `"sql_privilege_change": guardrail`。

---

### 2.4 其余语义调整

1. **安全自检（`internal/app/check_env.go`）**：
   - 将管理面暴露检查从 `broker.IsProduction(cfg.Environment) || !controlplane.Loopback(host)` 简化为 `!controlplane.Loopback(host)`（只要监听在非回环地址且未拆分 `adminListen`，即发出告警）。
2. **授权与 JIT 写窗口**：
   - 账号、OIDC 群组、审批人与 JIT 窗口不再检查 `AllowedEnvs` / `Environments`。
   - JIT 窗口继续要求至少指定一个 `upstream` 或资源 `scope`，执行时严格按 `Subject`、有效状态、`Upstreams` 与 `Scopes` 匹配（`internal/broker/plans/grants.go`）。
   - **迁移原则（禁止静默放宽）**：若旧环境存在仅靠 `environments` 隔离的账号/群组，应在迁移或上线时显式收敛到对应 `upstreams` 与 `scopes`；因本方案不保留旧配置兼容，旧 `environments` 字段将直接废弃，不做隐式翻译。
3. **资产库与存储层**：
   - `airlock_assets` 表移除 `environment` 列，保留可选 `labels_json`（如 `labels.env: prod`）。
   - 清理 `airlock_settings` 表中残留的 `key = 'environment'` 记录。
   - 确认 `accounts` / `plans` / `grants` 在读取历史持久化 JSON 时不启用未知字段严格拒绝，或在零兼容前提下通过 schema 迁移/重建库表处理旧数据。

---

## 三、分阶段任务清单

### Phase 1：配置模型、Guardrails 开关与 OPA 引擎

- [ ] `internal/controlplane/config.go`：移除 `Config.Environment` 与 `OIDCGroup.Environments`；新增 `Guardrails` 结构体及 `boolDefault` 辅助函数；在 `Policy` 中添加 `Guardrails`，在 `Approval` 中添加 `DefaultRequireApproval *bool`。
- [ ] `internal/policy/compile.go`：新增 `CompileOption`、`GuardrailOptions`、`WithGuardrails`、`WithDefaultRequireApproval`；将默认开启的开关注入 `store["airlock"]`；保留 `settings.environment` 拒绝校验并更新包注释。
- [ ] `internal/policy/guardrails.rego`：移除 `prod` 规则；新增 `guardrail_enabled(name)`；将 7 条规则接入对应开关，并将 5 个 `prod_*` reason 重命名为新名称。
- [ ] `internal/policy/tenant.rego`：移除 `env_not_allowed`、`environment_allowed`、`allowed_envs`；将 `approval_required` 改为读取 `data.airlock.defaultRequireApproval`（默认 `true`）。
- [ ] `internal/policy/engine.go`：从 `Input(call)` 移除 `"env"`、`"principalEnv"`、`"allowedEnvs"`。
- [ ] `internal/broker/explain.go`：更新 `guardrail.hint` 文案，移除 `env_not_allowed`，更新 5 个 `prod_*` reason 键名并补齐 `sql_privilege_change`。
- [ ] 为所有调用 `policy.Compile` 的生产与工具入口传入配置开关：
  - [ ] `internal/app/setup_policy.go`
  - [ ] `internal/app/check_policy.go`
  - [ ] `internal/app/policyops.go`
  - [ ] `internal/controlplane/manage/governance_extensions.go`

### Phase 2：核心 Broker 领域模型

- [ ] `internal/broker/broker.go`：移除 `EnvProduction`、`EnvProd`、`IsProduction`、`Principal.Environment`、`Principal.AllowedEnvs` 及 `Call.Environment()`。
- [ ] `internal/broker/iam/accounts.go`：移除 `AccountProfile.Environments` 及 `Principal.AllowedEnvs` / `Principal.Environment` 赋值逻辑。
- [ ] `internal/broker/plans/plans.go`：移除 `Reviewer.AllowedEnvs`、`Plan.Environment`、`serviceReviewer` 中的环境校验及视图映射。
- [ ] `internal/broker/plans/grants.go`：移除 `Grant.Environment`，更新 `Match()` 与视图映射。
- [ ] `internal/broker/ports.go` 与 `internal/broker/views.go`：移除 `Environment` / `Environments` 字段。
- [ ] `internal/broker/controlplane/governance.go`：移除 `SettingEnvironment` 常量及 `AssetRecord.Environment`。

### Phase 3：启动装配、治理覆盖、资产库与存储层

- [ ] `internal/controlplane/manage/governance_overlay.go`：移除 `SettingEnvironment` 覆盖加载逻辑。
- [ ] `internal/controlplane/manage/governance_settings.go`：移除 `PutAsset` 中 `rec.Environment == ""` 的必填校验。
- [ ] `internal/canonicalizer/canonicalizer.go` 与 `internal/canonicalizer/facts.go`：移除 `Asset.Environment`、空值校验、`Environments()` 方法及 `"environment"` fact，保留 `Labels`。
- [ ] `internal/storage/schema/schema.go`：更新 `airlock_assets` 建表定义移除 `environment` 列（并补充 SQLite/PostgreSQL 迁移语句 `DROP COLUMN` 及清理 `airlock_settings` 中 `key = 'environment'` 的记录）。
- [ ] `internal/storage/governance/store.go`：更新 `airlock_assets` 的 `SELECT` 与 `INSERT ... ON CONFLICT` SQL 语句。
- [ ] `internal/storage/accounts/accounts.go`、`oidc.go`、`users.go`：移除 `Environments` 的清洗、拷贝与过时注释。
- [ ] 应用装配与运行期缓存：
  - [ ] `internal/app/assemble.go`：移除资产装配中的 `Environment` 字段。
  - [ ] `internal/app/controls.go`：移除 `assetEnvs`。
  - [ ] `internal/app/handlers.go`：移除调用缓存键中的 `Environment` 字段与 `call.Principal.Environment` 赋值。
  - [ ] `internal/app/gateway.go`：移除 `stdio` Principal 的 `Environment` 赋值。
  - [ ] `internal/app/check_env.go`：更新 `managementPlane()` 为仅检查 `!controlplane.Loopback(host)`。
  - [ ] `internal/app/initwizard_files.go`：移除初始化向导生成的 `environment:` 配置项。

### Phase 4：认证、审批、JIT 与接入层

- [ ] `internal/ingress/httpserver/auth.go`、`internal/ingress/console/ui_sso.go`、`internal/app/oidc.go`：移除 `oidc.groups` 中 `Environments` / `AllowedEnvs` 的并集计算与 `p.Environment` 赋值。
- [ ] `internal/app/setup_state.go` 与 `internal/app/grant_options.go`：移除 `AllowedEnvs` 与 `Environments` 候选项聚合逻辑。
- [ ] `internal/approval/gate.go`、`desk.go`、`jit.go`、`lark.go`：移除审批单与 JIT 窗口中的 `Environment` / `AllowedEnvs` 必填校验、审批人环境范围限制及请求参数传递。
- [ ] `internal/ingress/admin/dto.go`、`grants.go`、`users.go`：移除管理台用户/JIT 请求 DTO 的 `Environment` / `Environments` 字段、校验规则与审计日志拼接。
- [ ] `internal/ingress/mcp/access.go` 与 `optimized_list.go`：移除 JIT MCP 工具 Schema/描述/入参中的 `environment`，以及 `tools/list` 缓存键中的 `Environment` / `AllowedEnvs`。

### Phase 5：CLI、OpenAPI 与前端控制台

- [ ] `cmd/init.go`：移除 `--environment` 参数。
- [ ] `cmd/approval.go`：移除 `--env` 参数、请求体中的 `environment` 及列表输出列。
- [ ] `api/openapi.yaml`：移除所有请求/响应 Schema 及描述中的 `environment` / `environments`。
- [ ] 在 `web/` 下执行 `npm run gen:types` 重新生成 `web/src/lib/openapi.gen.ts`。
- [ ] 更新前端代码：
  - [ ] `web/src/lib/types.ts`
  - [ ] `web/src/components/ui.tsx`
  - [ ] `web/src/pages/Account.tsx`
  - [ ] `web/src/pages/Users.tsx` 与 `web/src/pages/users/UserEditor.tsx`
  - [ ] `web/src/pages/Grants.tsx` 与 `web/src/pages/grants/GrantReview.tsx`
  - [ ] `web/src/pages/governance/PoliciesPanel.tsx`（更新 OPA 输入上下文提示文案）

### Phase 6：测试、自定义策略示例、部署配置与文档

- [ ] **策略与引擎测试**：
  - [ ] `internal/policy/guardrails_test.rego`：覆盖 7 条规则在无 `data.airlock` 时默认拦截，以及各自开关设为 `false` 时精确放行（且不影响其他规则）。
  - [ ] `internal/policy/tenant_test.rego`：移除 `env_not_allowed` 用例，新增 `defaultRequireApproval` 为 `true`/`false`/缺省时的审批矩阵用例（确保 `approval: true` 的工具在 `defaultRequireApproval: false` 时仍需审批）。
  - [ ] `internal/policy/engine_test.go` 与 `bench_test.go`：更新 `prod_destructive_command` 为 `destructive_command`，验证开关变更引起 `Compiled.Version()` 变化及 `src.Data["airlock"]` 拒绝逻辑。
  - [ ] `internal/policy/testdata/custom/command_grants.rego`、`command_grants_test.rego`、`data.json`：移除 `environments` 匹配，改用 `assetGlob` 或 `input.facts.asset.labels` 示例。
- [ ] **Go 单元测试与集成测试**：更新 `cmd/approval_test.go` 及 `internal/` 下受影响的测试（含 `reload_contract_test.go`、`governance_test.go`、`grant_options_test.go`、`jit_test.go`、`e2e_test.go`、`explain_test.go`、`store_test.go`、`check_doctor_test.go`、`openapi_test.go`、`accounts_test.go`、`loader_test.go` 等）。
- [ ] **前端测试**：更新 `web/src/pages/Grants.test.tsx` 与 `web/src/pages/Users.test.tsx`。
- [ ] **部署与示例配置**：移除 `charts/files/airlock-ha.yaml`、`charts/files/airlock-standalone.yaml`、`examples/host/airlock.yaml`、`examples/kubernetes/airlock.yaml`、`examples/oidc-console.yaml`、`internal/app/testdata/stdio/airlock.yaml` 中的顶层 `environment` / `environments`。
- [ ] **文档更新**：更新 `docs/architecture.md` 与 `docs/configuration.md`，移除一等 `environment` 说明并记录 `policy.guardrails` 与 `approval.defaultRequireApproval` 配置项。

### 勿误删清单（保留项）

以下出现 `env` / `environment` 的位置属于**操作系统或容器环境变量**、测试运行环境或注释术语，**必须保留**：
- `http.ProxyFromEnvironment`（`internal/audit/chain.go`、`internal/plugin/remote.go`）
- `${VAR}` 密钥环境变量引用与校验（`internal/controlplane/secret.go`、`internal/secrets/secrets.go`、`internal/connector/settings.go`、`internal/plugin/plugin.go`、`internal/app/check_env.go` 中的 `environment()` 环境变量检查函数）
- `AIRLOCK_*` 环境变量配置覆写（`internal/controlplane/loader.go`）
- CLI 环境变量参数 `--token-env` / `--auth-token-env`（`cmd/approval.go`、`cmd/client.go`、`cmd/runner.go`、`cmd/status.go`）
- 部署与构建文件中的容器环境变量：`charts/values.yaml`、`deploy/kubernetes/install.sh`、`examples/host/compose.yaml`（`environment:` 块）
- 前端测试环境配置：`web/vitest.config.ts`（`environment: "happy-dom"`）

---

## 四、验证与验收标准

### 4.1 自动化检查命令

在全部 Phase 完成后依次执行：

```bash
make policy-test
make test-go
make vet
make lint
make ui-check
make build
```

若本机可用 Docker / PostgreSQL，补充运行数据库存储测试：

```bash
make test-pg
```

### 4.2 残留扫描命令

```bash
git grep -n -i 'environment'
git grep -n 'AllowedEnvs\|IsProduction\|EnvProduction\|env_not_allowed'
git grep -n 'prod_destructive\|prod_interpreter\|prod_env_override\|prod_ddl\|prod_sql_privilege'
```

预期结果：除「勿误删清单」中的 OS/容器环境变量、测试环境及兼容拒绝提示（`settings.environment`）外，不再有任何一等 `environment` 字段或旧 `prod_*` reason 残留。

### 4.3 功能验收矩阵

- [ ] **全默认 Fail-Closed**：`airlock.yaml` 不配置 `policy.guardrails` 和 `approval.defaultRequireApproval` 时，7 条护栏全部拦截，所有 `write` 工具默认返回 `require_approval`。
- [ ] **单开关精确控制**：将任一 `policy.guardrails.*` 设为 `false`，仅对应规则放行，其余 6 条仍拦截。
- [ ] **默认写审批开关**：`approval.defaultRequireApproval: false` 时，普通 `write` 工具直接放行，但显式声明 `approval: true` 的工具与 `criticality: P0` 资产仍要求审批。
- [ ] **宿主注入防篡改**：自定义 Bundle / `data.json` 中定义 `airlock` 或 `settings.environment` 时，`policy.Compile` 显式报错拒绝加载。
- [ ] **策略指纹联动**：翻转任一护栏或默认审批开关后，`Compiled.Version()` 发生变更。

---

## 五、风险与注意事项

1. **行为收紧提示**：护栏与写审批改为默认开启后，原本在 `staging`/`dev` 环境依赖免审批或放行 `DDL`/解释器的部署，需显式在 `airlock.yaml` 中配置 `approval.defaultRequireApproval: false` 或关闭对应 `policy.guardrails.*` 开关。
2. **缺失映射补齐**：原 `internal/broker/explain.go` 的 `byReason` 漏配了 `prod_sql_privilege_change`，本次重命名为 `sql_privilege_change` 时需确认将其映射到 `guardrail`（`platform_guardrail`），避免回退成通用拒绝码。
3. **持久化 JSON 兼容性**：需确认 `accounts`、`plans`、`grants` 从 SQLite/PostgreSQL 读取历史 JSON 时未开启未知字段拒绝；若存在严格反序列化或需要清库迁移，需在 `internal/storage/schema/schema.go` 同步处理。
4. **Schema 迁移路径**：`internal/storage/schema/schema.go` 修改 `airlock_assets` 表结构时，需按仓库现有的版本化迁移机制同时兼容全新建库与既有 SQLite/PostgreSQL 升级。
5. **非功能性引用**：`cmd/exports.go` 与 `internal/controlplane/manage/exports_snapshot.go` 中仅注释提及“environments”，无功能字段，按需顺手清理注释即可。
