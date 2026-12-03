# airlock 运维级通用 MCP 管理与安全治理平台架构设计及演进计划

> **命名体系约定**：本方案采用 **方案 B（MCP 领域原生流派）**：
> - `internal/broker`：安全撮合内核、领域模型、六边形 Ports 接口与洋葱模型拦截器管道（`broker.Call`、`broker.Decision`、`broker.Obligations`、`broker.Middleware`、`broker.Pipeline`）。
> - `internal/capability`：多后端 MCP 能力（Tools / Resources / Prompts）注册聚合、租户虚拟视图、全量 Descriptor 指纹防篡改与 Schema 校验（`capability.Binding`、`capability.View`、`capability.Fingerprint`）。
>
> **工具链基线**：强制要求 **Go 1.27.0+**（`go.mod` 固定 `go 1.27.0`，容器基线 `golang:1.27.0-alpine`，`CGO_ENABLED=0`，`GOWORK=off`），全面利用 Go 1.27 默认开启的运行时与标准库特性（`GreenTeaGC`、`SizeSpecializedMalloc`、`RandomizedHeapBase64`、`encoding/json/v2`、标准库 `uuid`、`goroutineleak` profile 等）。
>
> **生产优化与 Gin 改造专项**：审计发现的性能/安全加固项及 HTTP 层 Gin + `ShouldBind` 改造计划见 [docs/optimization-plan.md](./optimization-plan.md)。
>
> **V2 架构收口与增强计划**：纯 MCP-First 瘦身、`servers` 命名统一、动态多集群路由、进度透传与安全纵深计划见 [docs/v2-plan.md](./v2-plan.md)。

---

## 1. 文档定位与核心设计原则

### 1.1 项目定位
`airlock` 定位为面向生产级运维（SRE / Ops）场景的**通用 MCP 管理与安全治理平台（Operations MCP Control Plane & Security Gateway）**。它在 AI Agent / IDE 客户端与基础设施（Kubernetes、SSH 堡垒机、AWX/Ansible、数据库、监控与云原生工具链）之间建立统一、可审计、可策略化的零信任代理边界。

### 1.2 五条不可妥协的架构与安全铁律

1. **默认拒绝 + 最小权限（Default-Deny & Least Privilege）**
   未显式注册、未分级（`risk == ""` 或 `unknown`）、未通过策略评估的能力一律不可见、不可调；身份、租户、环境等安全上下文由网关侧从可信凭证与资产库解析，绝不信任 LLM 传入的 `env`、`owner`、`role` 等自报字段。
2. **凭据零透传（Zero Secret Exposure）**
   SSH 私钥、kubeconfig、云 AK/SK、数据库密码、API Token 均由网关 / Secret Broker 在执行瞬间按需注入下游，永远不进入 Prompt、工具入参、审计原文或返回结果。
3. **先结构化解析，再 OPA 决策（Canonicalize-Before-Policy）**
   严禁直接对原始 Shell 或 SQL 字符串做正则匹配放行；所有命令类入参必须先经过语法树（AST）规范化为结构化语义事实（Facts），并结合 CMDB 资产元数据补全后，再交由 OPA 裁决。
4. **策略单调收紧 + 义务强制执行（Monotonic Policy & Obligations）**
   分层策略与插件策略叠加时，下层只能收紧（Deny / 提高审批门槛 / 收窄脱敏），绝不可放宽上层红线。OPA 不仅返回 `allow / deny / require_approval`，还输出强类型 `obligations`（脱敏级别、截断上限、会签人数、强制参数改写等）；数据面 PEP 对无法识别的必填 `obligation` 必须 **Fail-Closed**。
5. **控制面与数据面解耦（Control Plane / Data Plane Split）**
   架构逻辑严格分离，部署形态支持**双态同构**：单二进制嵌入式（`Memory/SQLite + 本地 YAML + stdio/HTTP`，适合边缘与个人开发）与无状态多副本集群（`Postgres + Redis + OPA Bundle Server + Vault`，适合生产 HA）共享同一套领域接口，核心代码零修改。

### 1.3 架构收口边界（定稿决策）

1. **MCP-First 纯通用安全网关（上不绑客户端，下不重复造 SDK）**
   - 上游不耦合任何特定编排平台（如 Multica），所有标准 MCP Client 统一通过 stdio / Streamable HTTP 接入，**不做 `issue` 授权窗口**。
   - 下游优先接入专门的第三方 MCP Server（如 `kubernetes-mcp-server`、`grafana-mcp` 等），网关聚焦安全治理、路由、审批、脱敏与审计，不再扩张自研基础设施原生驱动。
2. **Headless 纯 API 审批（无 Web UI，不加 TOTP）**
   - 审批交互由上层编排平台或 IM 通道承接，`airlock` **不内置 Web HTML 审批页面、不引入 TOTP 二次验证码**，保持 Headless JSON API（`GET/POST /approvals/{id}`、`/reject`、`/break-glass`、`/resolve`）+ 通用 Webhook 通知。
   - 继续坚持独立 `Reviewer` 认证（Bearer / mTLS / OIDC）、防自批（SoD）、Quorum、Break-Glass、`plan_hash` 防篡改、10 分钟 TTL 与 SQLite/PostgreSQL CAS 原子领取。
3. **下游物理权限与网关策略分工（防双重维护）**
   - 资源级与 Namespace 级物理底线交由下游专业 MCP 自身的最小权限身份兜底。以 K8s 为例：目标集群内只需部署 **1 个** 第三方 `kubernetes-mcp-server`（Streamable HTTP 模式，开启上游 `Authorization: Bearer` 透传，Pod 自身设置 `automountServiceAccountToken: false`、不挂任何静态写权限或 `kubeconfig`）。
   - 集群侧维护 **只读 SA（`k8s-ro`）** 与 **受限写 SA（`k8s-rw`）** 两套最小权限 `ServiceAccount + RoleBinding`（+ 可选 `ValidatingAdmissionPolicy`）；由 `airlock` 的 `SecretBroker` 依据 `rules[].secretRef` 按调用动态签发短期 Token 并透传给该单一 K8s MCP：只读调用仅获只读 SA 短 Token，写调用仅在人工审批通过进入 `Execute` 瞬间获受限写 SA 短 Token、用完即销。
   - `airlock` 配合 `scope: backend` 只负责下游 RBAC 管不到的 4 层：**上游 Agent/角色 → 能力与凭据路由**、**写操作人工审批**、**OPA 动态运维红线与变更窗口**、**出口脱敏防注入与统一审计**。
4. **声明式批量暴露 + 自动锁指纹（告别手写 `tools.yaml`）**
   - 通过 `rules` 批量通配符规则（自动继承下游 `tools/list` 元数据与 `inputSchema`）+ `tools.lock.yaml` 全量 Descriptor SHA-256 锁指纹，把接入几十个工具的配置从数百行压缩到约 10 行，同时保持 100% 默认拒绝与防 Tool Poisoning / Rug-Pull 安全水位。
5. **配置加载统一收敛至 Viper（自定义 `json` Tag + 全量小驼峰 Key）**
   - 所有 YAML 配置文件（主配置、后端、工具/规则、锁文件、资产、插件清单）统一通过 `viper`（`dc.TagName = "json"`）加载，Key 全面采用**小驼峰（`camelCase`）**，配合 `os.OpenRoot` 防路径遍历、双参 `BindEnv` 环境变量映射及自定义 Codec 保真 JSON Schema/指纹大小写，详细改造规范见 [docs/optimization-plan.md](./optimization-plan.md) 任务 `O11`。

---

## 2. 目标总体架构与包边界

### 2.1 全景架构图

```mermaid
flowchart TB
    subgraph Clients["上游调用方 (MCP Clients / AI Agents)"]
        A1["IDE / CLI Agent (stdio)"]
        A2["SRE Agent / 编排平台 (Streamable HTTP + OAuth 2.1 / mTLS)"]
    end

    subgraph ControlPlane["控制面 (internal/controlplane — 低频配置、治理与管理)"]
        CP1["Capability 视图与指纹管理<br/>(Tools / Resources / Prompts)"]
        CP2["OPA Bundle & DLP Studio<br/>(签名策略包 / Shadow 灰度)"]
        CP3["Approval Workflow Engine<br/>(审批流 / 飞书·钉钉·Slack·Web)"]
        CP4["Secret Broker<br/>(Vault / KMS / STS / 临时 SSH 证书)"]
        CP5["Plugin Registry<br/>(Pack / Server / Hook 权限治理)"]
    end

    subgraph DataPlane["数据面 (internal/broker.Pipeline — 高并发、无状态洋葱拦截器链)"]
        direction LR
        I1["1. AuthN &<br/>Context Enrich"] --> I2["2. Capability &<br/>Fingerprint Guard"]
        I2 --> I3["3. AST<br/>Canonicalizer"]
        I3 --> I4["4. Layered OPA<br/>PDP + Obligations"]
        I4 --> I5["5. Risk Gate &<br/>2PC Plan/Approve"]
        I5 --> I6["6. Resilience &<br/>JIT Secret Exec"]
        I6 --> I7["7. Egress DLP &<br/>Injection Guard"]
        I7 --> I8["8. Fail-Closed<br/>Audit & OTel"]
    end

    subgraph ExecutionPlane["下游执行面 (internal/connector)"]
        B1["外部 MCP Servers<br/>(Streamable HTTP / SSE)"]
        B2["本地 MCP 子进程<br/>(容器 / Namespace / seccomp 沙箱)"]
        B3["原生运维驱动 Drivers<br/>(K8s / SSH-Bastion / AWX / SQL / Cloud)"]
    end

    subgraph Storage["共享底座 (嵌入式可选 Memory/SQLite，生产 HA 用集群)"]
        S1[("State Store<br/>(Postgres: Plans / Idempotency / Catalog)")]
        S2[("Cache & RateLimit<br/>(Redis: 分布式限流 / Session 假名 Salt)")]
        S3[("Audit & Forensics<br/>(WORM / ClickHouse 脱敏日志 + 加密取证库)")]
    end

    A1 & A2 --> I1
    ControlPlane -. "atomic.Pointer 原子快照热切换<br/>(Capability / OPA Bundle / DLP)" .-> DataPlane
    I5 <--> CP3
    I5 <--> S1
    I6 <--> CP4
    I6 --> B1 & B2 & B3
    I8 --> S3
    I1 & I7 -. "限流 / 假名 Salt" .-> S2
```

### 2.2 六边形 `internal/` 目标目录结构与依赖铁律

```text
airlock/
├── cmd/airlock/              # CLI 入口 (serve / control-plane / plugin / policy / audit / capability)
├── api/                      # OpenAPI (管理/审批接口) & Protobuf (Hook / Control-Data 同步)
├── internal/
│   ├── broker/               # 安全撮合内核：领域模型、Ports 接口、洋葱模型 Pipeline
│   ├── capability/           # 能力注册聚合、租户虚拟视图、全量 Descriptor 指纹、Schema 校验
│   ├── ingress/              # MCP 协议接入层 (stdio / Streamable HTTP / SSE / OAuth2.1 / mTLS)
│   ├── canonicalizer/        # 运维命令与参数 AST 解析 (sh / SQL / K8s GVR) + CMDB 上下文补全
│   ├── policy/               # 嵌入式分层 OPA、Obligations 解析、Bundle 热加载、Shadow 模式
│   ├── approval/             # 通用 2PC 状态机、Memory/Postgres Store、通知路由、Reconciler
│   ├── egress/               # 5 阶段脱敏、校验和/高熵 DLP、会话假名化、防注入信封、滑窗截断
│   ├── connector/            # 下游执行器 (mcp-stdio 沙箱 / mcp-http / k8s, ssh, awx, sql)
│   ├── secrets/              # JIT 凭据代理 (Env / Vault / KMS / K8s Impersonation / 临时 SSH 证书)
│   ├── audit/                # Fail-Closed 审计、Hash-Chain 防篡改、脱敏日志/取证库双轨落盘
│   ├── plugin/               # 声明式 Pack + 进程外 gRPC Hook + 最小权限 Capability 授权
│   └── controlplane/         # 热配置管理 API、审批 API、插件管理、原子快照分发
└── deploy/                   # Helm Chart / 容器沙箱 (gVisor/seccomp) / OTel Collector 配置
```

> **依赖方向铁律**：`internal/broker` 仅依赖 Go 标准库与最小 MCP 协议数据表达；所有外围适配器（`ingress`、`capability`、`canonicalizer`、`policy`、`approval`、`egress`、`connector`、`secrets`、`audit`、`plugin`、`controlplane`）均**单向依赖 `internal/broker`**，严禁双向或环形依赖。

---

## 3. 核心领域契约草案（`broker` 与 `capability`）

### 3.1 `internal/broker` 核心模型与洋葱管道

```go
package broker

import (
	"context"
	"time"
)

type RiskLevel string

const (
	RiskUnknown     RiskLevel = "unknown"
	RiskRead        RiskLevel = "read"
	RiskWrite       RiskLevel = "write"
	RiskDestructive RiskLevel = "destructive"
)

type DecisionKind string

const (
	DecisionDeny            DecisionKind = "deny"
	DecisionAllow           DecisionKind = "allow"
	DecisionRequireApproval DecisionKind = "require_approval"
)

// Principal 由 ingress 鉴权层从可信凭据解析，绝不采信模型入参。
type Principal struct {
	Subject     string
	Agent       string
	Tenant      string
	Roles       []string
	AllowedEnvs []string
	SessionID   string
}

// Obligations 由 OPA 策略输出并由数据面 PEP 强制执行。
type Obligations struct {
	ApprovalQuorum   int            `json:"approval_quorum,omitzero"`
	ApproverRoles    []string       `json:"approver_roles,omitzero"`
	DryRunFirst      bool           `json:"dry_run_first,omitzero"`
	PlanTTLSeconds   int            `json:"plan_ttl_seconds,omitzero"`
	RedactProfile    string         `json:"redact_profile,omitzero"`
	Pseudonymize     bool           `json:"pseudonymize,omitzero"`
	MaxOutputBytes   int            `json:"max_output_bytes,omitzero"`
	MaxOutputLines   int            `json:"max_output_lines,omitzero"`
	ForcedArgs       map[string]any `json:"forced_args,omitzero"`
	RecordForensics  bool           `json:"record_forensics,omitzero"`
	RequiredUnknowns []string       `json:"required_unknowns,omitzero"` // 存在未识别必填义务时 PEP 必须 Fail-Closed
}

type Decision struct {
	Kind          DecisionKind
	PolicyVersion string
	Reasons       []string
	Obligations   Obligations
}

// Call 贯穿整个洋葱管道的统一调用上下文。
type Call struct {
	TraceID   string // 标准库 uuid.NewV7().String()，时间有序 UUIDv7
	Timestamp time.Time
	Kind      string // "tool" | "resource" | "prompt"
	Name      string // 暴露给 Agent 的能力名
	Principal Principal
	RawArgs   []byte
	Args      map[string]any
	Facts     map[string]any // Canonicalizer 产出的 AST 与 CMDB 上下文
	Risk      RiskLevel
	Decision  Decision
	PlanID    string // 标准库 uuid.NewV7().String()
}

type Result struct {
	Data              any
	Text              string
	RedactionsApplied int
	Truncated         bool
	Metadata          map[string]any
}

type Handler func(ctx context.Context, call *Call) (*Result, error)
type Middleware func(next Handler) Handler

type Pipeline struct {
	chain Handler
}

func NewPipeline(terminal Handler, middlewares ...Middleware) *Pipeline {
	h := terminal
	for i := len(middlewares) - 1; i >= 0; i-- {
		h = middlewares[i](h)
	}
	return &Pipeline{chain: h}
}

func (p *Pipeline) Execute(ctx context.Context, call *Call) (*Result, error) {
	return p.chain(ctx, call)
}
```

### 3.2 `internal/broker` 核心 Ports 接口

```go
package broker

import "context"

type AuthN interface {
	Authenticate(ctx context.Context, rawToken string, metadata map[string]string) (Principal, error)
}

type CapabilityStore interface {
	Resolve(ctx context.Context, principal Principal, kind, name string) (BindingMeta, error)
	ListVisible(ctx context.Context, principal Principal, kind string) ([]BindingMeta, error)
}

type Canonicalizer interface {
	Canonicalize(ctx context.Context, call *Call, binding BindingMeta) (map[string]any, error)
}

type PolicyEngine interface {
	Evaluate(ctx context.Context, call *Call) (Decision, error)
}

type ApprovalEngine interface {
	CreatePlan(ctx context.Context, call *Call, dryRunDiff string) (planID string, err error)
	ClaimAndVerify(ctx context.Context, planID string, call *Call, currentPolicyVersion string) error
	Complete(ctx context.Context, planID string, execID string, state string) error
}

type SecretBroker interface {
	Acquire(ctx context.Context, principal Principal, targetRef string) (SecretLease, error)
}

type Connector interface {
	Invoke(ctx context.Context, call *Call, lease SecretLease) (*Result, error)
}

type EgressProcessor interface {
	Process(ctx context.Context, call *Call, raw *Result) (*Result, error)
}

type AuditSink interface {
	Write(ctx context.Context, event AuditEvent) error
}
```

### 3.3 `internal/capability` 核心契约与全量防投毒指纹

```go
package capability

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"iter"

	"airlock/internal/broker"
)

// Descriptor 完整描述一个上游可见的 MCP 能力，用于计算防篡改指纹。
type Descriptor struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	Annotations  map[string]any `json:"annotations,omitzero"`
	InputSchema  map[string]any `json:"inputSchema,omitzero"`
	OutputSchema map[string]any `json:"outputSchema,omitzero"`
}

// Fingerprint 计算确定性 JSON 编码的 SHA-256，防御 Tool Poisoning 与 Rug-Pull 攻击。
func Fingerprint(d Descriptor) (string, error) {
	raw, err := json.Marshal(d, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum), nil
}

type Binding struct {
	Meta         broker.BindingMeta
	ConnectorID  string
	DownstreamID string // 下游原始工具名 / Resource URI 模板 / Prompt 名
	PinnedSHA256 string
}

// View 表示基于 Principal 权限动态裁剪后的只读能力视图快照（支持 atomic.Pointer 原子切换）。
type View interface {
	Lookup(kind, name string) (Binding, bool)
	VisibleFor(principal broker.Principal, kind string) iter.Seq[Binding]
	Version() string
}
```

---

## 4. 三大核心子系统设计规范

### 4.1 运维命令 OPA 审核引擎（`internal/canonicalizer` + `internal/policy`）

运维安全的最大误区是**直接把原始命令字符串传给 OPA 做正则判断**——这极易被引号拼接（`r''m -rf`）、编码混淆（`$(base64 -d ...)`）、参数顺序变体（`-fr` vs `-r -f`）或环境变量注入绕过。最佳实践采用**三段式联动**：

1. **接入优先级与 AST 规范化层（`internal/canonicalizer`）**
   - **Structured Tool First**：90% 高频运维操作封装为强类型参数化工具（如 `k8s.restart_deployment`、`awx.run_template`、`systemd.restart_service`），彻底消除自由命令拼装。
   - **Shell AST 解析**：对必须开放诊断命令的工具（如 `ssh.exec`、`k8s.pod_exec`），使用 `mvdan.cc/sh/v3/syntax` 解析 POSIX/Bash 语法树，提取：
     - `commands[]`：每个子命令的可执行文件绝对路径/程序名、展开归一化后的 `flags` 与 `positional_args`；
     - 结构风险信号：`has_subshell`、`has_pipe`、`has_redirect`、`has_background`、`has_env_override`、`has_chain_op`（`&&` / `;` / `||`）；
     - 任何未授权的变量展开、反引号、命令替换或 `eval`，在进入 OPA 前由 `canonicalizer` 直接判非法拒绝。
   - **SQL AST 解析**：提取 `statement_type`（`SELECT`/`UPDATE`/`DDL`）、`tables[]`、`has_where`、`limit`。
   - **CMDB 上下文补全**：根据目标 `host_id` / `cluster` 从网关可信资产库注入 `environment`（`prod`/`staging`）、`owner_team`、`criticality`（`P0`/`P1`）。

2. **四层分层 OPA 策略与单调收紧语义**
   按优先级依次评估并合并结果，遵循**显式拒绝优先、只可收紧不可放宽（Monotonic Tightening）**：
   1. **Platform Guardrails（平台红线）**：全局不可绕过（禁止 `prod` 执行 `rm`/`dd`/`mkfs`/无 `WHERE` 的 `DELETE`、禁止读取 `k8s Secret` 原文）。
   2. **Environment / Asset Policy（环境与资产策略）**：变更窗口控制（封网期/夜间禁写）、P0 资产强制双人审批。
   3. **Tenant / RBAC / ABAC Policy（租户与角色策略）**：集群、命名空间、主机标签、工具白名单授权。
   4. **Plugin / Custom Veto（插件否决策略）**：业务 Pack 只能追加拒绝或收窄 `Obligations`，不可放行上层拒绝的请求。

   **OPA 决策输出契约示例**：
   ```json
   {
     "decision": "require_approval",
     "policy_version": "bundle-2026.12.01-a8f3",
     "reasons": ["prod_write_requires_quorum"],
     "obligations": {
       "approval_quorum": 2,
       "approver_roles": ["sre-oncall", "service-owner"],
       "dry_run_first": true,
       "plan_ttl_seconds": 600,
       "redact_profile": "strict_pii_and_secrets",
       "pseudonymize": true,
       "max_output_bytes": 32768,
       "max_output_lines": 200,
       "forced_args": { "limit": 100 },
       "record_forensics": true
     }
   }
   ```

3. **策略工程化与热更新**
   - **无锁原子热切换**：后台协程从 GitOps / OCI Registry / Bundle Server 拉取带数字签名的 OPA Bundle，编译 `PreparedEvalQuery` 成功后通过 `atomic.Pointer` 零停机切换。
   - **Shadow 灰度双跑**：新策略上线前支持影子评估（主策略生效 + 影子策略仅记录差异指标与日志），量化误杀率后再切流。
   - **CI 策略门禁**：所有 Rego 模块强制配套 `*_test.rego` 正反测试用例（含绕过对抗用例），纳入 CI `opa test` 门禁。

---

### 4.2 出口脱敏、过滤与防提示词注入管道（`internal/egress`）

运维返回数据（容器日志、Pod Describe、YAML、SQL 结果、环境变量）是**极高风险的泄密与间接提示词注入（Indirect Prompt Injection）载体**。出口治理设计为 **5 阶段可组合管道**：

```mermaid
flowchart LR
    Raw["下游原始响应"] --> S1["Stage 1: 结构化脱敏<br/>JSONPath / YAML / logfmt / K8s"]
    S1 --> S2["Stage 2: 多引擎 DLP<br/>正则 + 校验位 + 高熵扫描"]
    S2 --> S3["Stage 3: 会话级保形假名化<br/>10.0.1.8 -> [IP:a3f9c1]"]
    S3 --> S4["Stage 4: 提示词注入防护<br/>控制符清洗 + Untrusted 信封 + Hook"]
    S4 --> S5["Stage 5: 智能预算裁剪<br/>Head+Tail 保留 + 流式滑窗"]
    S5 --> Safe["安全 MCP 响应"]
```

1. **Stage 1 — 结构化 / 语义感知脱敏**：识别 JSON、YAML、logfmt、K8s Manifest（`Secret.data`、`env[].value`、`annotations`）与表格列；结合工具静态配置与 OPA `obligations.redact_profile` 屏蔽敏感字段。
2. **Stage 2 — 多引擎内容级 DLP**：
   - **规则 + 校验和引擎**：云厂商凭据（AWS/GCP/阿里云/腾讯云 AK/SK）、JWT、Bearer Token、PEM 私钥、含密码的 DB DSN、PII（手机号、身份证号、银行卡）；对卡号/证件号执行 **Luhn / GB11643 校验位验证**，大幅降低运维日志数字误报。
   - **Shannon 高熵密钥扫描**：针对环境变量赋值、Authorization 头等上下文中出现的高熵随机串进行兜底拦截，防止未知格式密钥漏网。
3. **Stage 3 — 会话级确定性保形假名化**：采用 `HMAC-SHA256(session_ephemeral_salt, raw_value)[:6]` 生成稳定占位符（如同一排障会话内把 `10.24.18.9` 统一替换为 `[IP:a3f9c1]`），会话结束即销毁 Salt。**既不泄密，又完整保留 AI 排障所需的实体关联拓扑**。
4. **Stage 4 — 间接提示词注入防御**：
   - 剔除零宽字符、Unicode BiDi 双向控制符、恶意 ANSI Escape 序列，剥离不可信 `_meta` 与非白名单二进制内容；
   - 统一封装为 `{"kind": "untrusted_tool_output", "tool": "...", "redactionsApplied": 3, "truncated": false, "data": "..."}` 数据边界信封；
   - 保留 `post_call` gRPC Hook 扩展点，支持高敏场景接入提示词注入检测模型或企业 DLP 网关。
5. **Stage 5 — 智能预算裁剪与流式滑窗**：
   - **Head + Tail 保留**：超出 `max_bytes / max_lines / max_tokens` 时保留首部上下文与尾部最新报错堆栈，中间插入省略标记；
   - **流式重叠滑窗**：针对 SSE / 流式输出维护重叠缓冲区（如 512B Overlap Window），防止敏感密钥恰好被切在 Chunk 边界导致脱敏漏检。

---

### 4.3 通用两阶段审批与高可用执行引擎（`internal/approval` + `internal/connector`）

```mermaid
stateDiagram-v2
    [*] --> Planned: Agent 调用写/高危工具<br/>(校验+OPA+可选Dry-Run生成Diff)
    Planned --> Approved: 审批人通过(满足Quorum且非本人)
    Planned --> Rejected: 审批人拒绝
    Planned --> Expired: 超过 plan_ttl 自动过期
    Approved --> Executing: Agent 调 gateway.execute_plan<br/>(复核OPA+plan_hash+先写意图审计+CAS原子领取)
    Executing --> Succeeded: 下游返回成功 / 作业完成
    Executing --> Failed: 下游明确失败
    Executing --> Unknown: 超时/网络中断(严禁自动重试，进入对账队列)
    Unknown --> Succeeded: Reconciler 异步对账确认成功
    Unknown --> Failed: Reconciler 异步对账确认失败
```

关键工程约束：
- **通用写操作解耦**：抽象 `Plannable` / `Executable` Connector 接口，统一支撑 K8s 变更、SSH 变更、SQL 变更、Terraform/ArgoCD 与 AWX Playbook。
- **防篡改加密绑定**：`plan_hash = SHA256(tool + canonical_args + target_fingerprint + policy_version)`；审批人批准的是含变更 Diff 的确定性快照，执行前若策略版本或参数漂移则立即作废。
- **职责分离与应急破窗**：强制 `Requester != Approver`；支持多人数会签（Quorum）与飞书/钉钉/企微/Slack/Web 审批卡片；支持 **Break-Glass（紧急故障破窗）** 并在事后自动触发合规复核工单。
- **幂等领取与异步对账**：生产存储采用数据库 CAS 原子更新（`WHERE id=$1 AND status='approved'`）并携带 `idempotency_key = plan_id`；状态 `Unknown` 严禁自动重试，交由后台 Reconciler 异步对账收敛。

---

## 5. Go 1.27+ 工具链与最新特性落地规范

本项目以 **Go 1.27.0+** 作为唯一受支持的工具链基线，严禁回退使用旧版 Go 兼容写法。所有模块在设计与实现阶段必须主动采用 Go 1.27 默认开启的运行时优化、安全加固与标准库新原语。

### 5.1 工具链与运行时默认红利
- **构建基线**：`go.mod` 固定 `go 1.27.0`（不保留冗余 `toolchain` 指令），`Dockerfile` 使用 `golang:1.27.0-alpine`，全仓保持 `CGO_ENABLED=0` 纯 Go 静态编译与 `GOWORK=off`。
- **运行时默认特性**：直接受益于 Go 1.27 默认启用的 `GreenTeaGC`（低尾延迟垃圾回收）、`SizeSpecializedMalloc`（小对象按大小分级分配优化）、`RandomizedHeapBase64`（64 位堆基址随机化防内存探测攻击）与默认开启的 `JSONv2`（无需额外 `GOEXPERIMENT`）。
- **自动化语法现代化**：将 `make fix`（`go fix ./...`）与 CI `go fix -diff ./...` 设为强制门禁，保证代码库持续对齐最新 Go 惯用法。

### 5.2 标准库原生能力落地矩阵（替代三方库 & 安全加固）

| Go 1.27+ 标准库 / 特性 | 在 `airlock` 中的强制落地场景 | 架构收益与安全价值 |
|---|---|---|
| **`encoding/json/v2`** 与 **`encoding/json/jsontext`** | 全链路替代 `encoding/json`；入口参数解析启用 `json.RejectUnknownMembers(true)`；指纹与 `plan_hash` 使用 `json.Deterministic(true)`；审计与大响应使用 `MarshalWrite`/`UnmarshalRead` 流式编解码；结构体统一使用 `,omitzero` tag | 彻底消除未知字段参数注入、保证哈希计算跨进程确定性，并降低大日志序列化 GC 压力 |
| **标准库 `uuid`（RFC 9562）** | 全面替代第三方 `github.com/google/uuid`；`TraceID`、`PlanID`、`AuditEventID` 统一使用 `uuid.NewV7()`，入口统一使用 `uuid.Parse()` 校验 | 减少外部依赖；UUIDv7 时间有序特性显著提升 Postgres B-Tree 索引局部性与审计时序检索效率 |
| **`os.Root`（`os.OpenRoot`）** | 在 `internal/plugin` 插件安装/解包/读取清单及配置文件加载中强制使用 | 从内核目录句柄（`openat`）层面彻底免疫路径遍历（`../`）与符号链接逃逸（Symlink Escape） |
| **`net/http.CrossOriginProtection`** | HTTP 审批端点与 `internal/controlplane` 管理接口默认启用 | 基于 `Sec-Fetch-Site` Fetch Metadata 原生防御跨站请求伪造（CSRF），零第三方中间件 |
| **`log/slog.NewMultiHandler`** | 组合多路结构化日志、OTel Log Bridge 与独立高危安全告警流 | 原生扇出日志，消除自研 MultiHandler 样板代码 |
| **`crypto/hkdf`** | `internal/egress` 会话级保形假名化子密钥派生（主 Salt + SessionID 隔离）与取证分片密钥派生 | 标准 NIST SP 800-56C 密钥派生，保证会话间密钥严格隔离 |
| **`crypto/hpke`（含 `MLKEM768X25519`）** | `internal/audit` 加密取证库（Forensic Vault）公钥信封加密落盘，仅离线 Break-Glass 私钥可解密 | 数据面不持解密私钥，天然具备抗量子混合密钥封装能力 |
| **`crypto/mldsa`** | 控制面 OPA Policy Bundle 与插件清单签名验签预留 | 为企业级供应链与策略分发预留后量子抗性（PQC）数字签名校验 |
| **`runtime/secret.Do`**（`GOEXPERIMENT=runtimesecret`） | `internal/secrets` JIT 凭据代理及短期密钥签发路径的可选安全构建加固（Linux `amd64`/`arm64`） | 敏感函数退出后自动擦除寄存器、栈与已释放堆内存，防止密钥残留在进程转储中 |

### 5.3 现代 Go 语法与零分配并发惯用法
- **类型安全错误解包 `errors.AsType[E](err)`**：全仓替代 `var target E; errors.As(err, &target)`，简洁处理 `ErrSchemaDrift`、`ErrPolicyDenied`、`ErrPlanTampered` 等领域错误。
- **并发任务编排 `sync.WaitGroup.Go(fn)`**：替代 `wg.Add(1)` / `defer wg.Done()` 样板，用于多后端并发探活、并行能力发现与多渠道审批卡片推送。
- **表达式 `new(expr)`**：简化配置、Schema 与可选指针字段初始化（如 `new(true)`、`new(300)`），消除临时变量与 `ptr.To(...)` 辅助函数。
- **零分配迭代器 `iter.Seq` / `strings.Lines` / `strings.SplitSeq`**：用于 `internal/egress` 逐行流式脱敏裁剪与 `capability.View` 零中间切片遍历。
- **`cmp.Or` / `context.WithoutCancel` / `unique.Make` / `weak.Pointer`**：分别用于 `Obligations` 与配置默认值回退链、异步审计/对账与请求取消解耦、高频租户/角色/标签字符串驻留降内存、以及可回收缓存。

### 5.4 原生测试、防泄漏与可观测体系
- **`testing/synctest`（`synctest.Test` / `synctest.Wait`）**：基于确定性虚拟时钟，零 `time.Sleep` 毫秒级验证限流器、读重试退避、Plan TTL 过期、熔断恢复与审批超时状态机。
- **`runtime/pprof` 原生 `goroutineleak` Profile**：在网关优雅停机、MCP 长连接断开、stdio 子进程超时强杀与快照热切换集成测试中强制断言**零协程泄漏**。
- **`testing.B.Loop()`**：统一编写 `broker.Pipeline`、`canonicalizer` AST 解析、OPA 策略求值与 `egress` DLP 脱敏基准测试，避免编译器消除被测代码。
- **`runtime/trace.FlightRecorder`**：线上 P99 延迟尖刺或高危异常触发时，按需抓拍最近数秒轻量级运行黑匣子轨迹用于根因排查。

---

## 6. 现有仓库基线诊断与演进映射

| 维度 | 现有仓库实现 | 目标架构演进映射 |
|---|---|---|
| **数据面编排** | [internal/server/server.go](file:///root/workspace/airlock/internal/server/server.go) 中单体 `dispatch` 闭包耦合全部逻辑 | 拆分为标准洋葱拦截器链，收敛至 `internal/broker` 与 `internal/ingress` |
| **能力目录与校验** | [internal/server/catalog.go](file:///root/workspace/airlock/internal/server/catalog.go) 与 [internal/plugin/catalog.go](file:///root/workspace/airlock/internal/plugin/catalog.go) 分散处理工具与叠加 | 统一收口至 `internal/capability`，覆盖 Tools/Resources/Prompts、全量指纹与租户虚拟视图 |
| **配置与身份模型** | [internal/config/config.go](file:///root/workspace/airlock/internal/config/config.go) 全局静态 `Principal/Agent/Environment`，且 `Tool.Template` 强绑 AWX | 升级为按请求解析动态 `broker.Principal`，解除写操作对 AWX 的强绑定，引入 `internal/controlplane` 快照热更新 |
| **OPA 策略引擎** | [internal/policy/command.rego](file:///root/workspace/airlock/internal/policy/command.rego) 未接入主链路且仅参数全等；[internal/policy/read.rego](file:///root/workspace/airlock/internal/policy/read.rego) 的 `obligations` 为空 | 新增 `internal/canonicalizer`，统一分层 `internal/policy` 并落地 `Obligations` 强执行与 Bundle 热加载 |
| **结果脱敏过滤** | [internal/filter/filter.go](file:///root/workspace/airlock/internal/filter/filter.go) 5 条静态正则 + 简单前缀截断 | 重构升级为 `internal/egress` 5 阶段可组合安全管道 |
| **下游执行与指纹** | [internal/backend/backend.go](file:///root/workspace/airlock/internal/backend/backend.go) 仅哈希 `inputSchema/outputSchema`；[internal/backend/awx.go](file:///root/workspace/airlock/internal/backend/awx.go) 为唯一写驱动 | 迁移为 `internal/connector`，纳入 `description`/`annotations` 防 Tool Poisoning，支持多运维驱动与 stdio 沙箱 |
| **两阶段审批** | [internal/approval/store.go](file:///root/workspace/airlock/internal/approval/store.go) 纯内存实现，无 `plan_hash` 与 SoD/Quorum | 升级为 `internal/approval` 完整状态机、Memory/Postgres 双实现、通知路由与异步 Reconciler |
| **合规审计** | [internal/audit/audit.go](file:///root/workspace/airlock/internal/audit/audit.go) 基础 JSONL 写入 | 升级为 Hash-Chain 防篡改链 + 脱敏日志/加密取证库双轨落盘 |

---

## 7. 分阶段可执行计划任务清单（Phase 1 → Phase 4）

### Phase 1：地基重塑（`broker` + `capability` + 拦截器管道 + 写操作解耦）

- [x] **P1-1 建立 `internal/broker` 领域内核与洋葱管道**
  - 涉及路径：`internal/broker/`
  - 交付物：定义 `Principal`、`Call`、`Decision`、`Obligations`、`Result`、`Middleware`、`Pipeline` 及全部 Ports 接口；全面采用 Go 1.27 `errors.AsType`、`cmp.Or`、`encoding/json/v2`（`,omitzero`）与标准库 `uuid.NewV7()`；补齐中间件执行顺序、错误传播与 Fail-Closed 单元测试。
  - 验收标准：核心领域包零外围基础设施 SDK 依赖，管道单测在 `go test -race` 下 100% 通过。
- [x] **P1-2 实现 `internal/capability` 能力治理与防投毒指纹**
  - 涉及路径：`internal/capability/`、`internal/server/catalog.go`、`internal/plugin/catalog.go`
  - 交付物：迁移并统一工具目录与插件叠加逻辑；使用 `encoding/json/v2`（`json.Deterministic(true)` / `json.RejectUnknownMembers(true)`）实现 `capability.Fingerprint`（覆盖 `name + description + annotations + inputSchema + outputSchema`）；`View` 暴露 `iter.Seq[Binding]`；插件与清单文件读取强制改用 `os.Root`。
  - 验收标准：下游修改 `description` 或 `annotations` 诱导模型越权时，启动对账与运行时调用均能精准拦截并熔断；无路径穿越/符号链接逃逸风险。
- [x] **P1-3 重构 `internal/server/server.go` 为标准拦截器管道**
  - 涉及路径：`internal/server/server.go`、`internal/server/execute.go`、`internal/ingress/`
  - 交付物：将单体 `dispatch` 闭包拆解为独立中间件并接入 `broker.Pipeline`；并发管理与多路日志采用 `sync.WaitGroup.Go` 与 `slog.NewMultiHandler`；保持 `stdio` 与 `Streamable HTTP` 协议行为完全兼容。
  - 验收标准：现有全部集成测试与 `make test` 零回归通过，且生命周期测试通过 `pprof.Lookup("goroutineleak")` 零泄漏断言。
- [x] **P1-4 解除写操作与 AWX 的强绑定**
  - 涉及路径：`internal/connector/`、`internal/backend/awx.go`、`internal/config/config.go`
  - 交付物：抽象通用 `Plannable` / `Executable` Connector 接口；将 AWX 迁为独立驱动；移除 `config.Tool` 中 `Risk == "write"` 对 `AWX Template` 的强制校验耦合。
  - 验收标准：非 AWX 写工具可通过统一接口进入两阶段审批与执行链路。
- [x] **P1-5 升级 `internal/approval` 状态机与 `plan_hash` 防篡改**
  - 涉及路径：`internal/approval/store.go`
  - 交付物：显式枚举 `Planned / Approved / Rejected / Expired / Executing / Succeeded / Failed / Unknown` 状态机；使用标准库 `uuid.NewV7()` 生成 `PlanID`；引入 `plan_hash` 加密绑定及执行前策略版本/哈希复核。
  - 验收标准：计划创建后修改参数或策略版本变更时，执行阶段强制拒绝；使用 `testing/synctest` 确定性验证 Plan TTL 过期与并发领取。

### Phase 2：OPA 命令审核与 5 阶段 Egress 脱敏双核心

- [x] **P2-1 实现 `internal/canonicalizer` AST 规范化与上下文补全**
  - 涉及路径：`internal/canonicalizer/`
  - 交付物：集成 `mvdan.cc/sh/v3/syntax` 解析 Shell AST、SQL AST 解析器与 K8s GVR+Verb 提取器；实现 CMDB 资产元数据补全接口；在解析阶段直接阻断未授权子壳、管道、重定向、命令替换与编码混淆。
  - 验收标准：引号拆分、反引号、`$()`、`eval`、参数乱序等常见 Shell 绕过测试用例全部被拦截或归一化识别。
- [x] **P2-2 统一 `internal/policy` 分层 OPA 引擎与 Obligations 执行**
  - 涉及路径：`internal/policy/`
  - 交付物：打通命令策略与工具策略，实现四层策略单调收紧合并；解析强类型 `Obligations`；数据面 PEP 对未知必填 `obligation` 执行 Fail-Closed。
  - 验收标准：下层策略无法放宽上层红线；`Obligations`（如强制 `limit`、脱敏级别、会签人数）在数据面真实生效。
- [x] **P2-3 落地策略工程化（签名 Bundle + 热加载 + Shadow 模式）**
  - 涉及路径：`internal/policy/`、`cmd/`
  - 交付物：支持签名 OPA Bundle 拉取与 `atomic.Pointer` 无锁热切换；支持 Shadow 影子双跑并输出差异指标；建立 `*_test.rego` 绕过对抗测试集。
  - 验收标准：策略热更新期间并发调用无锁竞争、无请求中断；CI 自动运行 `opa test`。
- [x] **P2-4 将 `internal/filter` 升级重构为 `internal/egress` 前三阶段**
  - 涉及路径：`internal/filter/`、`internal/egress/`
  - 交付物：实现 Stage 1（JSON/YAML/logfmt/K8s 结构化脱敏，受 `redact_profile` 驱动）、Stage 2（规则 + Luhn/身份证校验位 + Shannon 高熵密钥扫描）、Stage 3（基于 `crypto/hkdf` 派生子密钥的会话级 `HMAC-SHA256` 保形假名化）。
  - 验收标准：日志中的云 AK/SK、JWT、PEM、DSN 100% 脱敏；同会话内同一内网 IP 映射为一致假名且会话结束后盐值销毁。
- [x] **P2-5 补齐 `internal/egress` 防注入加固与智能流式裁剪**
  - 涉及路径：`internal/egress/`
  - 交付物：实现 Stage 4（剔除零宽/BiDi/ANSI 控制符、剥离 `_meta`、`untrusted_tool_output` 信封、`post_call` Hook 联动）与 Stage 5（基于 `strings.Lines` / `strings.SplitSeq` 的零分配 Head+Tail 截断与 SSE 512B 重叠滑窗脱敏）；使用 `testing.B.Loop()` 建立脱敏吞吐基准。
  - 验收标准：跨 SSE Chunk 边界切分的密钥不会漏检；超长报错堆栈保留尾部关键错误。

### Phase 3：多租户、控制面热更新与生产高可用

- [x] **P3-1 升级 `internal/ingress` 多租户动态身份解析**
  - 涉及路径：`internal/ingress/`、`internal/server/auth.go`
  - 交付物：支持 OIDC JWT、mTLS 双向认证与多 Token 映射，按请求动态解析 `broker.Principal`，替换全局静态身份配置；HTTP 管理与审批端点默认启用 `net/http.CrossOriginProtection`。
  - 验收标准：同一网关实例可并发服务多租户/多角色 Agent，身份上下文严格隔离且免疫 CSRF。
- [x] **P3-2 实现租户虚拟能力视图与全协议面治理**
  - 涉及路径：`internal/capability/`、`internal/ingress/`
  - 交付物：实现基于 `Principal` 的 `capability.View` 动态裁剪；拦截治理链从 `tools/call` 扩展至 `tools/list`、`resources/read` 与 `prompts/get`。
  - 验收标准：不同角色调用 `tools/list` 仅返回其被授权的能力集合；`resources/read` 经过 URI 白名单与 Egress 脱敏。
- [x] **P3-3 实现 `internal/approval` 生产持久化与多渠道审批**
  - 涉及路径：`internal/approval/`
  - 交付物：实现 Postgres Store（CAS 原子领取、`idempotency_key`）、基于 `context.WithoutCancel` + `sync.WaitGroup.Go` 的异步作业 Reconciler、职责分离（Requester != Approver）/ Quorum / Break-Glass 破窗复核，以及飞书/钉钉/企微/Slack/Web 审批适配器。
  - 验收标准：多副本并发领取同一 Plan 仅有一个成功；网络超时进入 `Unknown` 后由 Reconciler 正确收敛状态。
- [x] **P3-4 实现 `internal/controlplane` 快照热更新与分布式限流**
  - 涉及路径：`internal/controlplane/`、`internal/executor/`
  - 交付物：能力目录、策略与脱敏规则版本化快照通过 `atomic.Pointer` 无停机切换；使用 `unique.Make` 驻留高频租户/角色标签降低内存占用；接入 Redis 实现集群级四维限流与会话假名 Salt 共享。
  - 验收标准：变更工具或策略配置无需重启网关进程；多副本共享限流配额与假名映射一致。

### Phase 4：零信任凭据代理、沙箱隔离与合规审计闭环

- [x] **P4-1 实现 `internal/secrets` JIT 凭据代理**
  - 涉及路径：`internal/secrets/`
  - 交付物：支持 Env、HashiCorp Vault、KMS/STS、K8s Impersonation 与临时 SSH 证书签发，按调用按需签发短生命周期租约并自动回收；预留 `GOEXPERIMENT=runtimesecret` 下 `runtime/secret.Do` 的内存/寄存器擦除加固路径。
  - 验收标准：后端无静态长效明文密钥；网关内存与响应体中均不留存下游长期凭据。
- [x] **P4-2 扩展原生运维驱动与 stdio 子进程沙箱隔离**
  - 涉及路径：`internal/connector/`
  - 交付物：内置 SSH-Bastion、K8s Write、SQL 只读/受控写、Cloud API 原生驱动；为本地 stdio MCP 子进程增加容器/Namespace/seccomp 最小权限隔离。
  - 验收标准：本地子进程无法越权访问宿主敏感目录、环境变量或未授权网络。
- [x] **P4-3 升级 `internal/audit` 防篡改链与双轨审计**
  - 涉及路径：`internal/audit/`、`internal/telemetry/`
  - 交付物：实现审计事件 Hash-Chain 防篡改链；支持脱敏运维审计（JSONL / ClickHouse / SIEM）与基于 `crypto/hpke`（支持 `MLKEM768X25519`）的加密取证库双轨落盘；Bundle/插件验签预留 `crypto/mldsa`；与 OTel `trace_id` 全链路打通。
  - 验收标准：任意篡改或删除历史审计行均可被校验工具精准定位；取证数据仅离线私钥可解。
- [x] **P4-4 完善运维 CLI 与生产部署基线**
  - 涉及路径：`cmd/`、`deploy/`
  - 交付物：新增 `policy test`、`policy shadow`、`audit verify`、`capability pin` 等 CLI 子命令；集成 `runtime/trace.FlightRecorder` 线上异常黑匣子抓拍；输出生产级 Helm Chart、OTel Collector 配置与 `testing.B.Loop()` 压测基线报告。
  - 验收标准：支持端到端一键部署、策略离线回归与审计链完整性校验。

### Phase 5：MCP-First 收口、批量暴露规则与自动锁指纹

目标 `tools.yaml` 极简配置体验示意（单实例 `k8s` MCP + 按规则动态注入只读/写短 Token，彻底告别手写每条工具与 Schema，也无需拆双实例）：

```yaml
rules:
  - server: k8s             # 集群内单实例 kubernetes-mcp-server（HTTP Bearer 透传）
    match: ["*_get", "*_list", "*_log*", "events_*"]
    exclude: ["*secret*"]
    risk: read
    scope: backend
    secretRef: vault:kubernetes/creds/k8s-ro#token   # 只读调用仅签发只读 SA 短 Token
    roles: [observer, dev, sre]

  - server: k8s
    match: ["*_scale", "*_restart", "*_patch", "pods_delete"]
    risk: write
    scope: backend
    secretRef: vault:kubernetes/creds/k8s-rw#token   # 仅审批通过执行瞬间签发受限写 SA 短 Token
    roles: [sre]
    approval: true           # 所有写操作必经 Headless API 人工审批
```

> **实现说明**：用 `kubernetes-mcp-server` v0.1.3 实测发现，写实例同样会暴露全部只读工具，还会暴露 `pods_exec`（可在 Pod 内执行任意命令）和 `resources_delete`。照搬上面的 `match: ["*"]` 会让只读工具也走审批，并且开放 `pods_exec`。因此 `config/tools.k8s-mcp.example.yaml` 改为：写实例逐个列出 4 个写工具，`pods_exec` 和 `resources_delete` 用 `risk: unknown` 永不暴露；只读实例排除 `configuration_view`。

- [x] **P5-1 实现 `tools.yaml` 声明式批量暴露规则（`rules`）与单工具覆写合并**
  - 涉及路径：`internal/controlplane/config.go`、`internal/capability/capability.go`
  - 交付物：在 `tools.yaml` 中新增 `rules:` 声明（支持 `backend`、`prefix`、`match[]`、`exclude[]` glob 通配符以及 `risk`、`scope`、`secretRef`、`approval`、`impact`、`roles[]`、`tenants[]`、`limits`、`redactFields[]`、`canonical`），其中 `secretRef` 透传至 `BindingMeta.SecretRef` 以实现同一 MCP 后端下读/写规则绑定独立短期凭据；支持与显式 `tools:` 共存，同名工具以 `tools:` 显式配置为最高优先级；未命中任何 rule 或显式标为 `unknown` 的工具默认拒绝不暴露。
  - 验收标准：使用 ~10 行 `rules` 即可在单个 `k8s` 后端下完成只读/审批写分组暴露并各自绑定独立 `secretRef`，无需逐条手写工具与 `inputSchema`；全量配置校验与单元测试通过。
- [x] **P5-2 引入 `tools.lock.yaml` 锁定文件与 `airlock capability sync` 自动发现锁指纹**
  - 涉及路径：`cmd/airlock/ops.go`、`cmd/airlock/pin.go`、`internal/capability/capability.go`、`internal/connector/mcp.go`、`internal/controlplane/config.go`
  - 交付物：
    - 扩展 `connector.MCP` 返回下游完整的工具描述符列表（`Name`、`Description`、`Annotations`、`InputSchema`、`OutputSchema`）；
    - 新增 `airlock capability sync [--diff] [--write]` 子命令：连接 MCP 后端调 `tools/list`，按 `rules` 展开命中工具，自动继承下游 `description` / `inputSchema` / `outputSchema` 并使用 `encoding/json/v2`（`json.Deterministic(true)`）计算全量 `schemaSha256`，输出可读的新增/变更/移除 diff，传入 `--write` 后原子写入 `tools.lock.yaml`（通过 `os.Root` 安全读写）；
    - 网关启动与 `controlplane` 热加载时从 `tools.lock.yaml` 装配规则展开工具的 Schema 与固定指纹，未在 lock 中锁定或发生漂移的工具一律拒绝注册/运行时熔断。
  - 验收标准：接入含 20+ 工具的第三方 MCP 仅需编写 `rules` + 运行 `airlock capability sync --write` 即可零手写 Schema 启动；模拟下游修改任意工具 `description`、`annotations` 或 `inputSchema` 时立即触发漂移熔断。
- [x] **P5-3 升级命令白名单为模式化授权模板**
  - 涉及路径：`config/policy/command_grants.rego`、`config/policy/command_grants_test.rego`、`config/policy/data.json`
  - 交付物：支持按 `roles`、`environments`、`asset_glob`、`program`、`subcommands` 与 `arg_patterns`（glob）声明命令授权模板，替代只能按单台主机与完整 `args` 数组全等匹配的逐条写法；补充绕过对抗 `*_test.rego` 测试集。
  - 验收标准：单条模板规则可覆盖 `sre` 对 `staging` 主机执行 `systemctl (status|is-active|restart) *.service`，且未授权服务名、非法 flag、命令链拼接仍被精准拒绝。
- [x] **P5-4 沉淀集群内单实例第三方 K8s MCP + 动态只读/写 SA Token 透传部署清单与极简配置模板**
  - 涉及路径：`deploy/`、`config/`
  - 交付物：提供目标集群内第三方 `kubernetes-mcp-server`（Streamable HTTP + Bearer 透传、`automountServiceAccountToken: false`、零静态 `kubeconfig`）单实例 Deployment 示例清单；配套提供两套最小权限集群凭据对象（`k8s-ro` 只读 SA + `RoleBinding`、`k8s-rw` 受限写 SA + `RoleBinding` 及可选 `ValidatingAdmissionPolicy`），通过 `Vault Kubernetes Secrets Engine` 或 `exec` 调 `TokenRequest` API 签发短 Token；并给出基于单后端 `k8s` + `rules` + `secretRef` + `scope: backend` 的极简 `servers.k8s-mcp.example.yaml` 与 `tools.k8s-mcp.example.yaml`。
  - 验收标准：示例配置与清单可直接校验通过，完整演示“单实例 K8s MCP + 只读/写动态短 Token 隔离 + 写操作 Headless API 审批 + Egress 脱敏 + 审计”零重复权限配置闭环。
- [x] **P5-5 MCP-First 主路径收口与接入文档更新**
  - 涉及路径：`README.md`、`docs/architecture-plan.md`、`config/`
  - 交付物：明确第三方标准 MCP 接入为第一推荐路径（既有内置原生驱动标记为可选扩展，不再继续扩张）；更新 `README.md` 快速开始文档为 3 步接入闭环（配 `backends` → 写 `rules` → 跑 `airlock capability sync --write`），并补充上层编排平台对接 Headless 审批 JSON API（`GET/POST /approvals/{id}`）的调用说明。
  - 验收标准：文档与配置示例一致，新接入一个运维 MCP 后端无需手写 Schema，3 步即可完成配置上线。

---

## 8. 质量验证与验收门禁

每个阶段或模块变更合并前，必须完整通过以下本地与 CI 门禁：

```sh
go version  # 必须 >= go1.27.0
make fix    # 代码规范与 Go 1.27+ 语法现代化修正 (CI 需校验 go fix -diff ./...)
make build  # CGO_ENABLED=0 全量包静态编译验证
make vet    # Go 静态检查
make test   # 全量单元测试与竞态检测 (go test -race ./...)
```

专项安全与并发回归必测项：
1. **命令注入与绕过对抗**：覆盖 Shell 引号拆分、命令替换、管道拼接、重定向、环境变量覆盖、编码混淆等用例，确保 `canonicalizer + policy` 100% 拦截。
2. **Tool Poisoning / Rug-Pull 防护**：模拟下游动态篡改 `description`、`annotations` 或 `inputSchema`，验证 `capability.Fingerprint` 立即触发熔断。
3. **DLP 跨块与注入测试**：验证 SSE 流式边界切分密钥不漏检、高熵密钥与校验位降误报有效、不可见控制符被清洗。
4. **审批并发与防篡改**：验证并发 `Claim` 幂等性、自批拒绝（SoD）、策略/参数漂移后 `plan_hash` 校验失败。
5. **并发确定性与防泄漏验证**：时间相关并发状态机必须通过 `testing/synctest` 确定性测试；网关停机、连接断开与超时路径必须通过 `runtime/pprof` 的 `goroutineleak` 零泄漏断言；核心热路径（`broker.Pipeline`、`canonicalizer`、`policy`、`egress`）具备 `testing.B.Loop()` 基准回归。
6. **批量规则与锁指纹防漂移验证**：验证 `rules` 通配符匹配与 `exclude` 排除、显式 `tools` 覆写优先级、`tools.lock.yaml` 缺失拦截，以及下游任意工具元数据漂移后的启动拒绝与运行时熔断。
