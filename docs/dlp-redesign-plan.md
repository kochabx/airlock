# Airlock 出站脱敏（DLP）最佳实践重构设计与任务清单

> 本文档为**不考虑向后兼容**的零包袱最佳实践重构方案：允许调整包边界、配置 Schema、OpenAPI 契约、管理台 UI、Profile 语义与既有测试夹具。

---

## 一、背景与重构目标

`internal/egress` 当前已具备五阶段管道（结构化脱敏 → 内容 DLP → 会话假名化 → 控制字符/注入加固 → 预算截断）、流式滑窗（含 PEM 块保持）、校验位验证（Luhn + IIN/BIN、GB 11643-1999、IPv6）以及懒加载大小写折叠（`folds`）等基础。

在排查工具报错误杀（`resource not found: message/message-654bdb49db-kmvbp/eMail/2026-12-17.txt`）的过程中，暴露出当前实现在架构与算法上的 5 个结构性短板：

1. **无上下文门控的通用高熵正则（根因）**：`internal/egress/dlp.go` 中的 `assignment` 正则匹配任意 `word: value` / `word=value`（包括英文报错、文件路径、URL 等），迫使 `defaultAllowKeys` 不断膨胀，并引入临时补丁 `looksLikePath`。
2. **混合字符集共用单一熵阈值且忽略有效位数**：`internal/egress/stages.go` 对所有字符串统一使用 `4.2`（`maximum` 为 `3.5`）。Hex 理论上限仅 `log2(16) = 4.0`，导致 `standard` 下 32/64 位随机 Hex 密钥漏检，`maximum` 下普通哈希/路径/ID 易误杀；同时未考虑短字符串（20–27 字符）的有限样本熵上限与总有效熵位数（`len * H`）。
3. **多遍原地替换与规则耦合**：`stages.go` 每命中一条规则就重写整段字符串并 `f.reset(value)`，存在重复分配、规则互相污染、硬编码 `if r.name == "dsn_password"` 特判；规则本身直接绑定 `minLevel`、`entity`、`replace`，检测、决策与变换耦合在一起。
4. **预过滤与键名分类粗放、结构化上下文丢失**：预过滤逐条规则调用 `strings.Index` / `strings.Contains`；键名匹配依赖 `strings.Contains` 子串（易误杀 `tokenCount`、`secretName`、`publicKey`、`assignment` 等）；JSON/YAML 遍历在非绝对敏感键时丢弃路径与键名上下文，且缺乏嵌套编码（Base64/URL/JSON-in-JSON）解包。
5. **规则库与流式/可观测能力不足**：规则硬编码在 Go 切片中且缺少 GitHub Fine-Grained PAT（`github_pat_`）、Stripe、npm、PyPI、HuggingFace、Telegram、飞书/钉钉/企微/Slack/Discord Webhook 及 URL query 密钥；缺少影子模式（`audit`）、草稿预览高亮与规则级命中报告；流式滑窗固定 256 字节且超限会放行截断半截密钥。

**重构目标**：
- 抽离出**纯 Go、零业务依赖**的 `internal/dlp` 引擎，使 `internal/egress` 回归为极薄的网关适配层（MCP/LLM/A2A/进度/错误/预算）。
- 参照 Presidio / Cloud DLP / gitleaks / TruffleHog v3，彻底解耦 **Inspect（审查）→ Policy（决策）→ Transform（变换）** 三层。
- 在保持零外部重型依赖与 Go RE2 线性时间的前提下，实现**单遍多模式字面量预过滤（Aho-Corasick）**、**标识符分词**、**置信度模型**、**YAML 声明式规则库**与**流式 fail-closed**。

---

## 二、核心架构与三层解耦

```mermaid
flowchart TD
    IN["Input (JSON / YAML / logfmt / .env / Plain Text / SSE Stream)"] --> PREP["Structured AST & Bounded Decode<br/>(JSONPath / K8s Structural / logfmt Lexer / Depth<=2)"]
    PREP --> AC["Aho-Corasick Multi-Pattern Prefilter<br/>(Single-Pass Byte Scan -> Rule Bitmask)"]
    AC --> AN["Layer 1: Inspector (Stateless, Read-Only)"]
    subgraph AN_BOX["Inspect Layer (internal/dlp)"]
        R["Declarative Rules (YAML //go:embed)<br/>+ Strong Validators (CRC32 / JWT / Luhn / GB11643)"]
        K["Identifier Tokenizer + Tier 1/2 Keys"]
        C["Context Enhancer (Hotwords / Coldwords)"]
        E["Charset + Finite-Sample + Effective-Bits Entropy<br/>+ Benign-Shape Filters"]
    end
    AN --> AN_BOX
    AN_BOX -->|"[]Finding (Span + Path + InfoType + Confidence)"| POL["Layer 2: Policy Engine<br/>(Profile + MinConfidence + Allowlist -> Action)"]
    POL -->|"redact / mask / pseudonymize / hash / withhold / audit"| TR["Layer 3: Single-Pass Transformer<br/>(Overlap Resolution + Builder Rewrite)"]
    TR --> OUT_M["Model-Facing Output + Slim Metadata (kind/tool/traceId)"]
    TR --> OUT_A["Safe Report (No Raw Secrets) -> Audit Log / OTel / Preview UI"]
```

### 核心接口与数据模型草案

```go
package dlp

type SourceKind string

const (
    SourceKnownFormat SourceKind = "known_format"
    SourceStructural  SourceKind = "structural"
    SourceKeyDefinite SourceKind = "key_definite"
    SourceKeyEntropy  SourceKind = "key_entropy"
    SourceCustomRule  SourceKind = "custom_rule"
)

type ActionKind string

const (
    ActionRedact       ActionKind = "redact"       // 替换为 [redacted:<category>]
    ActionMask         ActionKind = "mask"         // 保留首尾字符，如 138****5678
    ActionPseudonymize ActionKind = "pseudonymize" // 会话级 HKDF+HMAC 假名
    ActionHash         ActionKind = "hash"         // 不可逆短哈希摘要
    ActionWithhold     ActionKind = "withhold"     // 整段响应扣留
    ActionAudit        ActionKind = "audit"        // 影子模式：仅记录报告与指标，不修改原文
)

type Action struct {
    Kind     ActionKind
    Tag      string // redact 使用的占位标签
    KeepHead int    // mask 保留前缀长度
    KeepTail int    // mask 保留后缀长度
    MaskChar rune   // mask 掩码字符，默认 '*'
}

// Finding 为 Inspector 产出的只读命中记录，不包含规则动作语义。
type Finding struct {
    Start      int
    End        int
    Path       string     // 结构化路径，如 $.spec.containers[0].env[1].value
    RuleID     string     // 如 "github.pat.classic"
    InfoType   string     // 如 "CREDENTIAL_TOKEN", "PRIVATE_KEY", "CN_MOBILE"
    Entity     string     // 假名化实体域，如 "HOST", "EMAIL", "IP"
    Confidence float64    // 0.0 ~ 1.0
    Source     SourceKind
}

// SafeFinding 用于审计、OTel 与预览 UI，严格禁止携带原始敏感子串。
type SafeFinding struct {
    Start      int        `json:"start"`
    End        int        `json:"end"`
    Path       string     `json:"path,omitempty"`
    RuleID     string     `json:"ruleId"`
    InfoType   string     `json:"infoType"`
    Confidence float64    `json:"confidence"`
    Action     ActionKind `json:"action"`
}

type Report struct {
    Findings      []SafeFinding  `json:"findings,omitempty"`
    Redactions    int            `json:"redactions"`
    Audited       int            `json:"audited"`
    Withheld      bool           `json:"withheld"`
    RuleCounts    map[string]int `json:"ruleCounts,omitempty"`
}

type Inspector interface {
    ID() string
    Inspect(ctx *ScanContext, out []Finding) []Finding
}

type NodeInspector interface {
    ID() string
    InspectNode(path string, key string, val any, out []Finding) []Finding
}
```

---

## 三、八大核心设计要点

### 1. Inspect → Policy → Transform 三层彻底解耦
- **Inspect（纯审查）**：只回答「在什么位置（`Start..End` / `Path`）、命中了什么规则（`RuleID` / `InfoType`）、置信度多高（`Confidence`）」。规则不再硬编码 `minLevel` 或替换模板。
- **Policy（策略决策）**：移除硬编码的 `1 / 2 / 3` 整数等级，改为声明式 Profile 规则表：`(InfoType 或 RuleID, minConfidence) -> Action`。
  - 支持 **`audit`（影子模式）**：新规则或低置信度规则可先以 `audit` 上线，只产生 `SafeFinding` 与指标，不改写业务输出，确认零误杀后再切换为 `redact` 或 `withhold`。
- **Transform（单遍变换）**：按 `Start asc, Priority desc, Confidence desc, End desc` 解决重叠 Span 后，单遍 `strings.Builder` 重写并生成 `Report`。模型侧 `Result.Metadata` 保持极简（仅 `kind`、`tool`、`traceId` 及必要的计数/标记），完整 `Report` 仅流向审计、OTel 与管理台预览。

### 2. 标识符分词器替代子串匹配
彻底抛弃 `strings.Contains(norm, "key")` / `"token"` 这类易误杀子串匹配：
- 实现轻量分词器 `splitIdentifier(key)`，支持 `camelCase`、`PascalCase`、`snake_case`、`kebab-case`、`dot.case`（如 `maxPromptTokens` → `["max", "prompt", "tokens"]`，`client-key-data` → `["client", "key", "data"]`）。
- **元属性中心词（head noun）自动豁免**：末尾词元为 `count`、`type`、`name`、`ref`、`id`、`len`、`length`、`ttl`、`at`、`enabled`、`flag`、`version`、`status`、`mode` 时，或前缀修饰词为 `public`、`max`、`min`、`has`、`is`、`total`、`prompt`、`completion` 时，自动判定为非凭据元字段。
- **两级语义键**：
  - **Tier 1（绝对凭据键）**：`secret`、`token`、`password`、`passwd`、`pwd`、`passphrase`、`cookie`、`credential`、`authorization`，以及复合词 `api+key`、`access+key`、`secret+key`、`private+key`、`signing+key`、`client+key`、`master+key`、`encryption+key`。
  - **Tier 2（熵与置信度上下文键）**：`key`、`auth`、`sig`、`signature`、`sign`、`hmac`、`cred`、`creds`、`salt`、`nonce`、`seed`、`webhook`、`dsn`、`oauth`、`jwt`、`bearer`、`api`、`private`、`session`、`access`、`license`、`verifier`、`challenge`、`app+secret`、`app+key`。

### 3. 置信度模型 + 双向窗口热词/冷词 + 双重熵判定
- **上下文置信度增强（Presidio 模式）**：
  - 规则给出基础置信度（如确定性格式 `0.95–0.99`，无前缀格式如 `cn_mobile` 为 `0.60`）。
  - 扫描命中点前后 `±48` 字节窗口：命中热词（如 `phone`、`mobile`、`tel`、`手机`、`联系`）置信度 `+0.30`；命中冷词（如 `order`、`trace`、`timestamp`、`id`、`uid`、`version`）置信度 `-0.35`。
  - 通过 Profile 的 `minConfidence`（如 `standard: 0.75`、`strict: 0.55`）自然区分误报与真实 PII。
- **高熵兜底「字符集 + 有效信息熵位数」双重判定**：
  - 字符集分桶：`hex`、`base32`、`base64`（含 Base64URL）、`alnum`、`other`。
  - 检查 **单字符 Shannon 熵 `H`**（分字符集阈值 + `len < 28` 的有限样本上限修正 `0.90 * log2(len)`）**且**检查 **总有效信息熵位数 `float64(len) * H >= minBits`**（默认 `64` bits），防止短低信息量串误报。
  - **良性形态过滤器（纯扫描零正则）**：UUID（`8-4-4-4-12`）、哈希摘要（`sha256:`/`sha512:`/`sha1:`/`md5:`/`blake3:`）、文件路径（含 `/` 且段特征合法，覆盖无后缀路径，排除 `+`/`=` 或超长纯随机段）、URL（`://`）、ISO-8601 时间戳、模板占位符（`${...}`/`{{...}}`/`%...%`/`<...>`）、重复/递增序列（如 `0123456789abcdef`）、常见停用词与 `[redacted:...]`。

### 4. 单遍多模式预过滤（Aho-Corasick）与不可变编译快照
- `Engine` 在编译配置与规则库时，提取所有规则的 `keywords` 构建**一个不可变 Aho-Corasick 自动机**（纯 Go 实现，零 CGO/重型依赖）。
- 扫描文本时，先执行单遍 AC 扫描得到命中的规则 ID 位图（bitmask），**仅运行实际出现过关键字的正则**。内置规则扩展至 100+ 条时，干净文本的扫描耗时仍保持 `O(len(text))` 单遍常数级开销。

### 5. 结构化 JSONPath 遍历 + 声明式结构检测器 + 有界递归解码
- **路径感知遍历**：JSON/YAML 遍历携带完整 `Path`（如 `$.users[0].user.client-key-data`），支持按 JSONPath glob/prefix 精准配置豁免或强制动作。
- **声明式结构审查器（`NodeInspector`）**：将 K8s `Secret.data`/`stringData`、`last-applied-configuration`、Container `env[{name,value}]`、kubeconfig `client-key-data` 从遍历循环中抽离为独立可插拔审查器。
- **logfmt / `.env` / HTTP Header 专用词法器**：单遍切出 `(key, valueSpan)`，避免在文本阶段重复扫描。
- **有界递归解码（`maxDecodeDepth: 1..2`）**：在长度预算内自动识别并下钻：
  - 嵌套 JSON 字符串值（如日志字段 `payload="{\"password\":\"...\"}"`）
  - Base64 编码的 PEM（`LS0tLS1CRUdJTi...`）或 `Basic <base64>`
  - URL 编码的 query 参数（`%3D`、`%2B` 等）

### 6. 声明式 `//go:embed` 规则库与强校验器
- 内置规则迁至 `internal/dlp/rules/*.yaml`（按 `cloud.yaml`、`developer.yaml`、`webhook.yaml`、`generic.yaml`、`pii.yaml` 分类），每条规则自带 `positive` / `negative` 示例夹具：
  ```yaml
  - id: github.pat.classic
    infoType: CREDENTIAL_TOKEN
    regex: '\bgh[pousr]_[0-9A-Za-z]{36}\b'
    keywords: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
    validator: github_crc32
    confidence: 0.99
    examples:
      positive: ["...合法CRC32合成测试Token..."]
      negative: ["ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"]
  ```
- 启用强校验器：`github_crc32`（Base62 后 6 位 CRC32 校验）、`jwt_header_json`（解码第一段验证合法 JSON 且含 `alg`）、`gb11643_strict`（省码 + 合法出生日期 + 校验位）、`luhn_iin`、`ipv6`。
- 补充高价值零误报规则：`github_fine_grained_pat`（`github_pat_`）、`slack_app_token`（`xapp-`）、`npm_token`（`npm_`）、`pypi_token`（`pypi-`）、`stripe_key`（`sk_live_`/`rk_live_`/`sk_test_`/`rk_test_`）、`huggingface_token`（`hf_`）、`telegram_bot_token`、`webhook_url`（Slack/飞书/钉钉/企微/Discord）、`url_query_secret`（含 `x-amz-signature` / `x-amz-security-token`），并修复 `cn_mobile` 在前导空格 + `+86` 处的边界。

### 7. 流式滑窗加固（`internal/dlp/stream.go`）
- 滑窗大小由静态 `256` 升级为 `max(1024, engine.MaxLookahead())`，确保长 JWT、AWS Session Token、预签名 URL 不被边界腰斩。
- 安全切分点除 `-----BEGIN ` PEM 块外，同步暂存未闭合引号串、活跃 `https://` URL、活跃 `eyJ` JWT 与连续 Base64 段。
- **超限 fail-closed**：当单个无空白超长 token 超过 `maxScrubberHold`（如 16KB）无法安全切分时，若其为高熵串则直接整段脱敏或截断丢弃，绝不原样放行半截密钥。

### 8. 配置 Schema、OpenAPI、预览高亮与可观测性
- **全新声明式配置 Schema**（`internal/controlplane/config.go` + `api/openapi.yaml`）：
  ```yaml
  egress:
    defaultProfile: standard
    pseudonymTtlSeconds: 3600
    maxDecodeDepth: 1
    entropy:
      minLength: 20
      minEffectiveBits: 64
      hexThreshold: 3.0
      base64Threshold: 4.5
    disabledRules: []
    allowlist:
      keys: ["build_id", "artifact_id"]
      paths: ["$.metadata.uid"]
      patterns: ["^CORP-DOC-[0-9]{6}$"]
      stopwords: ["example", "placeholder"]
    customRules:
      - id: corp.token
        infoType: CREDENTIAL_TOKEN
        pattern: '\bCORP-[0-9A-F]{16}\b'
        keywords: ["CORP-"]
        confidence: 0.95
    profiles:
      standard:
        minConfidence: 0.75
        actions:
          CREDENTIAL_SECRET: { kind: redact, tag: secret }
          CREDENTIAL_TOKEN:  { kind: redact, tag: token }
          CN_MOBILE:         { kind: mask, keepHead: 3, keepTail: 4 }
      strict:
        minConfidence: 0.55
        actions:
          NET_HOST:  { kind: pseudonymize }
          NET_IP:    { kind: pseudonymize }
          PII_EMAIL: { kind: pseudonymize }
  ```
- **预览接口与 UI**（`POST /admin/governance/egress/preview` + `EgressPanel.tsx`）：支持传入 `text`、`profile` 与**未保存的草稿配置**，返回 `scrubbed` 与 `report.findings`（含 `start/end/ruleId/infoType/confidence/action/path`），管理台直接高亮展示命中片段与规则来源。
- **可观测与审计**：OTel Counter `airlock.dlp.findings`（按 `rule`、`infoType`、`action` 维度统计），审计日志记录 `SafeFinding` 摘要，严格保证原始敏感值永不进入任何日志、指标或错误消息。

---

## 四、目标目录结构

```text
internal/dlp/                  # 纯 Go 脱敏引擎（零 broker / app / gin 依赖）
├── engine.go                  # Engine 编译快照、Scan / ScanValue 入口
├── finding.go                 # Finding、SafeFinding、Report、resolveOverlaps
├── inspector.go               # Inspector 接口、folds、Aho-Corasick 多模式预过滤
├── policy.go                  # Profile、Action、Confidence 决策映射
├── transform.go               # 单遍重写（redact / mask / pseudonymize / hash / audit）
├── structured.go              # JSON/YAML 路径遍历、logfmt/.env 词法器、有界递归解码
├── structural_k8s.go          # K8s Secret / env / kubeconfig 声明式结构检测器
├── identifier.go              # 标识符分词器与键名语义分类（Tier 1 / Tier 2 / Meta）
├── context.go                 # 双向窗口热词/冷词置信度增强器
├── entropy.go                 # 分字符集 Shannon 熵 + 有限样本修正 + 有效位数判定
├── allowlist.go               # 全局/规则级白名单（keys / paths / patterns / stopwords）
├── validators.go              # 强校验器（CRC32 / JWT / Luhn / GB11643 / IPv6）与良性形态过滤
├── config.go                  # Engine 配置结构与校验
├── rules.go                   # Rule 定义、//go:embed rules/*.yaml 加载与编译（夹具自检放 rules_test.go）
├── rules/                     # 声明式内置规则库（每条规则自带 positive / negative 用例）
│   ├── cloud.yaml
│   ├── developer.yaml
│   ├── webhook.yaml
│   ├── generic.yaml
│   └── pii.yaml
└── stream.go                  # 动态滑窗 + 未闭合 token 暂存 + fail-closed 流式扫描器

internal/egress/               # 极薄网关适配层
├── egress.go                  # Processor（桥接 broker.EgressProcessor / OTel / audit）
├── middleware.go              # Middleware / ScrubProgress / withToolError
├── pseudonym.go               # MemorySalts（实现 broker.SaltStore）
├── injection.go               # 提示词注入检测 + 控制字符 sanitize
└── budget.go                  # 首尾预算截断
```

---

## 五、破坏性变更清单（不兼容说明）

1. **包与类型迁移**：DLP 核心类型从 `internal/egress` 迁出至 `internal/dlp`；`egress.CustomRule` / `egress.NewTuning` 由 `dlp.Config` / `dlp.Compile` 替代。
2. **配置 Schema 变更**：`controlplane.Egress` 从旧的扁平 `{pseudonymTtlSeconds, customRules, allowKeys}` 升级为包含 `profiles`、`allowlist`、`disabledRules`、`entropy`、`maxDecodeDepth`、`customRules` 的结构化配置；`api/openapi.yaml` 同步更新。
3. **Profile 语义变更**：`strict_pii_and_secrets` 等旧硬编码档位统一迁移至声明式 `profiles` 映射，支持按 `InfoType`/`RuleID` 配置 `redact` / `mask` / `pseudonymize` / `hash` / `withhold` / `audit`。
4. **Preview API 变更**：`POST /admin/governance/egress/preview` 请求支持 `profile` 与草稿配置，响应新增 `report` 字段（`findings`、`redactions`、`audited`、`ruleCounts`）。
5. **高熵与强校验行为变更**：
   - 无敏感上下文键且不匹配已知格式的通用键（如 `value:`、`blob:`、`data=`、`found:`、`path:`）不再触发盲目高熵脱敏。
   - 启用 `github_crc32`、`jwt_header_json`、`gb11643_strict` 强校验器后，现有测试中不符合真实格式校验的假样本（如 `bypass_test.go` 中的 `ghp_ABC...`、未达有效熵位数的短测试串）需同步更新为合法合成测试夹具。
   - 清理工作区未提交的临时补丁（`looksLikePath`、`validExt` 及 `path_test.go`），保留 `egress_test.go` 的路径防误杀回归用例。

---

## 六、分期详细任务清单（Checklist）

### Phase 1：`internal/dlp` 核心引擎与 `rules/*.yaml`

- [x] 1.1 创建 `internal/dlp/finding.go` 与 `internal/dlp/config.go`：定义 `Finding`、`SafeFinding`、`Report`、`Action`、`Config` 及重叠 Span 归并 `resolveOverlaps`
- [x] 1.2 创建 `internal/dlp/inspector.go`：实现 `Inspector` 接口、`folds` 懒折叠与纯 Go 单遍 Aho-Corasick 多模式预过滤索引
- [x] 1.3 创建 `internal/dlp/identifier.go`：实现 `splitIdentifier` 分词器、元属性中心词/修饰词豁免与 Tier 1 / Tier 2 键名分类
- [x] 1.4 创建 `internal/dlp/context.go`：实现双向窗口热词/冷词置信度增强器
- [x] 1.5 创建 `internal/dlp/validators.go` 与 `internal/dlp/entropy.go`：实现 `github_crc32`、`jwt_header_json`、`gb11643_strict`、`luhn_iin`、`ipv6`、纯扫描 `isBenignValue` 与分字符集+有限样本+有效位数熵引擎
- [x] 1.6 创建 `internal/dlp/allowlist.go`、`policy.go`、`transform.go`、`engine.go`：实现白名单、Profile 策略决策（含 `audit` 影子模式）与单遍变换器
- [x] 1.7 创建 `internal/dlp/rules/*.yaml`、`rules.go` 与 `rules_test.go`：迁移并补全云厂商/开发平台/Webhook/通用/PII 规则库（含每条规则的 `positive`/`negative` 夹具及自检）
- [x] 1.8 编写 `internal/dlp` 单元测试、规则库全量自检测试、金丝雀防泄漏不变量测试与 `FuzzEngineScan`

### Phase 2：结构化解析、有界解码与流式加固

- [x] 2.1 创建 `internal/dlp/structured.go`：实现 JSONPath 路径感知遍历、YAML 多文档遍历与 logfmt/`.env`/HTTP Header 专用词法器
- [x] 2.2 实现有界递归解码（`maxDecodeDepth: 1..2`）：支持嵌套 JSON 字符串、Base64 PEM/`Basic` 与 URL 编码 query 参数
- [x] 2.3 创建 `internal/dlp/structural_k8s.go`：将 K8s `Secret`、`last-applied-configuration`、Container `env` 与 kubeconfig 规则抽离为 `NodeInspector`
- [x] 2.4 创建 `internal/dlp/stream.go`：实现动态滑窗 `max(1024, engine.MaxLookahead())`、未闭合引号/JWT/URL/Base64 暂存及超限 fail-closed
- [x] 2.5 编写结构化路径、有界解码与 `FuzzStreamScrubber` 随机分片等价性测试

### Phase 3：接入 `internal/egress` 与更新测试夹具

- [x] 3.1 重构 `internal/egress/`：精简为 `egress.go`、`middleware.go`、`pseudonym.go`、`injection.go`、`budget.go`，接入 `dlp.Engine`
- [x] 3.2 删除旧 `internal/egress/dlp.go` 与临时文件 `internal/egress/path_test.go`
- [x] 3.3 更新 `internal/egress` 及下游集成测试中的假 Token/非标准样本夹具，保留并扩充工具报错路径防误杀回归测试
- [x] 3.4 运行全量基准测试（`BenchmarkProcess`、`BenchmarkProcessGenericData`、`BenchmarkDLPEngine`），验证干净文本扫描吞吐与零额外分配

### Phase 4：控制面配置、OpenAPI、可观测与管理台 UI

- [x] 4.1 更新 `internal/controlplane/config.go`、`manage/governance_settings.go` 与 `internal/app/controls.go`，接入新 `dlp.Config` 编译与热重载
- [x] 4.2 扩展 `PreviewEgress` 接口支持 `profile`、草稿配置与 `Report` 返回
- [x] 4.3 更新 `api/openapi.yaml` 并重新生成前端类型定义
- [x] 4.4 接入 OTel 指标（`airlock.dlp.findings`）与审计日志 `SafeFinding` 摘要记录（确保不含原文）
- [x] 4.5 更新管理台 `web/src/pages/governance/EgressPanel.tsx`：支持 Profile 动作配置、白名单管理、草稿预览与命中 Span/规则高亮
- [x] 4.6 更新 `docs/configuration.md` 并执行全仓前后端构建与测试验证

---

## 七、验证标准与命令

全部 Phase 完成后需通过以下验证：

1. **Go 引擎与全仓并发测试**：
   ```bash
   CGO_ENABLED=1 GOWORK=off go test -race -v ./internal/dlp/... ./internal/egress/...
   CGO_ENABLED=1 GOWORK=off go test -race ./internal/controlplane/... ./internal/app/... ./internal/ingress/... ./internal/broker/... ./internal/a2a/...
   ```
2. **Fuzz 测试（引擎等价性与 UTF-8 安全）**：
   ```bash
   GOWORK=off go test ./internal/dlp -run=^$ -fuzz=FuzzEngineScan -fuzztime=30s
   GOWORK=off go test ./internal/dlp -run=^$ -fuzz=FuzzStreamScrubber -fuzztime=30s
   ```
3. **性能基准对比**：
   ```bash
   GOWORK=off go test ./internal/dlp/ ./internal/egress/ -run '^$' -bench . -benchmem -count=3
   ```
4. **静态检查与全仓构建**：
   ```bash
   GOWORK=off go build -buildvcs=false ./...
   GOWORK=off go vet ./...
   golangci-lint run ./internal/dlp/... ./internal/egress/... ./internal/controlplane/... ./internal/app/...
   ```
5. **前端检查与构建**：
   ```bash
   make ui-check && make ui-build
   ```


### 实现验证记录

- DLP 规则样例、金丝雀防泄漏、路径、编码、流式分片和草稿预览回归测试通过。两项 fuzz 各运行 30 秒并通过。
- 三轮干净文本基准为 0 allocs/op。网关两个基准已和原始 HEAD 对照执行。
- Go 全仓构建、go vet、前端构建、生成类型检查及前端单测通过。
- 原始 HEAD 可复现三项 Go 检查失败（管理端依赖边界、TOTP 错误枚举及前端测试夹具 URL），以及 make ui-check 的 UserEditor.tsx 格式差异。跳过这三项基线失败后全仓 Go race 测试通过。环境未安装 golangci-lint。
