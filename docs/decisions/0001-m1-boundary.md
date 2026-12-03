# ADR 0001 M1 依赖与运行边界

独立 Go 1.27 module 使用官方 MCP Go SDK v1.6.0（Apache-2.0 / MIT）处理协议和 stdio。版本列表已确认存在更新版本，本阶段保留当前验证过的 SDK 基线，升级可独立验证。第三方 Kubernetes MCP 独立发布，经配置连接。

OPA v1.23.0（Apache-2.0）通过 Rego SDK 准备并执行策略。独立 OPA 进程会增加部署单元。google/jsonschema-go v0.4.3（MIT）沿用现有 Schema 校验，备选为 santhosh-tekuri/jsonschema。

Viper v1.21.0（MIT）用于启动配置和环境变量，备选为 Koanf。Validator v10.30.6（MIT）校验结构和风险等级。工具目录使用已在依赖树中的 go.yaml.in/yaml/v3 v3.0.6（MIT/Apache-2.0），以保留 JSON Schema 字段和属性名大小写，并检查未知字段。

使用标准库 slog、UUID、encoding/json/v2 和 goroutineleak profile。MCP stdout 是协议通道，审计使用本地 JSONL 文件或 stderr。stdio 的身份来自管理员配置。网关只读策略与下游 ServiceAccount 权限共同限定查询范围。

`go 1.27.0` fixes the minimum toolchain. Go 1.27.0 normalizes away a redundant `toolchain go1.27.0` directive, so the module keeps the canonical form required by read-only builds.

> **更新（O11，取代上段关于工具目录的约定）**：所有配置文件（主配置、后端、工具与规则、锁文件、资产、插件清单、策略 data）统一经 Viper 加载，解码标签为 `json`，键名一律小驼峰。Viper 会把键名转为小写，因此自定义 YAML Codec 会把大小写敏感的子树（JSON Schema、注解，以及以名称为键的 map）先存为不透明 JSON，再由解码钩子原样还原。未知键、旧的 snake_case 键和多文档 YAML 一律拒绝。下游响应体的 YAML 脱敏属于数据面处理，仍直接使用 go.yaml.in/yaml/v3。
