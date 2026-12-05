# MCP Agent 优化交付

两批实现已完成。新增能力由默认关闭的 `agentOptimization.enabled` 统一控制。
开关变更需要重启，其余工具和复合声明沿现有热加载路径更新。
配置示例及接口约定见 [配置文档](configuration.md#agent-调用优化)。

## 已实现能力

- 预构建检索索引，中英文 aliases/keywords 加权、精确名称优先、Top-K 候选鉴权、会话工具激活和过滤后分页。
- 公开 Schema 示例移除及描述预算，可信 tenant/subject 字段隐藏、注入、校验和审批执行时的上下文复核。
- 只读复合 DAG、JSON Pointer 模板、依赖完成后调度、最多四步并发、失败取消、子调用完整管道及聚合出口治理。
- 复用原有 TTL 缓存和 Singleflight，补充调用方取消隔离测试、缓存指标、严格连续失败与 A/B 失败震荡拦截。
- 已脱敏结果的顶层字段投影和数组限制，6 KiB 大结果预览、短期 artifact、JSON Pointer 与分页查询。
- 临时结果复用已有 Redis 或有界内存，查询重新执行当前策略、审计和出口检查链的授权部分，使用占位结果节省下游请求。
- 参数纠错提示、稳定公共错误、Agent／复合步骤指标、响应原始／裁剪字节指标、会话日志和 OTel 父子追踪。

## 验收结果

| 命令 | 结果 |
|---|---|
| `make test` | 通过，含 `go test -race ./...` |
| `make vet` | 通过 |
| `make policy-test` | 58 passed, 0 failed |
| `git diff --check` | 通过 |

新增测试覆盖 stdio Mock MCP 子进程和 HTTP MCP 调用路径、会话激活、隐藏参数注入、
DAG 并行与失败、缓存取消隔离、Redis 循环检测、投影与裁剪、artifact 跨副本、到期和撤权。
stdio 的无协议 Session ID 情况已通过端到端回归。

1,000 个工具的本地搜索基准从 1.136 ms 降为 0.072 ms，
响应从 7,517 字节降为 1,055 字节，分别约减少 93.6% 和 86.0%。
原始数据和复现命令见 [性能基线](benchmark.md#agent-优化检索基线)。
真实模型端到端 p50/p95 和成功率仍需实际任务流量衡量，本地基准未包含模型推理与远端执行。

验收期间清理了本次 Go 缓存以释放 /tmp 空间，后续构建使用仓库已忽略的
`bin/agent-optimization-cache` 与 `bin/.agent-optimization-tmp`。
一次早期全量运行的既有 Redis 固定时间窗口用例跨秒失败，定向与后续全量复测通过。

## 实现约定

- 上下文来源为 tenant、subject；隐藏目标为顶层字段，根级组合或引用约束在加载时拒绝。
- 投影作用于已脱敏 JSON 对象的顶层字段，数组限制作用于顶层数组。
- 临时结果保留既有出口预算允许的数据，原有截断不会通过 artifact 恢复。
- HTTP 跨请求状态依赖有效的 `X-Airlock-Session`；stdio 使用网关分配的本地会话标识。
- DAG 为只读操作，步骤工具必须已暴露且可用；每一步执行时再次检查只读属性。
- 依赖沿用现有项目库，go.mod 和 go.sum 无变更。

## 文件清单

- `docs/benchmark.md`
- `docs/configuration.md`
- `internal/app/agent_optimization_test.go`
- `internal/app/assemble.go`
- `internal/app/gateway.go`
- `internal/app/handlers.go`
- `internal/app/runtime.go`
- `internal/broker/broker.go`
- `internal/broker/broker_test.go`
- `internal/broker/composite.go`
- `internal/broker/readonly.go`
- `internal/connector/agentloop.go`
- `internal/connector/agentloop_test.go`
- `internal/connector/readcache.go`
- `internal/connector/readcache_test.go`
- `internal/controlplane/config.go`
- `internal/controlplane/rules.go`
- `internal/egress/egress.go`
- `internal/exports/exports.go`
- `internal/exports/exports_test.go`
- `internal/exports/schema.go`
- `internal/ingress/activation.go`
- `internal/ingress/activation_test.go`
- `internal/ingress/artifact.go`
- `internal/ingress/composite.go`
- `internal/ingress/ingress.go`
- `internal/ingress/optimization_http_test.go`
- `internal/ingress/optimization_settings.go`
- `internal/ingress/optimization_telemetry.go`
- `internal/ingress/optimization_test.go`
- `internal/ingress/optimized_list.go`
- `internal/ingress/schema_compact.go`
- `internal/ingress/schema_compact_test.go`
- `internal/ingress/search_bench_test.go`
- `internal/ingress/search_index.go`
- `internal/ingress/search_optimized_test.go`
- `internal/ingress/session_principal.go`
- `internal/ingress/toolsearch.go`
- `docs/agent-optimization.md`
