# 性能基线

测试环境：12th Gen Intel Core i9-12900K（24 线程），WSL2 Linux，Go 1.27，`go test -bench`。数据于 2026-12-01 采集，用于回归对比，不代表生产容量承诺。

## 管道开销（不含下游）

`BenchmarkPipelineOverhead`：一次只读 Shell 诊断调用，经过完整中间件链——参数 Schema 校验、Shell AST 规范化、四层 OPA 决策、Fail-Closed 审计、配额、出口五阶段脱敏、执行控制。下游为进程内桩，返回约 300 字节含 IP、邮箱和 Token 的日志。

| 并发（-cpu） | 每次调用 | 内存/次 | 分配/次 | 折算吞吐 |
|---|---|---|---|---|
| 1 | 296 µs | 184 KiB | 942 | ≈3,400 次/秒 |
| 4 | 101 µs | 186 KiB | 945 | ≈9,900 次/秒 |
| 8 | 79 µs | 190 KiB | 951 | ≈12,700 次/秒 |

主要耗时在 OPA 评估与出口正则扫描，二者都随 CPU 线性扩展，无全局锁。策略热切换使用 `atomic.Pointer`，不影响并发调用。

## 热路径（`testing.B.Loop`，单线程）

| 基准 | 内容 | 每次 |
|---|---|---|
| `broker.BenchmarkPipeline` | 8 层空中间件 | 0.28 µs |
| `canonicalizer.BenchmarkShell` | 三段管道命令解析 | 4.6 µs |
| `canonicalizer.BenchmarkSQL` | 带 JOIN / WHERE / LIMIT 的查询 | 16 µs |
| `policy.BenchmarkEvaluate` | 四层 OPA 决策 | 49 µs |
| `egress.BenchmarkProcess` | 50 行（约 6 KB）日志，`strict` 脱敏 | 3.2 ms |

出口脱敏是单次调用中最重的环节，开销随输出大小和脱敏级别增加；`maxBytes` 和 `maxLines` 同时限制了它的上限。

## 其他热点

| 基准 | 结果 | 说明 |
|---|---|---|
| `connector.BenchmarkMCPCallPinned`（下游 40 个工具，调用其中一个已锁定的工具） | 86 µs，235 KB，105 次分配 | 指纹校验按周期缓存，不在每次调用时拉取 `tools/list` |
| `policy.BenchmarkEvaluate` | 42.2 µs，419 次分配 | 主要是 OPA 求值本身 |
| `ingress.BenchmarkReviewRoute`（认证、CSRF、限流、`ShouldBindUri`、JSON 响应） | 7.0 µs，39 次分配 | |
| `internal/app` 中 `gw.control()` | 0 次分配 | `testing.AllocsPerRun` 断言 |

## 端到端往返

`TestStdioRoundTripLatency`：MCP 客户端 → 网关 → stdio 子进程 MCP Server → 网关 → 客户端，连续 300 次：**0.68 ms/次**。

注意：每个工具默认限流为 10 次/秒（`ratePerSecond` 未配置时），默认配置下的连续调用约 100 ms/次，这是限流而非延迟。压测时请按目标调整 `ratePerSecond` 和 `limits`。

## 复现

```sh
go test ./internal/app/ -run '^$' -bench BenchmarkPipelineOverhead -benchtime 3s -cpu 1,4,8
go test ./internal/app/ -run TestStdioRoundTripLatency -v -count=1
go test ./internal/broker/ ./internal/canonicalizer/ ./internal/policy/ ./internal/egress/ -run '^$' -bench . -benchtime 2s
```

## Agent 优化检索基线

2026-12-05，在同一主机上用 1,000 个只读工具、每个 Schema 含冗余示例，
查询前八个候选。未包含模型推理或真实远端 MCP 服务。

| 模式 | 单次搜索 | 响应大小 |
|---|---:|---:|
| 原有检索 | 1.136 ms | 7,517 字节 |
| 优化检索 | 0.072 ms | 1,055 字节 |

本次运行约减少 93.6% 搜索耗时和 86.0% 响应字节。
字节数也可作为上下文体积对照；具体 Token 数取决于模型分词器。
搜索结果直接包含可调用 Schema，后续可以按已知名称调用；
复合工具把声明的多步只读流程合成一个 Agent 请求，下游执行次数由 DAG、缓存和合并共同决定。

复现：

```sh
go test ./internal/ingress -run '^$' -bench BenchmarkToolDiscovery -benchtime 300ms -count=1
```

基准报告 `response-bytes`。完整流程的 p50/p95 需要用实际模型和下游任务轨迹测量，
该基线未把本地搜索耗时当作模型端到端延迟。
