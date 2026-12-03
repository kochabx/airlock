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

## 生产优化前后对比（O1–O10）

同一台机器、相同 `-benchtime`，`-benchmem`：

| 基准 | 优化前 | 优化后 | 变化 |
|---|---|---|---|
| `connector.BenchmarkMCPCallPinned`（下游 40 个工具，调用其中一个已锁定的工具） | 256 µs，483 KB，603 次分配 | 86 µs，235 KB，105 次分配 | 约快 3 倍，分配减少 83%。指纹校验改为按周期缓存，不再每次调用都拉取全部 `tools/list` |
| `policy.BenchmarkEvaluate` | 46.9 µs，444 次分配 | 42.2 µs，419 次分配 | 约快 10%。`parseLayer` 去掉了 JSON 往返；剩下的主要是 OPA 求值本身 |
| `ingress.BenchmarkReviewRoute`（Gin：认证、CSRF、限流、`ShouldBindUri`、JSON 响应） | —（新增） | 7.0 µs，39 次分配 | |
| `internal/app` 中 `gw.control()` | 每次 `fmt.Sprintf` 并查 `sync.Map` | 0 次分配（`testing.AllocsPerRun` 断言） | |
| `egress.BenchmarkProcess` | 3.24 ms | 3.24 ms | 不变。新增的首尾采样只在输入超过扫描窗口时生效 |

## 端到端往返

`TestStdioRoundTripLatency`：MCP 客户端 → 网关 → stdio 子进程 MCP Server → 网关 → 客户端，连续 300 次：**0.68 ms/次**。

注意：每个工具默认限流为 10 次/秒（`ratePerSecond` 未配置时），默认配置下的连续调用约 100 ms/次，这是限流而非延迟。压测时请按目标调整 `ratePerSecond` 和 `limits`。

## 复现

```sh
go test ./internal/app/ -run '^$' -bench BenchmarkPipelineOverhead -benchtime 3s -cpu 1,4,8
go test ./internal/app/ -run TestStdioRoundTripLatency -v -count=1
go test ./internal/broker/ ./internal/canonicalizer/ ./internal/policy/ ./internal/egress/ -run '^$' -bench . -benchtime 2s
```
