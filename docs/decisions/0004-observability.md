# ADR 0004 可观测与部署

OpenTelemetry v1.47.0 SDK 和 OTLP HTTP exporter（Apache-2.0）分别导出追踪和指标，沿用组织已有 Collector。审计保留本地 JSONL 或 stderr 采集。HTTP 与 stdio 共用调度和策略。Kubernetes 示例使用单副本和只读容器文件系统。
