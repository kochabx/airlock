# Kubernetes-only 生产配置

这是 [生产快速部署](../production/README.md) 的精简配置，保留相同的 TLS、PostgreSQL、Redis、账号隔离、orders 参数锁和 TokenRequest 身份，默认仅开放 Pod/事件查询。

准备私有目录与凭据后，用本目录三个 YAML 覆盖私有目录中的 `airlock.yaml`、`upstreams.yaml`、`exports.yaml`：

```bash
cp examples/k8s-mcp/{airlock,upstreams,exports}.yaml .local/production/
```

按 [MCP 安装 README](../../deploy/mcp-servers/README.md#kubernetes-mcp) 的 `helm upgrade --install ... --set ...` 命令只安装 Kubernetes MCP，再执行 [生产指南中的 airlock Helm 命令](../production/README.md#4-直接使用-helm-安装)。不安装 Prometheus MCP，也无需它的 Secret。

需要 `airlock-runtime`、`airlock-tls`、`airlock-trust`、Kubernetes MCP TLS、最小 RBAC、投射 Token 和包含助手的镜像。管理员先建立账号并审核三个真实下游工具，再允许 Agent 调用。
