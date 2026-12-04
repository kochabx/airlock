# 生产示例

默认从 [production/README.md](production/README.md) 开始：准备环境参数与 Secret、构建镜像、渲染检查，再用 `helm upgrade --install` 安装三项服务。默认只读，写权限单独启用。

| 目录 | 用途 | 运行边界 |
|---|---|---|
| [production](production/README.md) | 推荐生产基线：airlock + Kubernetes MCP + Prometheus MCP | 两副本、TLS、PostgreSQL、Redis、投射身份、短期 Token、明确工具白名单和工具审核 |
| [k8s-mcp](k8s-mcp/README.md) | 同一基线的 Kubernetes-only 配置 | 复用生产 Helm、Secret 和权限，只移除 Prometheus upstream 与规则 |
| [http-grafana](http-grafana/README.md) | 接入已有 Grafana MCP | TLS、PostgreSQL、Redis；只读后端凭据和 list_datasources 审核规则 |
| [local-stdio](local-stdio/README.md) | 受控单机上由客户端启动专用网关进程 | 固定主体、只读 namespace 参数锁、受限 kubeconfig、无公网监听 |

四套配置默认均不开放写操作。基于规则的示例在完成真实下游工具描述审核前不会暴露工具；`local-stdio` 使用三个明确声明的读工具，需要与审核过的下游版本核对 Schema。配置测试验证能加载，不代表外部资源已存在。

`production/policy/` 是可选 Rego 模板及测试，默认不自动启用业务命令授权。只加入需要且已审核的策略，避免为启动网关同时配置不需要的 Vault、飞书、ClickHouse、OIDC 等依赖。

## 可选片段

片段不是独立可运行配置，按对应文件的合并方式使用：

- [snippets/k8s-write.yaml](snippets/k8s-write.yaml)：显式审批的 Deployment 伸缩，需配套写 RBAC 与 admission policy。
- [snippets/route-by-arg.yaml](snippets/route-by-arg.yaml)：明确读工具白名单的多集群路由，每个目标独立凭据。
- [snippets/param-locks.yaml](snippets/param-locks.yaml)：锁定命名空间，不允许模型任意指定。
- [snippets/oidc-console.yaml](snippets/oidc-console.yaml)：可选控制台 SSO，显式限制环境与命名空间；与生产配置合并，不关闭 TLS。

[配置规范](../docs/configuration.md) · [运维命令](operations.md) · [审批 API](approval-api.md) · [MCP 部署说明](../deploy/mcp-servers/README.md)
