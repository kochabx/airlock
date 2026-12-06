# 示例

从 [kubernetes](kubernetes/README.md) 开始：这是推荐的生产部署方式。

| 示例 | 适用场景 | 需要的组件 |
|---|---|---|
| [kubernetes](kubernetes/README.md) | 在 Kubernetes 上部署 Airlock，接入 Kubernetes MCP 和 Grafana MCP（也可以只接其中一个） | Airlock（Helm，两副本）、PostgreSQL、Redis、Envoy Gateway、MCP Server |
| [local-stdio](local-stdio/README.md) | 在一台受控主机上，由一个固定身份通过 stdio 使用 Airlock，不提供共享服务 | Airlock 二进制、MCP Server 二进制、受限 kubeconfig |

两套示例默认都只开放只读工具：

- `kubernetes` 用规则匹配工具，工具在控制台审核通过后才对 Agent 可见。
- `local-stdio` 显式声明了三个读工具，上线前要和实际使用的 MCP 版本核对 Schema。

配置测试只保证这些文件能被加载，不代表你环境里的数据库、证书和集群已经就绪。

## 片段

片段不能单独运行，按说明合并到对应文件：

| 片段 | 用途 | 合并到 |
|---|---|---|
| [k8s-write.yaml](snippets/k8s-write.yaml) | 需要审批的 Deployment 伸缩（写操作），配套写 RBAC 和 admission policy | `exports.yaml` 的 `tools`，并新增一个写实例上游 `k8s-write` |
| [route-by-arg.yaml](snippets/route-by-arg.yaml) | 按参数把同一个工具路由到多个集群，每个集群用独立凭据 | `exports.yaml` 的 `rules` |
| [param-locks.yaml](snippets/param-locks.yaml) | 锁定命名空间等参数，模型不能自行指定 | `exports.yaml` 的 `rules` |
| [oidc-console.yaml](snippets/oidc-console.yaml) | 控制台 SSO 登录，并限制可访问的环境和命名空间 | `airlock.yaml` |

## 相关文档

- [运维命令](operations.md) · [审批 API](approval-api.md)
- [配置说明](../docs/configuration.md) · [部署方式](../docs/deployment.md) · [MCP 部署指南](../deploy/mcp-servers/README.md)
